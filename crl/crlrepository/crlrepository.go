package crlrepository

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/core/asn1parser"
	"github.com/gr33nbl00d/caddy-revocation-validator/core/httpclient"
	"github.com/gr33nbl00d/caddy-revocation-validator/core/utils"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlloader"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlreader"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
	"go.uber.org/zap"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

type Repository struct {
	Factory           crlstore.Factory
	crlRepositoryLock *sync.RWMutex
	crlRepository     map[string]*Entry
	crlConfig         *config.CRLConfigParsed
	logger            *zap.Logger
	crlLoaderFactory  crlloader.CRLLoaderFactory
	crlReader         crlreader.CRLReader
}

type Entry struct {
	entryLock                       *sync.RWMutex
	CRLLoader                       crlloader.CRLLoader
	CRLStore                        crlstore.CRLStore
	LastUpdateSignatureVerifyFailed bool
	LastUpdateSignature             *crlreader.CRLReadResult
	Loaded                          bool
	//only used temporary
	Chains *core.CertificateChains
}

func NewCRLRepository(logger *zap.Logger, crlConfig *config.CRLConfigParsed, storeType crlstore.StoreType, configHash string) (error, *Repository) {
	factory, err := crlstore.CreateStoreFactory(storeType, crlConfig.WorkDir, logger, configHash)
	if err != nil {
		return err, nil
	}
	repository := Repository{factory,
		&sync.RWMutex{},
		make(map[string]*Entry),
		crlConfig,
		logger,
		crlloader.DefaultCRLLoaderFactory{Downloader: httpclient.NewDownloader(crlConfig.DownloadIdleTimeout, crlConfig.DownloadMaxDuration)},
		crlreader.StreamingCRLFileReader{},
	}
	return nil, &repository
}

// locationIdentifier returns the identifier of the CRL at locations, or an error if none of
// the locations is supported.
func (R *Repository) locationIdentifier(locations *core.CRLLocations) (string, error) {
	loader, err := R.crlLoaderFactory.CreatePreferredCrlLoader(locations, R.logger)
	if err != nil {
		return "", err
	}
	return loader.GetCRLLocationIdentifier()
}

// RegisterCRL adds an entry for the CRL at crlLocations if there is none yet, without loading it.
// It returns the entry's identifier and whether the entry was added.
func (R *Repository) RegisterCRL(crlLocations *core.CRLLocations, chains *core.CertificateChains) (string, bool, error) {
	loader, err := R.crlLoaderFactory.CreatePreferredCrlLoader(crlLocations, R.logger)
	if err != nil {
		return "", false, err
	}
	identifier, err := loader.GetCRLLocationIdentifier()
	if err != nil {
		return "", false, fmt.Errorf("could not calculate crl location identifier: %v", err)
	}
	entry, crlAdded, err := R.getOrAddEntry(identifier, loader, chains)
	if err != nil {
		return "", false, err
	}
	if crlAdded {
		// store the locations right away, so that every later load or update can find them,
		// no matter which path loads the CRL first
		entry.entryLock.Lock()
		err = entry.CRLStore.UpdateCRLLocations(crlLocations)
		entry.entryLock.Unlock()
		if err != nil {
			return "", false, err
		}
	}
	return identifier, crlAdded, nil
}

func (R *Repository) AddCRL(crlLocations *core.CRLLocations, chains *core.CertificateChains) (bool, error) {
	identifier, crlAdded, err := R.RegisterCRL(crlLocations, chains)
	if err != nil {
		return false, err
	}
	entry := R.getEntrySync(identifier)
	if entry == nil {
		return false, errors.New("crl entry was removed while it was added")
	}
	if R.crlConfig.CDPConfigParsed.CRLFetchModeParsed == config.CRLFetchModeActively {
		if R.isEntryLoaded(entry) == false {
			return crlAdded, R.loadActively(entry, chains, crlLocations)
		}
	}

	entry.entryLock.RLock()
	signatureVerifyFailed := entry.LastUpdateSignatureVerifyFailed
	entry.entryLock.RUnlock()
	if signatureVerifyFailed {
		// check if the chain contains a new valid signing cert; tryUpdateSignatureCertFromChain
		// takes the entry lock itself, so it must not be held here (mutexes are not reentrant)
		R.tryUpdateSignatureCertFromChain(entry, chains)
	}
	return crlAdded, nil
}

func (R *Repository) isEntryLoaded(entry *Entry) bool {
	entry.entryLock.Lock()
	defer entry.entryLock.Unlock()
	return entry.Loaded
}

func (R *Repository) getOrAddEntry(identifier string, loader crlloader.CRLLoader, chains *core.CertificateChains) (*Entry, bool, error) {
	R.crlRepositoryLock.Lock()
	defer R.crlRepositoryLock.Unlock()
	entry := R.crlRepository[identifier]
	if entry == nil {
		entry, err := R.addNewEmptyEntry(loader, identifier, chains)
		if err != nil {
			//crl was not added because of error
			return entry, false, err
		}
		//crl was added
		return entry, true, nil
	} else {
		//crl already existed
		return entry, false, nil
	}
}

func (R *Repository) tryUpdateSignatureCertFromChain(entry *Entry, chains *core.CertificateChains) {
	entry.entryLock.Lock()
	defer entry.entryLock.Unlock()
	//check if no other thread updated the signature in meantime
	if entry.LastUpdateSignatureVerifyFailed == true {
		if R.crlConfig.SignatureValidationModeParsed != config.SignatureValidationModeNone {
			signature, err := R.verifyCRLSignature(entry.LastUpdateSignature, chains)
			if err != nil {
				R.logger.Warn("unable to find updated crl signature cert", zap.Error(err))
				return
			}
			err = entry.CRLStore.UpdateSignatureCertificate(signature)
			if err != nil {
				R.logger.Warn("unable to update crl signature cert", zap.Error(err))
				return
			}
			entry.LastUpdateSignatureVerifyFailed = false
		}
	}
}

// loadCRL downloads and reads the CRL of entry. The caller must hold the entry's write lock.
func (R *Repository) loadCRL(entry *Entry, chains *core.CertificateChains) (err error) {
	tempFileName, err := R.downloadCRL(entry)
	if err != nil {
		return err
	}
	defer utils.CloseWithErrorHandling(func() error { return os.Remove(tempFileName) })
	return R.readDownloadedCRL(entry, chains, tempFileName)
}

// loadCRLDetached loads the CRL of entry if it is not loaded yet. Unlike loadCRL it holds the
// entry lock only while reading, not while downloading, so handshakes are not blocked by a slow
// or unreachable CRL server. Used for background loads and retries.
func (R *Repository) loadCRLDetached(entry *Entry, chains *core.CertificateChains) error {
	if R.isEntryLoaded(entry) {
		return nil
	}
	tempFileName, err := R.downloadCRL(entry)
	if err != nil {
		return err
	}
	defer utils.CloseWithErrorHandling(func() error { return os.Remove(tempFileName) })
	entry.entryLock.Lock()
	defer entry.entryLock.Unlock()
	if entry.Loaded || entry.CRLStore == nil {
		return nil
	}
	return R.readDownloadedCRL(entry, chains, tempFileName)
}

// downloadCRL fetches the CRL of entry into a new temporary file and returns its name.
func (R *Repository) downloadCRL(entry *Entry) (string, error) {
	R.logger.Debug("loading crl", zap.String("crl", entry.CRLLoader.GetDescription()))
	tempFileName, err := R.createTempFile()
	if err != nil {
		return "", err
	}
	err = entry.CRLLoader.LoadCRL(tempFileName)
	if err != nil {
		utils.CloseWithErrorHandling(func() error { return os.Remove(tempFileName) })
		return "", err
	}
	return tempFileName, nil
}

// readDownloadedCRL parses a downloaded CRL into the store of entry, verifies its signature and
// marks the entry as loaded. The caller must hold the entry's write lock.
func (R *Repository) readDownloadedCRL(entry *Entry, chains *core.CertificateChains, tempFileName string) error {
	var processor = crlstore.CRLPersisterProcessor{CRLStore: entry.CRLStore}
	result, err := R.crlReader.ReadCRL(processor, tempFileName)
	if err != nil {
		return err
	}
	if R.crlConfig.SignatureValidationModeParsed != config.SignatureValidationModeNone {
		signatureCert, err := R.verifyCRLSignature(result, chains)
		if err != nil {
			R.logger.Warn("could not validate signature of crl", zap.String("crl", entry.CRLLoader.GetDescription()))
			if R.crlConfig.SignatureValidationModeParsed == config.SignatureValidationModeVerify {
				return err
			}
		} else {
			R.logger.Debug("signature of crl validated successfully", zap.String("crl", entry.CRLLoader.GetDescription()))
			err = processor.UpdateSignatureCertificate(signatureCert)
			if err != nil {
				return err
			}
			R.logger.Debug("crl loaded successfully", zap.String("crl", entry.CRLLoader.GetDescription()))
		}
	}
	R.warnIfNotFresh(entry.CRLStore, entry.CRLLoader.GetDescription())
	entry.Loaded = true
	entry.Chains = nil
	return nil
}

func (R *Repository) addNewEmptyEntry(loader crlloader.CRLLoader, identifier string, chains *core.CertificateChains) (*Entry, error) {
	store, err := R.Factory.CreateStore(identifier, false)
	if err != nil {
		return nil, err
	}
	newEntry := Entry{
		CRLLoader: loader,
		CRLStore:  store,
		Chains:    chains,
		entryLock: &sync.RWMutex{},
	}
	//if this is persistent store it might be present already
	if store.IsEmpty() == false {
		newEntry.Loaded = true
	}
	R.crlRepository[identifier] = &newEntry
	return &newEntry, nil
}

func (R *Repository) createTempFile() (string, error) {
	tempFile, err := os.CreateTemp(R.crlConfig.WorkDir, "crl_*_tmp")
	defer utils.CloseWithErrorHandling(tempFile.Close)
	if err != nil {
		return "", err
	}
	tempFileName := tempFile.Name()
	return tempFileName, nil
}

func (R *Repository) IsRevoked(certificate *x509.Certificate, locations *core.CRLLocations) (*core.RevocationStatus, error) {
	if locations != nil && R.crlConfig.CDPConfigParsed.CRLCDPStrict {
		// In strict mode the CRL of the CDP must be loaded and fresh, otherwise abort. Without
		// strict mode an unusable CDP (for example only ldap:// URLs, which are not supported)
		// just means that this CRL can't decide; the other CRLs are still checked.
		identifier, err := R.locationIdentifier(locations)
		if err != nil {
			return nil, fmt.Errorf("CRL defined in CDP can not be loaded: %w", err)
		}
		if err := R.checkEntryLoadedAndFresh(identifier); err != nil {
			if errors.Is(err, errCRLNotLoaded) {
				return nil, errors.New("CRL defined in CDP was not loaded")
			}
			return nil, fmt.Errorf("CRL defined in CDP is not fresh: %w", err)
		}
	}
	identifiers := R.getCurrentIdentifiers()
	if len(identifiers) == 0 {
		return &core.RevocationStatus{}, nil
	}
	issuerRDNSequence, err := asn1parser.ParseIssuerRDNSequence(certificate)
	if err != nil {
		return nil, err
	}
	// determined is true once at least one loaded CRL from the certificate's issuer was
	// checked. Only then is "not revoked" a real answer and not just a missing CRL.
	determined := false
	for _, identifier := range identifiers {
		status, covered, err := R.checkCrl(issuerRDNSequence, certificate.SerialNumber, identifier)
		if err != nil {
			return nil, err
		}
		if status.Revoked {
			status.Determined = true
			return status, nil
		}
		determined = determined || covered
	}
	return &core.RevocationStatus{Determined: determined}, nil
}

// checkCrl looks up the certificate in one CRL. covered reports whether the CRL is loaded and
// was issued by the certificate's issuer, so that a "not revoked" result can be trusted.
func (R *Repository) checkCrl(issuer *pkix.RDNSequence, serial *big.Int, identifier string) (status *core.RevocationStatus, covered bool, err error) {
	repositoryEntry := R.getEntrySync(identifier)
	if repositoryEntry == nil {
		return &core.RevocationStatus{}, false, nil
	}
	repositoryEntry.entryLock.RLock()
	defer repositoryEntry.entryLock.RUnlock()
	if !repositoryEntry.Loaded || repositoryEntry.CRLStore == nil {
		return &core.RevocationStatus{}, false, nil
	}
	status, err = repositoryEntry.CRLStore.GetCertRevocationStatus(issuer, serial)
	if err != nil {
		return nil, false, fmt.Errorf("could not get revocation status from repository: %w", err)
	}
	if status.Revoked {
		return status, true, nil
	}
	metaInfo, err := repositoryEntry.CRLStore.GetCRLMetaInfo()
	if err != nil {
		R.logger.Debug("crl has no meta info, it is not used to decide revocation status",
			zap.String("crl", repositoryEntry.CRLLoader.GetDescription()), zap.Error(err))
		return status, false, nil
	}
	if metaInfo.Issuer.String() != issuer.String() {
		return status, false, nil
	}
	if err := checkCRLFreshness(metaInfo, time.Now()); err != nil {
		// revoked entries of an expired CRL still count (checked above), "not revoked" does not
		R.logger.Debug("crl is not fresh, it is not used to decide revocation status",
			zap.String("crl", repositoryEntry.CRLLoader.GetDescription()), zap.Error(err))
		return status, false, nil
	}
	return status, true, nil
}

// checkNotOlderThanCurrent rejects a downloaded CRL that was issued before the CRL currently in
// use. Otherwise an attacker could replay an older, validly signed CRL from before a revocation.
func (R *Repository) checkNotOlderThanCurrent(entry *Entry, newStore crlstore.CRLStore) error {
	entry.entryLock.RLock()
	currentStore := entry.CRLStore
	var current *crlreader.CRLMetaInfo
	var err error
	if currentStore != nil {
		current, err = currentStore.GetCRLMetaInfo()
	}
	entry.entryLock.RUnlock()
	if currentStore == nil || err != nil {
		// nothing to compare with
		return nil
	}
	downloaded, err := newStore.GetCRLMetaInfo()
	if err != nil {
		return fmt.Errorf("downloaded crl has no meta info: %w", err)
	}
	if downloaded.ThisUpdate.Before(current.ThisUpdate) {
		return fmt.Errorf("downloaded crl (thisUpdate %v) is older than the crl in use (thisUpdate %v)",
			downloaded.ThisUpdate, current.ThisUpdate)
	}
	return nil
}

func (R *Repository) warnIfNotFresh(store crlstore.CRLStore, description string) {
	metaInfo, err := store.GetCRLMetaInfo()
	if err != nil {
		return
	}
	if err := checkCRLFreshness(metaInfo, time.Now()); err != nil {
		R.logger.Warn("loaded crl is not fresh, it is only used for revoked entries until a fresh crl is available",
			zap.String("crl", description), zap.Error(err))
	}
}

// crlClockSkewTolerance is how far thisUpdate may lie in the future and nextUpdate in the past
// before a CRL counts as not fresh. It is the same tolerance as for OCSP responses.
const crlClockSkewTolerance = 5 * time.Minute

// checkCRLFreshness returns an error if the CRL is not valid at now: thisUpdate lies in the
// future or nextUpdate has passed (RFC 5280 section 5.1.2.5). A CRL without nextUpdate has no
// expiry date and counts as fresh.
func checkCRLFreshness(metaInfo *crlreader.CRLMetaInfo, now time.Time) error {
	if metaInfo.ThisUpdate.After(now.Add(crlClockSkewTolerance)) {
		return fmt.Errorf("crl thisUpdate %v is in the future", metaInfo.ThisUpdate)
	}
	if !metaInfo.NextUpdate.IsZero() && now.After(metaInfo.NextUpdate.Add(crlClockSkewTolerance)) {
		return fmt.Errorf("crl expired at nextUpdate %v", metaInfo.NextUpdate)
	}
	return nil
}

func (R *Repository) getCurrentIdentifiers() []string {
	R.crlRepositoryLock.RLock()
	defer R.crlRepositoryLock.RUnlock()
	keys := make([]string, 0, len(R.crlRepository))
	for k := range R.crlRepository {
		keys = append(keys, k)
	}
	return keys
}

func (R *Repository) UpdateCRLs() {
	R.logger.Debug("starting update of CRLs")
	identifiers := R.getCurrentIdentifiers()
	for _, k := range identifiers {
		err := R.updateCRL(k)
		if err != nil {
			R.logger.Warn("failed to update CRL", zap.Error(err))
		}
	}
	R.logger.Debug("Update of CRLs finished")
}

func (R *Repository) updateCRL(identifier string) error {
	entry := R.getEntrySync(identifier)
	if entry != nil {
		R.logger.Debug("updating crl from " + entry.CRLLoader.GetDescription())
		if R.isEntryLoaded(entry) == false {
			return R.loadCRLDetached(entry, R.entryChains(entry))
		} else {
			return R.updateCrlEntry(entry, nil)
		}
	}
	return nil
}

func (R *Repository) updateCrlEntry(entry *Entry, newChains *core.CertificateChains) (err error) {
	R.logger.Info("updating crl " + entry.CRLLoader.GetDescription())
	var store crlstore.CRLStore
	tempFileName, err := R.createTempFile()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil && store != nil {
			store.Close()
			err2 := store.Delete()
			if err2 != nil {
				R.logger.Warn("failed to delete database", zap.Error(err2))
			}
		}
	}()
	defer utils.CloseWithErrorHandling(func() error { return os.Remove(tempFileName) })

	var chains = newChains

	points, storedChains, err := R.getCrlUpdateInformation(entry, err)
	if err != nil {
		return err
	}
	if chains == nil {
		chains = storedChains
	}
	loader, err := R.crlLoaderFactory.CreatePreferredCrlLoader(points, R.logger)
	if err != nil {
		return err
	}
	R.logger.Info("loading crl " + entry.CRLLoader.GetDescription())
	err = loader.LoadCRL(tempFileName)
	if err != nil {
		return err
	}
	identifier, err := loader.GetCRLLocationIdentifier()
	if err != nil {
		return err
	}
	store, err = R.Factory.CreateStore(identifier, true)
	if err != nil {
		return err
	}

	var processor = crlstore.CRLPersisterProcessor{CRLStore: store}
	R.logger.Info("parsing crl loaded from " + entry.CRLLoader.GetDescription())
	err = processor.UpdateCRLLocations(points)
	if err != nil {
		return err
	}

	result, err := R.crlReader.ReadCRL(processor, tempFileName)
	if err != nil {
		return err
	}
	err = R.checkNotOlderThanCurrent(entry, store)
	if err != nil {
		return err
	}
	R.warnIfNotFresh(store, entry.CRLLoader.GetDescription())
	if R.crlConfig.SignatureValidationModeParsed != config.SignatureValidationModeNone {
		R.logger.Info("verify crl signature of crl " + entry.CRLLoader.GetDescription())
		signatureCert, err := R.verifyCRLSignature(result, chains)
		if err != nil {
			R.setLastSignatureVerifyFailed(entry, result)
			R.logger.Warn("could not validate signature of crl", zap.String("crl", entry.CRLLoader.GetDescription()))
			if R.crlConfig.SignatureValidationModeParsed == config.SignatureValidationModeVerify {
				return err
			}
		} else {
			R.resetLastSignatureVerifyFailed(entry)
			err = processor.UpdateSignatureCertificate(signatureCert)
			if err != nil {
				return err
			}
		}
	}

	err = R.updateEntry(entry, err, store)
	if err != nil {
		R.deleteEntrySync(identifier)
		return err
	}
	R.logger.Info("finished updating crl " + entry.CRLLoader.GetDescription())
	return nil
}

func (R *Repository) resetLastSignatureVerifyFailed(entry *Entry) {
	entry.entryLock.Lock()
	defer entry.entryLock.Unlock()
	entry.LastUpdateSignatureVerifyFailed = false
	entry.LastUpdateSignature = nil
}

func (R *Repository) setLastSignatureVerifyFailed(entry *Entry, result *crlreader.CRLReadResult) {
	entry.entryLock.Lock()
	defer entry.entryLock.Unlock()
	entry.LastUpdateSignatureVerifyFailed = true
	entry.LastUpdateSignature = result
}

func (R *Repository) getCrlUpdateInformation(entry *Entry, err error) (*core.CRLLocations, *core.CertificateChains, error) {
	entry.entryLock.RLock()
	defer entry.entryLock.RUnlock()
	oldStore := entry.CRLStore
	points, err := oldStore.GetCRLLocations()
	if err != nil {
		return nil, nil, err
	}
	chains, err := R.getStoredCertAsChain(oldStore)
	if err != nil {
		return nil, nil, err
	}
	return points, chains, nil
}

func (R *Repository) updateEntry(entry *Entry, err error, store crlstore.CRLStore) error {
	entry.entryLock.Lock()
	defer entry.entryLock.Unlock()
	err = entry.CRLStore.Update(store)
	if err != nil {
		entry.CRLStore.Close()
		//mark as empty in case someone already acquired the entry and waits for a lock
		entry.CRLStore = nil
	}
	return err
}

func (R *Repository) getStoredCertAsChain(oldStore crlstore.CRLStore) (*core.CertificateChains, error) {
	chains := &core.CertificateChains{
		CertificateChainList: make([]core.CertificateChain, 0),
	}

	cert, err := oldStore.GetCRLSignatureCert()
	if err != nil {
		return chains, nil
	}

	chains = core.NewCertificateChainsFromEntry(cert)
	return chains, nil
}

// verifyCRLSignature finds the certificate that signed the CRL among chains.
//
// Candidates must have the CRL issuer as subject (see core.FindCertificateIssuerCandidates).
// Callers pass issuer chains without the client certificate (core.NewIssuerCertificateChains),
// configured trusted signature certificates, or the stored signer of an earlier version.
// A missing cRLSign key usage is only logged, because some CAs sign CRLs without it.
func (R *Repository) verifyCRLSignature(result *crlreader.CRLReadResult, chains *core.CertificateChains) (*core.CertificateChainEntry, error) {
	certCandidates, err := core.FindCertificateIssuerCandidates(result.Issuer, result.CRLExtensions, result.HashAndVerifyStrategy.VerifyStrategy.GetAlgorithmID(), chains)
	if err != nil {
		return nil, err
	}
	if len(certCandidates) == 0 {
		return nil, errors.New("can not find CRL issuer certificate")
	}

	var signatureCert *core.CertificateChainEntry
	crlVerified := false
	for _, certCandidate := range certCandidates {
		strategies := result.HashAndVerifyStrategy
		err := strategies.VerifyStrategy.VerifySignature(strategies.HashStrategy, certCandidate.Certificate.PublicKey, result.CalculatedSignature, result.Signature.Bytes)
		if err == nil {
			crlVerified = true
			signatureCert = certCandidate
			break
		}
	}
	if crlVerified == false {
		return nil, errors.New("can not verify CRL signature with given issuer certificates")
	}
	signer := signatureCert.Certificate
	if signer.KeyUsage != 0 && signer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		R.logger.Warn("crl signer certificate has a key usage without crlSign, the crl is accepted anyway",
			zap.String("signer", signer.Subject.String()))
	}
	return signatureCert, nil
}

func (R *Repository) DeleteTempFilesIfExist() {
	repoDirBasePath, err := os.Stat(R.crlConfig.WorkDir)
	if err != nil {
		R.logger.Warn(fmt.Sprintf("Error while cleaning temp directory %s: %v", R.crlConfig.WorkDir, err))
	}
	err = filepath.Walk(R.crlConfig.WorkDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !os.SameFile(info, repoDirBasePath) {
			R.deleteIfTempFileOrDir(path, info)
		}
		if info.IsDir() && !os.SameFile(info, repoDirBasePath) {
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		R.logger.Warn(fmt.Sprintf("Error while cleaning temp directory %s: %v", R.crlConfig.WorkDir, err))
	}
}

func (R *Repository) deleteIfTempFileOrDir(path string, info os.FileInfo) {
	matchString, err := regexp.MatchString("^crl_.*\\_tmp$", info.Name())
	if err != nil {
		//this can only happen if regex pattern is wrong
		panic(err)
	}
	if matchString {
		err := os.RemoveAll(path)
		if err != nil {
			R.logger.Warn(fmt.Sprintf("Error while removing temp file %s: %v", path, err))
		}
	}
}

func (R *Repository) getEntrySync(identifier string) *Entry {
	R.crlRepositoryLock.RLock()
	defer R.crlRepositoryLock.RUnlock()
	return R.crlRepository[identifier]
}

func (R *Repository) deleteEntrySync(identifier string) {
	R.crlRepositoryLock.Lock()
	defer R.crlRepositoryLock.Unlock()
	delete(R.crlRepository, identifier)
}

var errCRLNotLoaded = errors.New("crl is not loaded")

func (R *Repository) checkEntryLoadedAndFresh(identifier string) error {
	entry := R.getEntrySync(identifier)
	if entry == nil {
		return errCRLNotLoaded
	}
	entry.entryLock.RLock()
	defer entry.entryLock.RUnlock()
	if !entry.Loaded || entry.CRLStore == nil {
		return errCRLNotLoaded
	}
	metaInfo, err := entry.CRLStore.GetCRLMetaInfo()
	if err != nil {
		return fmt.Errorf("crl has no meta info: %w", err)
	}
	return checkCRLFreshness(metaInfo, time.Now())
}

func (R *Repository) loadActively(entry *Entry, chains *core.CertificateChains, crlLocations *core.CRLLocations) error {
	entry.entryLock.Lock()
	defer entry.entryLock.Unlock()
	//check again after getting write lock if entry is still not loaded
	if entry.Loaded == false {
		err := entry.CRLStore.UpdateCRLLocations(crlLocations)
		if err != nil {
			return err
		}
		return R.loadCRL(entry, chains)
	}
	return nil
}

func (R *Repository) entryChains(entry *Entry) *core.CertificateChains {
	entry.entryLock.RLock()
	defer entry.entryLock.RUnlock()
	return entry.Chains
}

// LoadOrUpdateCRL loads the CRL with the given identifier if it is not loaded yet, or updates
// it if it is (for example from persistent storage). The download does not block handshakes.
func (R *Repository) LoadOrUpdateCRL(identifier string, chains *core.CertificateChains) error {
	entry := R.getEntrySync(identifier)
	if entry == nil {
		return errCRLNotLoaded
	}
	if !R.isEntryLoaded(entry) {
		return R.loadCRLDetached(entry, chains)
	}
	return R.updateCrlEntry(entry, chains)
}

// IsLoaded reports whether the CRL with the given identifier is loaded.
func (R *Repository) IsLoaded(identifier string) bool {
	entry := R.getEntrySync(identifier)
	return entry != nil && R.isEntryLoaded(entry)
}

// CheckLoadedAndFresh returns an error if the CRL with the given identifier is not loaded or
// not fresh (see checkCRLFreshness).
func (R *Repository) CheckLoadedAndFresh(identifier string) error {
	return R.checkEntryLoadedAndFresh(identifier)
}

func (R *Repository) UpdateCRL(crlLocations *core.CRLLocations, chains *core.CertificateChains) error {
	loader, err := R.crlLoaderFactory.CreatePreferredCrlLoader(crlLocations, R.logger)
	if err != nil {
		return err
	}
	identifier, err := loader.GetCRLLocationIdentifier()
	if err != nil {
		return fmt.Errorf("could not calculate crl location identifier: %v", err)
	}
	entry := R.getEntrySync(identifier)
	if entry != nil {
		err := R.updateCrlEntry(entry, chains)
		if err != nil {
			return err
		}
	}
	return nil
}

func (R *Repository) Close() {
	R.crlRepositoryLock.Lock()
	defer R.crlRepositoryLock.Unlock()
	for id, entry := range R.crlRepository {
		if entry != nil {
			R.closeRepositoryEntry(entry, id)
		}
	}
}

func (R *Repository) closeRepositoryEntry(entry *Entry, id string) {
	entry.entryLock.Lock()
	defer entry.entryLock.Unlock()
	if entry.CRLStore != nil {
		entry.CRLStore.Close()
	}
	delete(R.crlRepository, id) // deleting while ranging over the map in Close is allowed in Go
}
