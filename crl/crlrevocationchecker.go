package crl

import (
	"crypto/x509"
	"fmt"
	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/core"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlrepository"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
	"go.uber.org/zap"
	"log"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"
)

type CRLRevocationChecker struct {
	crlRepository   *crlrepository.Repository
	crlConfig       *config.CRLConfigParsed
	logger          *zap.Logger
	crlUpdateTicker *time.Ticker
	crlUpdateStop   chan struct{}
	// predefinedCRLs holds the identifiers and descriptions of the CRLs from crl_urls and crl_files
	predefinedCRLs []predefinedCRL
	// retryStop stops the retry of predefined CRLs that could not be loaded
	retryStop chan struct{}
	stopOnce  sync.Once
	// updateMutex serializes the CRL updates and loads of this checker. It is per checker, so the
	// updates of different configurations don't wait for or skip each other.
	updateMutex sync.Mutex
	// lastUpdateFinished is when the last regular update of this checker finished (guarded by updateMutex)
	lastUpdateFinished time.Time
}

type predefinedCRL struct {
	identifier  string
	description string
}

func (c *CRLRevocationChecker) IsRevoked(clientCertificate *x509.Certificate, verifiedChains [][]*x509.Certificate) (*core.RevocationStatus, error) {
	if c.crlConfig.PredefinedCRLStrict {
		// predefined CRLs apply to all client certificates, so while one of them can't be used
		// no certificate can be checked completely
		for _, predefined := range c.predefinedCRLs {
			if err := c.crlRepository.CheckLoadedAndFresh(predefined.identifier); err != nil {
				return nil, fmt.Errorf("predefined CRL %s can not be used (predefined_crl_strict): %w", predefined.description, err)
			}
		}
	}

	var locations *core.CRLLocations
	if len(clientCertificate.CRLDistributionPoints) > 0 {
		// the client certificate itself must never count as a CRL signer
		chains := core.NewIssuerCertificateChains(verifiedChains, c.crlConfig.TrustedSignatureCerts)
		locations = &core.CRLLocations{CRLDistributionPoints: clientCertificate.CRLDistributionPoints}
		added, err := c.crlRepository.AddCRL(locations, chains)
		if err != nil {
			c.logger.Warn("Failed to add CRL from CDP", zap.Strings("cdp", clientCertificate.CRLDistributionPoints), zap.Error(err))
		} else {
			if added && c.crlConfig.CDPConfigParsed.CRLFetchModeParsed == config.CRLFetchModeBackground {
				go c.updateCRLs(true)
			}
		}
	}

	revoked, err := c.crlRepository.IsRevoked(clientCertificate, locations)
	return revoked, err
}

// Provision creates the CRL repository and registers the predefined CRLs (crl_urls, crl_files).
//
// Errors in the configuration, such as an invalid URL or a storage that can't be created, are
// returned. A predefined CRL that can't be loaded (server unreachable, file missing) is not an
// error: Caddy must start even if the network is not up yet. It is logged and retried every
// predefined_crl_retry_interval, and with predefined_crl_strict connections are denied until
// it is loaded.
func (c *CRLRevocationChecker) Provision(crlConfig *config.CRLConfigParsed, logger *zap.Logger, configHash string) error {
	c.crlConfig = crlConfig
	c.logger = logger
	storeType := crlstore.Map
	if crlConfig.StorageTypeParsed == config.Disk {
		storeType = crlstore.LevelDB
	}
	logger.Info("creating crl repository of type " + crlstore.StoreTypeToString(storeType))
	err, repository := crlrepository.NewCRLRepository(c.logger.Named("revocation"), crlConfig, storeType, configHash)
	if err != nil {
		return err
	}
	c.crlRepository = repository
	c.crlRepository.DeleteTempFilesIfExist()
	if storeType == crlstore.LevelDB {
		// databases left behind by an interrupted update of this configuration; no update of
		// this configuration runs yet, and a configuration directory belongs to one checker
		crlstore.DeleteLeftoverTempEntries(filepath.Join(crlConfig.WorkDir, configHash), logger)
	}

	logger.Info("creating crl certificate chains")
	chains := core.NewCertificateChains(nil, crlConfig.TrustedSignatureCerts)
	logger.Info("adding crl entries from crl_urls and crl_files config")
	var locations []*core.CRLLocations
	for _, crlURL := range crlConfig.CRLUrls {
		locations = append(locations, &core.CRLLocations{CRLUrl: crlURL})
	}
	for _, crlFile := range crlConfig.CRLFiles {
		locations = append(locations, &core.CRLLocations{CRLFile: crlFile})
	}
	err = c.registerPredefinedCRLs(locations, chains)
	if err != nil {
		return err
	}
	if len(c.predefinedCRLs) > 0 {
		// load in the background, so that Caddy never waits for the network during startup
		c.startPredefinedCRLLoading(chains)
	}

	logger.Info("Initializing CRL update ticker")
	c.initCRLUpdateTicker()
	return nil
}

func (c *CRLRevocationChecker) registerPredefinedCRLs(locations []*core.CRLLocations, chains *core.CertificateChains) error {
	for _, location := range locations {
		description := location.CRLUrl + location.CRLFile
		identifier, _, err := c.crlRepository.RegisterCRL(location, chains)
		if err != nil {
			return fmt.Errorf("could not add predefined crl %s: %w", description, err)
		}
		c.predefinedCRLs = append(c.predefinedCRLs, predefinedCRL{identifier: identifier, description: description})
	}
	return nil
}

// loadPredefinedCRLs loads or updates every predefined CRL once and returns the ones that are
// still not loaded.
func (c *CRLRevocationChecker) loadPredefinedCRLs(chains *core.CertificateChains) []predefinedCRL {
	// serialize with the regular CRL updates
	c.updateMutex.Lock()
	defer c.updateMutex.Unlock()
	var pending []predefinedCRL
	for _, predefined := range c.predefinedCRLs {
		c.logger.Info("loading crl from location " + predefined.description)
		err := c.crlRepository.LoadOrUpdateCRL(predefined.identifier, chains)
		if c.crlRepository.IsLoaded(predefined.identifier) {
			if err != nil {
				// loaded before, e.g. from persistent storage; the regular update retries
				c.logger.Warn("could not update predefined crl, using the stored version",
					zap.String("crl", predefined.description), zap.Error(err))
			}
			continue
		}
		c.logger.Warn("predefined crl could not be loaded during startup, it is retried every "+c.crlConfig.PredefinedCRLRetryInterval.String(),
			zap.String("crl", predefined.description),
			zap.Bool("connections_denied_until_loaded", c.crlConfig.PredefinedCRLStrict),
			zap.Error(err))
		pending = append(pending, predefined)
	}
	return pending
}

// startPredefinedCRLLoading loads the predefined CRLs in the background. Those that fail are
// retried every predefined_crl_retry_interval until all of them are loaded or the checker is
// cleaned up.
func (c *CRLRevocationChecker) startPredefinedCRLLoading(chains *core.CertificateChains) {
	c.retryStop = make(chan struct{})
	stop := c.retryStop
	interval := c.crlConfig.PredefinedCRLRetryInterval
	go func() {
		defer func() {
			if err := recover(); err != nil {
				log.Printf("[PANIC] predefined crl retry: %v\n%s", err, debug.Stack())
			}
		}()
		pending := c.loadPredefinedCRLs(chains)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for len(pending) > 0 {
			select {
			case <-stop:
				return
			case <-ticker.C:
				pending = c.retryPredefinedCRLs(pending, chains)
			}
		}
	}()
}

func (c *CRLRevocationChecker) retryPredefinedCRLs(pending []predefinedCRL, chains *core.CertificateChains) []predefinedCRL {
	// serialize with the regular CRL updates
	c.updateMutex.Lock()
	defer c.updateMutex.Unlock()
	var stillPending []predefinedCRL
	for _, predefined := range pending {
		var err error
		if !c.crlRepository.IsLoaded(predefined.identifier) {
			// the regular update may have loaded it in the meantime
			err = c.crlRepository.LoadOrUpdateCRL(predefined.identifier, chains)
		}
		if c.crlRepository.IsLoaded(predefined.identifier) {
			c.logger.Info("predefined crl loaded", zap.String("crl", predefined.description))
			continue
		}
		c.logger.Warn("predefined crl could not be loaded, retrying in "+c.crlConfig.PredefinedCRLRetryInterval.String(),
			zap.String("crl", predefined.description), zap.Error(err))
		stillPending = append(stillPending, predefined)
	}
	return stillPending
}

func (c *CRLRevocationChecker) Cleanup() error {
	c.stopOnce.Do(func() {
		if c.retryStop != nil {
			close(c.retryStop)
		}
		if c.crlUpdateStop != nil {
			close(c.crlUpdateStop)
		}
	})
	if c.crlUpdateTicker != nil {
		c.crlUpdateTicker.Stop()
	}
	if c.crlRepository != nil {
		c.crlRepository.Close()
	}
	return nil
}

func (c *CRLRevocationChecker) initCRLUpdateTicker() {
	parsed := c.crlConfig.UpdateIntervalParsed
	c.crlUpdateTicker = time.NewTicker(parsed)
	c.crlUpdateStop = make(chan struct{})
	ticker := c.crlUpdateTicker
	stop := c.crlUpdateStop
	go func() {
		defer func() {
			if err := recover(); err != nil {
				log.Printf("[PANIC] crl updater: %v\n%s", err, debug.Stack())
			}
		}()
		c.updateCRLs(false)
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				go c.updateCRLs(false)
			}
		}
	}()

}
func (c *CRLRevocationChecker) updateCRLs(forceUpdate bool) {
	c.updateMutex.Lock()
	defer c.updateMutex.Unlock()

	// If crl update was recently done, don't do it again for now. Although the ticker
	// drops missed ticks for us, config reloads discard the old ticker and replace it
	// with a new one, possibly invoking a cleaning to happen again too soon.
	// (We divide the interval by 2 because the crl update takes non-zero time,
	// and we don't want to skip crl updates if we don't have to; whereas if a crl update
	// took the entire interval, we'd probably want to skip the next one, so we aren't
	// constantly updating. This allows crl updates to take up to half the interval's
	// duration before we decide to skip the next one.)
	if !forceUpdate && c.updateWasRecentlyFinished() {
		return
	}
	defer func() {
		// mark when crl update was last finished
		c.lastUpdateFinished = time.Now()
	}()

	c.crlRepository.UpdateCRLs()
}

func (c *CRLRevocationChecker) updateWasRecentlyFinished() bool {
	return !c.lastUpdateFinished.IsZero() && (time.Since(c.lastUpdateFinished) < c.crlConfig.UpdateIntervalParsed/2)
}
