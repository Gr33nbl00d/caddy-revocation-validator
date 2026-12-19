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
	// retryStop stops the background work (leftover removal and the predefined CRL watch)
	retryStop  chan struct{}
	stopOnce   sync.Once
	configHash string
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

// IsRevokedByPredefinedCRLs checks the certificate against the predefined CRLs (crl_urls,
// crl_files) only, without CDP CRLs and without network access. They are configured on purpose,
// often to revoke certificates the CA's OCSP responder doesn't know about, so in the prefer_*
// modes they are always checked, also when OCSP has already answered.
func (c *CRLRevocationChecker) IsRevokedByPredefinedCRLs(clientCertificate *x509.Certificate) (*core.RevocationStatus, error) {
	if err := c.checkPredefinedCRLsUsable(); err != nil {
		return nil, err
	}
	identifiers := make([]string, 0, len(c.predefinedCRLs))
	for _, predefined := range c.predefinedCRLs {
		identifiers = append(identifiers, predefined.identifier)
	}
	return c.crlRepository.IsRevokedIn(clientCertificate, identifiers)
}

// checkPredefinedCRLsUsable returns an error with predefined_crl_strict while a predefined CRL
// is not loaded or not fresh: they apply to all client certificates, so while one of them can't
// be used no certificate can be checked completely.
func (c *CRLRevocationChecker) checkPredefinedCRLsUsable() error {
	if !c.crlConfig.PredefinedCRLStrict {
		return nil
	}
	for _, predefined := range c.predefinedCRLs {
		if err := c.crlRepository.CheckLoadedAndFresh(predefined.identifier); err != nil {
			return fmt.Errorf("predefined CRL %s can not be used (predefined_crl_strict): %w", predefined.description, err)
		}
	}
	return nil
}

func (c *CRLRevocationChecker) IsRevoked(clientCertificate *x509.Certificate, verifiedChains [][]*x509.Certificate) (*core.RevocationStatus, error) {
	if err := c.checkPredefinedCRLsUsable(); err != nil {
		return nil, err
	}

	var locations *core.CRLLocations
	if len(clientCertificate.CRLDistributionPoints) > 0 {
		// the client certificate itself must never count as a CRL signer
		chains := core.NewIssuerCertificateChains(verifiedChains, c.crlConfig.TrustedSignatureCerts)
		locations = &core.CRLLocations{CRLDistributionPoints: clientCertificate.CRLDistributionPoints}
		identifier, backgroundLoad, err := c.crlRepository.AddCRL(locations, chains)
		if err != nil {
			c.logger.Warn("Failed to add CRL from CDP", zap.Strings("cdp", clientCertificate.CRLDistributionPoints), zap.Error(err))
		} else if backgroundLoad {
			go c.loadInBackground(identifier)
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
	c.configHash = configHash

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
	// everything with side effects (removing leftovers, loading CRLs) runs in the background, so
	// that Caddy never waits for the network and "caddy validate" next to a running Caddy has
	// nothing to wait for
	c.startBackgroundWork(chains)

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

// startBackgroundWork removes leftover temporary files and then keeps the predefined CRLs
// usable: it loads them right away and afterwards retries every predefined CRL that is not
// loaded or not fresh (see watchPredefinedCRLs).
func (c *CRLRevocationChecker) startBackgroundWork(chains *core.CertificateChains) {
	c.retryStop = make(chan struct{})
	stop := c.retryStop
	go func() {
		defer func() {
			if err := recover(); err != nil {
				log.Printf("[PANIC] predefined crl retry: %v\n%s", err, debug.Stack())
			}
		}()
		c.removeLeftovers()
		if len(c.predefinedCRLs) == 0 {
			return
		}
		watch := make([]predefinedCRLWatch, len(c.predefinedCRLs))
		c.watchPredefinedCRLs(watch, chains, true)
		ticker := time.NewTicker(c.crlConfig.PredefinedCRLRetryInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				c.watchPredefinedCRLs(watch, chains, false)
			}
		}
	}()
}

// removeLeftovers removes temporary files of downloads and updates that were interrupted, for
// example by a crash. Only entries that have not been modified for a while are removed, so that
// a download or update that is still running, in this or another configuration or in a
// "caddy validate" next to a running Caddy, is never touched.
func (c *CRLRevocationChecker) removeLeftovers() {
	c.updateMutex.Lock()
	defer c.updateMutex.Unlock()
	crlstore.DeleteLeftoverTempEntries(c.crlConfig.WorkDir, c.logger)
	if c.crlConfig.StorageTypeParsed == config.Disk {
		crlstore.DeleteLeftoverTempEntries(filepath.Join(c.crlConfig.WorkDir, c.configHash), c.logger)
	}
}

// predefinedCRLWatch is the retry state of one predefined CRL, used only by the background
// goroutine.
type predefinedCRLWatch struct {
	failures    int
	nextAttempt time.Time
}

// watchPredefinedCRLs loads every predefined CRL that is not loaded or not fresh, for example
// because the network was not up at startup, the CA publishes late, or its store was lost in a
// failed update. After each failure the next attempt is delayed twice as long, starting at
// predefined_crl_retry_interval and up to update_interval, so that a permanent problem doesn't
// cause a download every few seconds. On the first run every predefined CRL is loaded or updated.
func (c *CRLRevocationChecker) watchPredefinedCRLs(watch []predefinedCRLWatch, chains *core.CertificateChains, first bool) {
	c.updateMutex.Lock()
	defer c.updateMutex.Unlock()
	now := time.Now()
	for i, predefined := range c.predefinedCRLs {
		state := &watch[i]
		if !first && c.skipWatchedCRL(predefined, state, now) {
			continue
		}
		c.loadWatchedCRL(predefined, state, chains, first)
	}
}

// skipWatchedCRL reports whether the predefined CRL needs no attempt now: it is usable (which
// resets its state), or its next attempt is not due yet.
func (c *CRLRevocationChecker) skipWatchedCRL(predefined predefinedCRL, state *predefinedCRLWatch, now time.Time) bool {
	if c.crlRepository.CheckLoadedAndFresh(predefined.identifier) == nil {
		if state.failures > 0 {
			c.logger.Info("predefined crl is usable again", zap.String("crl", predefined.description))
		}
		*state = predefinedCRLWatch{}
		return true
	}
	return now.Before(state.nextAttempt)
}

// loadWatchedCRL loads or updates the predefined CRL. If it can't be used afterwards, the next
// attempt is delayed according to the number of consecutive failures.
func (c *CRLRevocationChecker) loadWatchedCRL(predefined predefinedCRL, state *predefinedCRLWatch, chains *core.CertificateChains, first bool) {
	if first {
		c.logger.Info("loading crl from location " + predefined.description)
	}
	err := c.crlRepository.LoadOrUpdateCRL(predefined.identifier, chains)
	usable := c.crlRepository.CheckLoadedAndFresh(predefined.identifier)
	if usable == nil {
		if state.failures > 0 {
			c.logger.Info("predefined crl loaded", zap.String("crl", predefined.description))
		} else if err != nil {
			// a stored copy is still usable; the regular update tries again
			c.logger.Warn("could not update predefined crl, using the stored version",
				zap.String("crl", predefined.description), zap.Error(err))
		}
		*state = predefinedCRLWatch{}
		return
	}
	if err == nil {
		err = usable
	}
	state.failures++
	delay := c.retryDelay(state.failures)
	// counted from the end of the attempt, which can take a while (retries, timeouts)
	state.nextAttempt = time.Now().Add(delay)
	message := "predefined crl can not be used, retrying in " + delay.String()
	if first {
		message = "predefined crl could not be loaded during startup, retrying in " + delay.String()
	}
	c.logger.Warn(message,
		zap.String("crl", predefined.description),
		zap.Bool("connections_denied_until_loaded", c.crlConfig.PredefinedCRLStrict),
		zap.Error(err))
}

// retryDelay returns the delay after the given number of consecutive failures:
// predefined_crl_retry_interval, doubled with every further failure, at most update_interval.
func (c *CRLRevocationChecker) retryDelay(failures int) time.Duration {
	delay := c.crlConfig.PredefinedCRLRetryInterval
	limit := c.crlConfig.UpdateIntervalParsed
	if limit < delay {
		limit = delay
	}
	for i := 1; i < failures && delay < limit; i++ {
		delay *= 2
	}
	if delay > limit {
		delay = limit
	}
	return delay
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
		// no update right away: the predefined CRLs are loaded by the background work, and other
		// CRLs are only added by handshakes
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
	// it runs in its own goroutine: a panic must not end the Caddy process
	defer func() {
		if err := recover(); err != nil {
			log.Printf("[PANIC] crl update: %v\n%s", err, debug.Stack())
		}
	}()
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

// loadInBackground loads or reloads one CDP CRL outside of a handshake, serialized with the
// other updates of this checker.
func (c *CRLRevocationChecker) loadInBackground(identifier string) {
	defer func() {
		if err := recover(); err != nil {
			log.Printf("[PANIC] crl background load: %v\n%s", err, debug.Stack())
		}
	}()
	c.updateMutex.Lock()
	defer c.updateMutex.Unlock()
	if err := c.crlRepository.LoadOrUpdateCRL(identifier, nil); err != nil {
		c.logger.Warn("failed to load crl in the background", zap.Error(err))
	}
}
