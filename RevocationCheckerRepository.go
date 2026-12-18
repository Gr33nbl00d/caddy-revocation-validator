package revocation

import (
	"crypto/x509"
	"errors"
	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
	"sync"
)

type RevocationCheckerEntry struct {
	RevocationChecker      *RevocationChecker
	usageCount             int
	ParsedRevocationConfig *ParsedRevocationConfig
}

func (e *RevocationCheckerEntry) IncreaseUsageCount() int {
	e.usageCount++
	return e.usageCount
}

func (e *RevocationCheckerEntry) DecreaseUsageCount() int {
	e.usageCount--
	return e.usageCount
}

type RevocationCheckerRepository struct {
	crlRevocationCheckerRepository map[string]*RevocationCheckerEntry
	repositoryMutex                *sync.RWMutex
}

func (c *RevocationCheckerRepository) Provision(ctx caddy.Context, logger *zap.Logger, config *ParsedRevocationConfig) error {
	c.repositoryMutex.Lock()
	defer c.repositoryMutex.Unlock()
	entry := c.crlRevocationCheckerRepository[config.ConfigHash]
	if entry == nil {
		logger.Info("starting provision of revocation config id: " + config.ConfigHash)
		checker := &RevocationChecker{}
		err := checker.Provision(ctx, logger, config)
		if err != nil {
			return err
		}
		entry = &RevocationCheckerEntry{checker, 0, config}
		c.crlRevocationCheckerRepository[config.ConfigHash] = entry
	}
	entry.IncreaseUsageCount()
	c.startStorageCleanup(logger)
	return nil
}

func (c *RevocationCheckerRepository) Cleanup(config *ParsedRevocationConfig) error {
	c.repositoryMutex.Lock()
	defer c.repositoryMutex.Unlock()
	entry := c.crlRevocationCheckerRepository[config.ConfigHash]
	if entry != nil {
		count := entry.DecreaseUsageCount()
		if count == 0 {
			// remove the entry even if cleanup fails, so that a later configuration with the
			// same hash never reuses a checker that was already shut down
			delete(c.crlRevocationCheckerRepository, config.ConfigHash)
			err := entry.RevocationChecker.Cleanup()
			if err != nil {
				return err
			}
		}
		// the storage directory is kept, so CRLs on disk survive restarts (Caddy also calls
		// Cleanup on shutdown); unused directories are removed by cleanUnusedStorage
	}
	return nil
}

func (c *RevocationCheckerRepository) VerifyClientCertificate(config *ParsedRevocationConfig, certs [][]byte, chains [][]*x509.Certificate) error {
	entry := c.getEntrySynced(config)
	if entry == nil {
		return errors.New("invalid state no RevocationCheckRepository found")
	}
	return entry.RevocationChecker.VerifyClientCertificate(certs, chains)
}

func (c *RevocationCheckerRepository) getEntrySynced(config *ParsedRevocationConfig) *RevocationCheckerEntry {
	c.repositoryMutex.RLock()
	defer c.repositoryMutex.RUnlock()
	entry := c.crlRevocationCheckerRepository[config.ConfigHash]
	return entry
}

var RevocationCheckerRepositoryInstance *RevocationCheckerRepository = &RevocationCheckerRepository{make(map[string]*RevocationCheckerEntry), &sync.RWMutex{}}
