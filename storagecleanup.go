package revocation

import (
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sync"
	"time"

	"go.uber.org/zap"
)

var (
	// storageCleanupDelay is the time after startup until unused storage is first removed. By
	// then Caddy has provisioned all configurations, so none of them looks unused.
	storageCleanupDelay = 5 * time.Minute
	// storageCleanupInterval is how often unused storage is removed afterwards, like Caddy's
	// own storage cleaning.
	storageCleanupInterval = 24 * time.Hour
	// configDirPattern matches the directories of configurations in a work dir (the hex SHA-256
	// config hash). Nothing else in a work dir is ever removed.
	configDirPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	storageCleanupOnce sync.Once
)

// startStorageCleanup starts the periodic removal of unused configuration directories once per
// process.
func (c *RevocationCheckerRepository) startStorageCleanup(logger *zap.Logger) {
	storageCleanupOnce.Do(func() {
		go func() {
			defer func() {
				if err := recover(); err != nil {
					log.Printf("[PANIC] revocation storage cleanup: %v\n%s", err, debug.Stack())
				}
			}()
			time.Sleep(storageCleanupDelay)
			c.cleanUnusedStorage(logger)
			ticker := time.NewTicker(storageCleanupInterval)
			defer ticker.Stop()
			for range ticker.C {
				c.cleanUnusedStorage(logger)
			}
		}()
	})
}

// cleanUnusedStorage removes the directories of configurations that no active configuration
// uses any more, in the work dirs of all active configurations. With storage_type disk every
// change of a revocation configuration creates a new directory work_dir/<config hash>, which
// contains the CRL databases of that configuration.
//
// Directories of active configurations are never removed, so CRLs stored on disk survive
// restarts. A work dir must not be shared by several Caddy instances: the directories of the
// other instances would look unused. The worst case of removing a directory too early is that
// its CRLs are downloaded again.
func (c *RevocationCheckerRepository) cleanUnusedStorage(logger *zap.Logger) {
	// hold the lock for the whole run, so that no configuration is provisioned in a directory
	// while it is being removed
	c.repositoryMutex.Lock()
	defer c.repositoryMutex.Unlock()

	active := make(map[string]bool)
	workDirs := make(map[string]bool)
	for hash, entry := range c.crlRevocationCheckerRepository {
		active[hash] = true
		if entry == nil || entry.ParsedRevocationConfig == nil {
			continue
		}
		if crlConfig := entry.ParsedRevocationConfig.CRLConfigParsed; crlConfig != nil && crlConfig.WorkDir != "" {
			workDirs[filepath.Clean(crlConfig.WorkDir)] = true
		}
	}

	for workDir := range workDirs {
		entries, err := os.ReadDir(workDir)
		if err != nil {
			logger.Warn("could not read crl work dir to remove unused storage", zap.String("work_dir", workDir), zap.Error(err))
			continue
		}
		for _, dirEntry := range entries {
			name := dirEntry.Name()
			if !dirEntry.IsDir() || !configDirPattern.MatchString(name) || active[name] {
				continue
			}
			path := filepath.Join(workDir, name)
			if err := os.RemoveAll(path); err != nil {
				logger.Warn("could not remove unused crl storage", zap.String("path", path), zap.Error(err))
				continue
			}
			logger.Info("removed crl storage of a configuration that is no longer used", zap.String("path", path))
		}
	}
}
