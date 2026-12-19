package revocation

import (
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sync"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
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
	// leftovers of interrupted downloads and updates are removed at startup only once they are an
	// hour old; in a crash loop they could pile up, so they are removed here too
	for _, dir := range c.leftoverDirs() {
		crlstore.DeleteLeftoverTempEntries(dir, logger)
	}
	for _, path := range c.detachUnusedStorage(logger) {
		// outside the lock: removing large databases takes a while, and handshakes need the lock
		if err := os.RemoveAll(path); err != nil {
			// it has a temporary name, so it is removed as a leftover later
			logger.Warn("could not remove unused crl storage", zap.String("path", path), zap.Error(err))
			continue
		}
		logger.Info("removed crl storage of a configuration that is no longer used", zap.String("path", path))
	}
}

// detachUnusedStorage renames the unused configuration directories to temporary names while
// holding the lock, so that no configuration can be provisioned in a directory that is being
// removed, and returns their new paths. Renaming is fast, the removal happens afterwards.
func (c *RevocationCheckerRepository) detachUnusedStorage(logger *zap.Logger) []string {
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

	var detached []string
	for workDir := range workDirs {
		detached = append(detached, detachUnusedStorageIn(workDir, active, logger)...)
	}
	return detached
}

// detachUnusedStorageIn renames the configuration directories in workDir that were created by
// this plugin and are not active, and returns their new paths.
func detachUnusedStorageIn(workDir string, active map[string]bool, logger *zap.Logger) []string {
	entries, err := os.ReadDir(workDir)
	if err != nil {
		logger.Warn("could not read crl work dir to remove unused storage", zap.String("work_dir", workDir), zap.Error(err))
		return nil
	}
	var detached []string
	for _, dirEntry := range entries {
		name := dirEntry.Name()
		if !dirEntry.IsDir() || !configDirPattern.MatchString(name) || active[name] {
			continue
		}
		path := filepath.Join(workDir, name)
		if !crlstore.IsStorageDir(path) {
			// not created by this plugin, for example another program in a shared directory
			continue
		}
		// a name the leftover removal recognizes, in case the removal below fails
		removing := filepath.Join(workDir, "crl_unused_"+name+"_tmp")
		if err := os.Rename(path, removing); err != nil {
			logger.Warn("could not remove unused crl storage", zap.String("path", path), zap.Error(err))
			continue
		}
		detached = append(detached, removing)
	}
	return detached
}

// leftoverDirs returns the work dirs of the active configurations and their configuration
// directories, where temporary files of downloads and updates are created.
func (c *RevocationCheckerRepository) leftoverDirs() []string {
	c.repositoryMutex.RLock()
	defer c.repositoryMutex.RUnlock()
	seen := make(map[string]bool)
	var dirs []string
	add := func(dir string) {
		if !seen[dir] {
			seen[dir] = true
			dirs = append(dirs, dir)
		}
	}
	for hash, entry := range c.crlRevocationCheckerRepository {
		if entry == nil || entry.ParsedRevocationConfig == nil || entry.ParsedRevocationConfig.CRLConfigParsed == nil {
			continue
		}
		workDir := entry.ParsedRevocationConfig.CRLConfigParsed.WorkDir
		if workDir == "" {
			continue
		}
		add(filepath.Clean(workDir))
		add(filepath.Join(filepath.Clean(workDir), hash))
	}
	return dirs
}
