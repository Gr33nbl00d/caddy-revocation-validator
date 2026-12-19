package crlstore

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"go.uber.org/zap"
)

// tempNamePattern matches temporary files and directories: downloads in the work dir, and
// leveldb databases that are being built or replaced in a configuration's directory.
var tempNamePattern = regexp.MustCompile(`^crl_.*_tmp$`)

// IsTempName reports whether name is the name of a temporary CRL file or directory.
func IsTempName(name string) bool {
	return tempNamePattern.MatchString(name)
}

// LeftoverMinAge is how long a temporary file or directory must not have been modified before
// DeleteLeftoverTempEntries removes it. Downloads and updates that are still running keep
// writing, so they are never removed, also not those of another configuration or of a
// "caddy validate" next to a running Caddy.
var LeftoverMinAge = time.Hour

// DeleteLeftoverTempEntries removes temporary files and directories directly inside dir that
// have not been modified for LeftoverMinAge, for example downloads or databases left behind by
// an update that was interrupted or whose old copy could not be deleted. A missing dir is fine.
func DeleteLeftoverTempEntries(dir string, logger *zap.Logger) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			logger.Warn("could not read directory to remove temporary crl files", zap.String("dir", dir), zap.Error(err))
		}
		return
	}
	for _, entry := range entries {
		if !IsTempName(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if time.Since(lastModified(path)) < LeftoverMinAge {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			logger.Warn("could not remove temporary crl file", zap.String("path", path), zap.Error(err))
			continue
		}
		logger.Info("removed leftover temporary crl file", zap.String("path", path))
	}
}

// lastModified returns the newest modification time of path and, for a directory, of its
// direct children (a database being built keeps adding and changing files in its directory).
func lastModified(path string) time.Time {
	info, err := os.Stat(path)
	if err != nil {
		return time.Now()
	}
	newest := info.ModTime()
	if !info.IsDir() {
		return newest
	}
	children, err := os.ReadDir(path)
	if err != nil {
		return time.Now()
	}
	for _, child := range children {
		if childInfo, err := child.Info(); err == nil && childInfo.ModTime().After(newest) {
			newest = childInfo.ModTime()
		}
	}
	return newest
}
