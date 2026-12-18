package crlstore

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"go.uber.org/zap"
)

// tempNamePattern matches temporary files and directories: downloads in the work dir, and
// leveldb databases that are being built or replaced in a configuration's directory.
var tempNamePattern = regexp.MustCompile(`^crl_.*_tmp$`)

// IsTempName reports whether name is the name of a temporary CRL file or directory.
func IsTempName(name string) bool {
	return tempNamePattern.MatchString(name)
}

// DeleteLeftoverTempEntries removes temporary files and directories directly inside dir, for
// example databases left behind by an update that was interrupted or whose old copy could not
// be deleted. It must only be called while no update writes into dir. A missing dir is fine.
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
		if err := os.RemoveAll(path); err != nil {
			logger.Warn("could not remove temporary crl file", zap.String("path", path), zap.Error(err))
			continue
		}
		logger.Info("removed leftover temporary crl file", zap.String("path", path))
	}
}
