package crlstore

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestDeleteLeftoverTempEntries(t *testing.T) {
	dir := t.TempDir()
	tempDir := filepath.Join(dir, "crl_1234_tmp")
	require.NoError(t, os.MkdirAll(filepath.Join(tempDir, "db"), 0700))
	tempFile := filepath.Join(dir, "crl_5678_tmp")
	require.NoError(t, os.WriteFile(tempFile, []byte("x"), 0600))
	store := filepath.Join(dir, "0123abcd")
	require.NoError(t, os.MkdirAll(store, 0700))

	DeleteLeftoverTempEntries(dir, zap.NewNop())

	assert.NoDirExists(t, tempDir)
	assert.NoFileExists(t, tempFile)
	assert.DirExists(t, store, "stores are kept")
}

func TestDeleteLeftoverTempEntriesMissingDir(t *testing.T) {
	assert.NotPanics(t, func() { DeleteLeftoverTempEntries(filepath.Join(t.TempDir(), "missing"), zap.NewNop()) })
}
