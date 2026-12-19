package crlstore

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// age sets the modification time of path and its direct children into the past.
func age(t *testing.T, path string, by time.Duration) {
	old := time.Now().Add(-by)
	if entries, err := os.ReadDir(path); err == nil {
		for _, entry := range entries {
			require.NoError(t, os.Chtimes(filepath.Join(path, entry.Name()), old, old))
		}
	}
	require.NoError(t, os.Chtimes(path, old, old))
}

func TestDeleteLeftoverTempEntries(t *testing.T) {
	dir := t.TempDir()
	oldDir := filepath.Join(dir, "crl_1234_tmp")
	require.NoError(t, os.MkdirAll(filepath.Join(oldDir, "db"), 0700))
	age(t, oldDir, 2*LeftoverMinAge)
	oldFile := filepath.Join(dir, "crl_5678_tmp")
	require.NoError(t, os.WriteFile(oldFile, []byte("x"), 0600))
	age(t, oldFile, 2*LeftoverMinAge)
	running := filepath.Join(dir, "crl_running_tmp")
	require.NoError(t, os.WriteFile(running, []byte("x"), 0600))
	store := filepath.Join(dir, "0123abcd")
	require.NoError(t, os.MkdirAll(store, 0700))
	age(t, store, 2*LeftoverMinAge)

	DeleteLeftoverTempEntries(dir, zap.NewNop())

	assert.NoDirExists(t, oldDir)
	assert.NoFileExists(t, oldFile)
	assert.FileExists(t, running, "a download that is still being written is kept")
	assert.DirExists(t, store, "stores are kept")
}

func TestDeleteLeftoverTempEntriesKeepsDirectoryWithRecentFiles(t *testing.T) {
	dir := t.TempDir()
	building := filepath.Join(dir, "crl_building_tmp")
	require.NoError(t, os.MkdirAll(building, 0700))
	age(t, building, 2*LeftoverMinAge)
	// a database that is still being built adds files, the directory itself may look old
	require.NoError(t, os.WriteFile(filepath.Join(building, "000001.log"), []byte("x"), 0600))
	old := time.Now().Add(-2 * LeftoverMinAge)
	require.NoError(t, os.Chtimes(building, old, old))

	DeleteLeftoverTempEntries(dir, zap.NewNop())

	assert.DirExists(t, building)
}

func TestDeleteLeftoverTempEntriesMissingDir(t *testing.T) {
	assert.NotPanics(t, func() { DeleteLeftoverTempEntries(filepath.Join(t.TempDir(), "missing"), zap.NewNop()) })
}

func TestLevelDbStoreMarksItsConfigurationDirectory(t *testing.T) {
	workDir := t.TempDir()
	factory := LevelDbStoreFactory{Serializer: ASN1Serializer{}, BasePath: workDir, Logger: zap.NewNop(), ConfigHash: "confighash"}
	store, err := factory.CreateStore("identifier", false)
	require.NoError(t, err)
	defer store.Close()

	assert.FileExists(t, filepath.Join(workDir, "confighash", StorageMarker))
	assert.True(t, IsStorageDir(filepath.Join(workDir, "confighash")))
}

func TestIsStorageDir(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tests := []struct {
		name  string
		setup func(dir string)
		want  bool
	}{
		{"marker", func(dir string) { _ = os.WriteFile(filepath.Join(dir, StorageMarker), nil, 0600) }, true},
		{"legacy database without marker", func(dir string) {
			_ = os.MkdirAll(filepath.Join(dir, id), 0700)
			_ = os.WriteFile(filepath.Join(dir, id, "CURRENT"), []byte("x"), 0600)
		}, true},
		{"legacy database with a temporary copy", func(dir string) {
			_ = os.MkdirAll(filepath.Join(dir, id), 0700)
			_ = os.WriteFile(filepath.Join(dir, id, "CURRENT"), []byte("x"), 0600)
			_ = os.MkdirAll(filepath.Join(dir, "crl_1_tmp"), 0700)
		}, true},
		{"empty", func(string) {}, false},
		{"foreign file", func(dir string) { _ = os.WriteFile(filepath.Join(dir, "data"), []byte("x"), 0600) }, false},
		{"subdirectory without database", func(dir string) { _ = os.MkdirAll(filepath.Join(dir, id), 0700) }, false},
		{"foreign subdirectory next to a database", func(dir string) {
			_ = os.MkdirAll(filepath.Join(dir, id), 0700)
			_ = os.WriteFile(filepath.Join(dir, id, "CURRENT"), []byte("x"), 0600)
			_ = os.MkdirAll(filepath.Join(dir, "photos"), 0700)
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(dir)
			assert.Equal(t, tt.want, IsStorageDir(dir))
		})
	}
	assert.False(t, IsStorageDir(filepath.Join(t.TempDir(), "missing")))
}
