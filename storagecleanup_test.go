package revocation

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/gr33nbl00d/caddy-revocation-validator/config"
	"github.com/gr33nbl00d/caddy-revocation-validator/crl/crlstore"
	"github.com/gr33nbl00d/caddy-revocation-validator/testhelper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func hashName(c byte) string { return strings.Repeat(string(c), 64) }

func mkdir(t *testing.T, parts ...string) string {
	path := filepath.Join(parts...)
	require.NoError(t, os.MkdirAll(path, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(path, "data"), []byte("x"), 0600))
	return path
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestCleanUnusedStorage(t *testing.T) {
	diskDir, memoryDir := t.TempDir(), t.TempDir()
	activeDisk, activeMemory := hashName('a'), hashName('b')
	repository := &RevocationCheckerRepository{
		crlRevocationCheckerRepository: map[string]*RevocationCheckerEntry{
			activeDisk:   {usageCount: 1, ParsedRevocationConfig: &ParsedRevocationConfig{ConfigHash: activeDisk, CRLConfigParsed: &config.CRLConfigParsed{WorkDir: diskDir}}},
			activeMemory: {usageCount: 1, ParsedRevocationConfig: &ParsedRevocationConfig{ConfigHash: activeMemory, CRLConfigParsed: &config.CRLConfigParsed{WorkDir: memoryDir}}},
		},
		repositoryMutex: &sync.RWMutex{},
	}
	active := storageDir(t, diskDir, activeDisk)
	activeOfOtherConfig := storageDir(t, diskDir, activeMemory) // a config may use another config's work dir
	unused := storageDir(t, diskDir, hashName('c'))
	unusedInOtherWorkDir := storageDir(t, memoryDir, hashName('d'))
	notAHash := mkdir(t, diskDir, "my-files")
	upperCaseHash := mkdir(t, diskDir, hashName('E'))
	fileWithHashName := filepath.Join(diskDir, hashName('f'))
	require.NoError(t, os.WriteFile(fileWithHashName, []byte("x"), 0600))

	repository.cleanUnusedStorage(zap.NewNop())

	assert.True(t, exists(active), "directories of active configurations are kept")
	assert.True(t, exists(activeOfOtherConfig))
	assert.False(t, exists(unused), "unused configuration directories are removed")
	assert.False(t, exists(unusedInOtherWorkDir), "in the work dirs of all active configurations")
	assert.True(t, exists(notAHash), "anything that is not a configuration directory is kept")
	assert.True(t, exists(upperCaseHash))
	assert.True(t, exists(fileWithHashName))
}

func TestCleanUnusedStorageKeepsProvisionedDiskStorage(t *testing.T) {
	dir := workDir(t)
	parsed := parse(t, &config.CRLConfig{
		WorkDir:     dir,
		StorageType: "disk",
		CRLFiles:    []string{testhelper.GetTestDataFilePath("crl1.crl")},
	})
	require.NoError(t, RevocationCheckerRepositoryInstance.Provision(caddy.Context{}, zap.NewNop(), parsed))
	defer func() { _ = RevocationCheckerRepositoryInstance.Cleanup(parsed) }()
	own := filepath.Join(dir, parsed.ConfigHash)
	require.True(t, exists(own), "the disk store was created in work_dir/<config hash>")
	stale := storageDir(t, dir, hashName('0'))

	RevocationCheckerRepositoryInstance.cleanUnusedStorage(zap.NewNop())

	assert.True(t, exists(own))
	assert.False(t, exists(stale))
}

func TestCleanUnusedStorageDoesNotHoldTheLockWhileRemoving(t *testing.T) {
	dir := t.TempDir()
	active := hashName('a')
	repository := &RevocationCheckerRepository{
		crlRevocationCheckerRepository: map[string]*RevocationCheckerEntry{
			active: {usageCount: 1, ParsedRevocationConfig: &ParsedRevocationConfig{ConfigHash: active, CRLConfigParsed: &config.CRLConfigParsed{WorkDir: dir}}},
		},
		repositoryMutex: &sync.RWMutex{},
	}
	unused := storageDir(t, dir, hashName('c'))

	detached := repository.detachUnusedStorage(zap.NewNop())

	require.Len(t, detached, 1)
	assert.False(t, exists(unused), "renamed while holding the lock")
	assert.True(t, exists(detached[0]))
	assert.Regexp(t, `crl_unused_c+_tmp$`, detached[0], "a temporary name the leftover removal recognizes")
	assert.True(t, repository.repositoryMutex.TryLock(), "the lock is released before anything is removed")
	repository.repositoryMutex.Unlock()
}

// storageDir creates a configuration directory like the plugin does, with the marker file.
func storageDir(t *testing.T, parts ...string) string {
	path := mkdir(t, parts...)
	require.NoError(t, os.WriteFile(filepath.Join(path, crlstore.StorageMarker), []byte("x"), 0600))
	return path
}

func TestCleanUnusedStorageOnlyRemovesStorageOfThisPlugin(t *testing.T) {
	dir := t.TempDir()
	active := hashName('a')
	repository := &RevocationCheckerRepository{
		crlRevocationCheckerRepository: map[string]*RevocationCheckerEntry{
			active: {usageCount: 1, ParsedRevocationConfig: &ParsedRevocationConfig{ConfigHash: active, CRLConfigParsed: &config.CRLConfigParsed{WorkDir: dir}}},
		},
		repositoryMutex: &sync.RWMutex{},
	}
	foreign := mkdir(t, dir, hashName('b')) // another program uses a 64 hex name too
	// storage of an older plugin version without marker: only leveldb databases
	legacy := filepath.Join(dir, hashName('c'))
	require.NoError(t, os.MkdirAll(filepath.Join(legacy, hashName('d')), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(legacy, hashName('d'), "CURRENT"), []byte("MANIFEST-000001\n"), 0600))
	// a 64 hex directory with a subdirectory that is no database
	lookalike := filepath.Join(dir, hashName('e'))
	require.NoError(t, os.MkdirAll(filepath.Join(lookalike, hashName('f')), 0700))

	repository.cleanUnusedStorage(zap.NewNop())

	assert.True(t, exists(foreign), "a directory without marker is not ours")
	assert.True(t, exists(lookalike), "a directory without marker and without databases is not ours")
	assert.False(t, exists(legacy), "storage of an older version without marker is recognized")
}

func TestCleanUnusedStorageRemovesOldLeftovers(t *testing.T) {
	dir := t.TempDir()
	active := hashName('a')
	repository := &RevocationCheckerRepository{
		crlRevocationCheckerRepository: map[string]*RevocationCheckerEntry{
			active: {usageCount: 1, ParsedRevocationConfig: &ParsedRevocationConfig{ConfigHash: active, CRLConfigParsed: &config.CRLConfigParsed{WorkDir: dir}}},
		},
		repositoryMutex: &sync.RWMutex{},
	}
	old := time.Now().Add(-2 * crlstore.LeftoverMinAge)
	download := filepath.Join(dir, "crl_download_tmp")
	require.NoError(t, os.WriteFile(download, []byte("x"), 0600))
	require.NoError(t, os.Chtimes(download, old, old))
	database := filepath.Join(storageDir(t, dir, active), "crl_update_tmp")
	require.NoError(t, os.MkdirAll(database, 0700))
	require.NoError(t, os.Chtimes(database, old, old))
	running := filepath.Join(dir, "crl_running_tmp")
	require.NoError(t, os.WriteFile(running, []byte("x"), 0600))

	repository.cleanUnusedStorage(zap.NewNop())

	assert.False(t, exists(download), "old download leftover in the work dir")
	assert.False(t, exists(database), "old database leftover in an active configuration directory")
	assert.True(t, exists(running), "a download that is still being written is kept")
}
