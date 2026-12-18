package ocsp

import (
	"errors"
	"sync"
	"time"

	"github.com/gr33nbl00d/caddy-revocation-validator/core"
)

var errNotCached = errors.New("not in ocsp cache")

// pruneInterval is how often Add removes expired entries.
const pruneInterval = time.Minute

// responseCache caches OCSP results of one OCSPRevocationChecker.
//
// Each checker has its own cache: an answer is only valid under the configuration that
// validated it (trusted responders, cache durations), so configurations must not share
// entries, and cleaning up one configuration must not touch the cache of another.
type responseCache struct {
	mutex     sync.Mutex
	items     map[string]cacheItem
	lastPrune time.Time
	now       func() time.Time
}

type cacheItem struct {
	status  core.RevocationStatus
	expires time.Time
}

func newResponseCache(now func() time.Time) *responseCache {
	return &responseCache{items: make(map[string]cacheItem), now: now}
}

// Add caches status for lifetime.
func (r *responseCache) Add(key string, lifetime time.Duration, status core.RevocationStatus) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	now := r.now()
	r.items[key] = cacheItem{status: status, expires: now.Add(lifetime)}
	if now.Sub(r.lastPrune) >= pruneInterval {
		for k, item := range r.items {
			if !now.Before(item.expires) {
				delete(r.items, k)
			}
		}
		r.lastPrune = now
	}
}

// Value returns the cached status for key, or errNotCached if there is none or it has expired.
func (r *responseCache) Value(key string) (core.RevocationStatus, error) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	item, ok := r.items[key]
	if !ok {
		return core.RevocationStatus{}, errNotCached
	}
	if !r.now().Before(item.expires) {
		delete(r.items, key)
		return core.RevocationStatus{}, errNotCached
	}
	return item.status, nil
}

// Delete removes key from the cache.
func (r *responseCache) Delete(key string) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	delete(r.items, key)
}

// Exists reports whether key is cached and not expired.
func (r *responseCache) Exists(key string) bool {
	_, err := r.Value(key)
	return err == nil
}

// Len returns the number of cached entries, including expired ones not yet removed.
func (r *responseCache) Len() int {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return len(r.items)
}

// Flush removes all entries.
func (r *responseCache) Flush() {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.items = make(map[string]cacheItem)
}
