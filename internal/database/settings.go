package database

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type SettingResult struct {
	Value  *string
	Source string // "env", "db", "none"
}

type settingsCacheEntry struct {
	result    SettingResult
	timestamp time.Time
}

type SettingsCache struct {
	pool  *pgxpool.Pool
	mu    sync.RWMutex
	cache map[string]settingsCacheEntry
	ttl   time.Duration
	// gen is bumped by every Invalidate. A lookup stores its result only if
	// gen has not moved since it started: a SELECT that began before an admin
	// write committed reads the old value, and storing it after Invalidate
	// would serve that old value, freshly stamped, for the whole TTL.
	gen uint64

	// afterQuery, when set, runs between a lookup's SELECT and its store — a
	// seam for the test that interleaves an Invalidate there.
	afterQuery func()

	// publish announces an admin-setting write to the other instances, so
	// they drop their caches too (sse.Broker.PublishSettingsInvalidation).
	// Nil means single-instance: only this cache is invalidated. Set it with
	// SetPublisher at startup.
	publish func(ctx context.Context)
}

// SetPublisher installs the cross-instance invalidation announcement that
// SetAdminSetting sends after every successful write. Without it each replica
// kept serving the value it had cached for up to the TTL after an admin
// change made on another replica.
func (sc *SettingsCache) SetPublisher(fn func(ctx context.Context)) {
	sc.publish = fn
}

func NewSettingsCache(pool *pgxpool.Pool) *SettingsCache {
	return &SettingsCache{
		pool:  pool,
		cache: make(map[string]settingsCacheEntry),
		ttl:   time.Minute,
	}
}

func (sc *SettingsCache) GetEffectiveSetting(ctx context.Context, key string, envValue string) SettingResult {
	if envValue != "" {
		return SettingResult{Value: &envValue, Source: "env"}
	}

	// A cache constructed without a pool (unit tests, early startup) simply
	// has no DB-backed values — treat every non-env key as unset instead of
	// dereferencing a nil pool.
	if sc.pool == nil {
		return SettingResult{Value: nil, Source: "none"}
	}

	sc.mu.RLock()
	entry, ok := sc.cache[key]
	gen := sc.gen
	sc.mu.RUnlock()

	if ok && time.Since(entry.timestamp) < sc.ttl {
		return entry.result
	}

	var value *string
	err := sc.pool.QueryRow(ctx, "SELECT value FROM admin_settings WHERE key = $1", key).Scan(&value)

	if sc.afterQuery != nil {
		sc.afterQuery()
	}

	var cached *SettingResult
	if ok {
		cached = &entry.result
	}
	result, cache := resolveSetting(value, err, cached)
	if cache {
		sc.set(key, result, gen)
	}
	return result
}

// resolveSetting decides the SettingResult for a lookup and whether it is safe
// to cache, given the DB scan outcome and any (possibly stale) cached entry.
//
// A negative result is only cached when the row genuinely does not exist
// (pgx.ErrNoRows) or is SQL NULL. On any other error — most importantly a
// canceled request context, which a client can trigger at will by aborting its
// own request — we must NOT write {nil,"none"} to the cache for the full TTL,
// or a single aborted request would, for a minute, make enable_registration,
// the global ai_key, enable_barcode, etc. read as unset for everyone. Instead we
// serve the stale cached value if we have one, or an uncached negative result.
func resolveSetting(value *string, err error, cached *SettingResult) (SettingResult, bool) {
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SettingResult{Value: nil, Source: "none"}, true
		}
		if cached != nil {
			return *cached, false
		}
		return SettingResult{Value: nil, Source: "none"}, false
	}
	if value == nil {
		return SettingResult{Value: nil, Source: "none"}, true
	}
	return SettingResult{Value: value, Source: "db"}, true
}

func (sc *SettingsCache) SetAdminSetting(ctx context.Context, key string, value string) error {
	_, err := sc.pool.Exec(ctx, `
		INSERT INTO admin_settings (key, value, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = NOW()
	`, key, value)
	if err != nil {
		return err
	}
	sc.Invalidate()
	if sc.publish != nil {
		// Best effort: the write has committed, and a failed announcement
		// only means the other instances catch up within the TTL.
		sc.publish(context.WithoutCancel(ctx))
	}
	return nil
}

// Invalidate drops this instance's cached settings. It is also what the
// cross-instance announcement calls on the receiving side, so it must never
// publish itself.
func (sc *SettingsCache) Invalidate() {
	sc.mu.Lock()
	sc.cache = make(map[string]settingsCacheEntry)
	sc.gen++
	sc.mu.Unlock()
}

// set caches result for key unless an Invalidate ran since the lookup took gen.
func (sc *SettingsCache) set(key string, result SettingResult, gen uint64) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.gen != gen {
		return
	}
	sc.cache[key] = settingsCacheEntry{result: result, timestamp: time.Now()}
}
