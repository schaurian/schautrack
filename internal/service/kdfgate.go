package service

import (
	"runtime"
	"sync/atomic"
)

// Password hashing (argon2id) is memory-hard on purpose: one password hash or
// verification allocates 64 MiB (argon2id.DefaultParams), a backup-code one
// 19 MiB. Nothing bounded how many ran at once, so a burst of logins piled
// them up: the load test (docs/load-testing.md) OOM-killed two 512 MiB
// replicas at about 10 logins per second each. CPU is the real limit on
// throughput anyway — more concurrent runs than cores only share the same
// cores while each holds its 64 MiB — so they now queue for a slot, and peak
// memory is slots x 64 MiB instead of requests in flight x 64 MiB.

// kdfSlots is the current semaphore. It is swapped, never resized, so a run
// holding a slot of the old one releases into the channel it took from.
var kdfSlots atomic.Pointer[chan struct{}]

func init() {
	SetPasswordHashConcurrency(0)
}

// SetPasswordHashConcurrency sets how many argon2id runs may execute at once;
// n <= 0 means runtime.GOMAXPROCS(0), which honours the container's CPU limit.
// Call it at startup (PASSWORD_HASH_CONCURRENCY).
func SetPasswordHashConcurrency(n int) {
	if n <= 0 {
		n = runtime.GOMAXPROCS(0)
	}
	ch := make(chan struct{}, n)
	kdfSlots.Store(&ch)
}

// PasswordHashConcurrency reports the current number of slots.
func PasswordHashConcurrency() int {
	return cap(*kdfSlots.Load())
}

// WithPasswordHashSlot runs f, an argon2id hash or verification, once a slot
// is free. It waits as long as it takes: the callers treat any error from a
// verification as a wrong password (and count it toward the captcha), so
// failing fast would turn load into failed logins. The wait is bounded in
// practice by the rate limiters in front of every such route and by the
// client giving up.
func WithPasswordHashSlot[T any](f func() (T, error)) (T, error) {
	slots := *kdfSlots.Load()
	slots <- struct{}{}
	defer func() { <-slots }()
	return f()
}
