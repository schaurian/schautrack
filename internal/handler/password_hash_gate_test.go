package handler

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexedwards/argon2id"

	"schautrack/internal/service"
)

// concurrencyProbe stands in for an argon2id run: it records how many run at
// the same moment and holds each one long enough for the others to pile up.
type concurrencyProbe struct {
	cur, peak atomic.Int32
}

func (p *concurrencyProbe) run() {
	n := p.cur.Add(1)
	for {
		old := p.peak.Load()
		if n <= old || p.peak.CompareAndSwap(old, n) {
			break
		}
	}
	time.Sleep(20 * time.Millisecond)
	p.cur.Add(-1)
}

// Every argon2id run allocates 64 MiB. A login burst used to start one per
// request in flight, which OOM-killed 512 MiB replicas in the load test; the
// password-hash slots cap how many run at once. Verification and hashing
// share the cap.
func TestPasswordHashingIsBoundedBySlots(t *testing.T) {
	const slots = 2
	service.SetPasswordHashConcurrency(slots)
	t.Cleanup(func() { service.SetPasswordHashConcurrency(0) })

	probe := &concurrencyProbe{}
	origCompare, origCreate := argon2Compare, argon2Create
	argon2Compare = func(password, hash string) (bool, error) {
		probe.run()
		return true, nil
	}
	argon2Create = func(password string, params *argon2id.Params) (string, error) {
		probe.run()
		return "$argon2id$stub", nil
	}
	t.Cleanup(func() { argon2Compare, argon2Create = origCompare, origCreate })

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				if ok, err := verifyPassword("$argon2id$v=19$m=65536,t=1,p=1$c2FsdA$aGFzaA", "correct horse"); !ok || err != nil {
					t.Errorf("verifyPassword = %v, %v", ok, err)
				}
			} else if _, err := hashPassword("correct horse"); err != nil {
				t.Errorf("hashPassword: %v", err)
			}
		}()
	}
	wg.Wait()

	if got := probe.peak.Load(); got > slots {
		t.Fatalf("%d argon2id runs at once, want at most %d (the slot count)", got, slots)
	}
	if got := probe.peak.Load(); got < slots {
		t.Fatalf("peak concurrency %d, want the slots (%d) to be used: the test did not overlap", got, slots)
	}
}
