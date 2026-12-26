package service

import (
	"runtime"
	"testing"
)

func TestPasswordHashConcurrencyDefaultsToGOMAXPROCS(t *testing.T) {
	t.Cleanup(func() { SetPasswordHashConcurrency(0) })
	SetPasswordHashConcurrency(0)
	if got, want := PasswordHashConcurrency(), runtime.GOMAXPROCS(0); got != want {
		t.Fatalf("default slots = %d, want GOMAXPROCS %d", got, want)
	}
	SetPasswordHashConcurrency(3)
	if got := PasswordHashConcurrency(); got != 3 {
		t.Fatalf("slots = %d, want 3", got)
	}
}

// A run that started before the slot count changed releases into the
// semaphore it took its slot from, so a resize can never wedge the new one.
func TestPasswordHashSlotSurvivesResize(t *testing.T) {
	t.Cleanup(func() { SetPasswordHashConcurrency(0) })
	SetPasswordHashConcurrency(1)
	_, _ = WithPasswordHashSlot(func() (int, error) {
		SetPasswordHashConcurrency(1)
		return 0, nil
	})
	done := make(chan struct{})
	go func() {
		_, _ = WithPasswordHashSlot(func() (int, error) { return 0, nil })
		close(done)
	}()
	<-done
}
