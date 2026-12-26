package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeADB stands in for adb: like the real one, any call while no server runs
// starts a server daemon that inherits the caller's open fds and outlives it.
// `shell getprop sys.boot_completed` answers 1, so `up` sees a booted device,
// and records whether the up/down/status lock was held at that moment.
const fakeADB = `#!/usr/bin/env bash
dir=$(dirname "$0")
if [ ! -s "$dir/server.pid" ]; then
  setsid sleep 300 </dev/null >/dev/null 2>&1 &
  echo $! >"$dir/server.pid"
fi
case "$*" in
  *getprop*sys.boot_completed*)
    if flock -n "$HOME/.cache/schautrack-emu/lock" true; then echo free >>"$dir/lock-during"; else echo held >>"$dir/lock-during"; fi
    echo 1 ;;
esac
exit 0
`

// The emulator launcher hands off and exits; this one just exits.
const fakeEmulator = "#!/usr/bin/env bash\nexit 0\n"

// schautrack-emu takes one flock for up/down/status. The adb server that `up`
// starts inherited the lock's fd and kept it held for as long as it ran, so
// every later call on w0 failed with "lock busy" until someone killed adb.
func TestSchautrackEmuReleasesItsLockToChildren(t *testing.T) {
	for _, bin := range []string{"bash", "flock", "setsid", "pgrep"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Fatalf("%s not on PATH: this test needs it (util-linux, procps)", bin)
		}
	}
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	sdk := filepath.Join(tmp, "sdk")
	tools := filepath.Join(sdk, "platform-tools")
	for _, d := range []string{home, tools, filepath.Join(sdk, "emulator")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, body string) {
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(tools, "adb"), fakeADB)
	write(filepath.Join(sdk, "emulator", "emulator"), fakeEmulator)
	t.Cleanup(func() {
		if b, err := os.ReadFile(filepath.Join(tools, "server.pid")); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})

	cmd := exec.Command("bash", "../app/scripts/schautrack-emu", "up")
	cmd.Env = append(os.Environ(), "HOME="+home, "ANDROID_HOME="+sdk)
	done := make(chan struct{})
	var out []byte
	var err error
	go func() { out, err = cmd.CombinedOutput(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("schautrack-emu up did not finish in 60s")
	}
	if err != nil {
		t.Fatalf("schautrack-emu up: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "up (emulator-5584)") {
		t.Fatalf("schautrack-emu up printed %q, want it to report the device up", out)
	}

	// While up ran, the lock was held: the fix must not drop it early.
	during, _ := os.ReadFile(filepath.Join(tools, "lock-during"))
	if got := strings.TrimSpace(string(during)); got == "" || strings.Contains(got, "free") {
		t.Fatalf("lock state seen by adb during up: %q, want held", got)
	}

	// Afterwards the adb server is still running, and the lock must be free.
	lock := filepath.Join(home, ".cache", "schautrack-emu", "lock")
	if out, err := exec.Command("flock", "-n", lock, "true").CombinedOutput(); err != nil {
		t.Fatalf("lock still held after `up` returned (the adb server inherited it): %v %s", err, out)
	}
}
