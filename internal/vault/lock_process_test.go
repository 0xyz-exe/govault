package vault

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLockProcessHelper(t *testing.T) {
	if os.Getenv("GOVAULT_LOCK_HELPER") != "1" {
		return
	}
	f, err := acquireLock(os.Getenv("GOVAULT_LOCK_ROOT"), os.Getenv("GOVAULT_LOCK_SHARED") != "1")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stdout.WriteString("LOCKED\n")
	if os.Getenv("GOVAULT_LOCK_CRASH") == "1" {
		os.Exit(23) // Simulate abrupt process exit without explicit unlock.
	}
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	releaseLock(f)
	os.Exit(0)
}

func TestCrossProcessLockContentionAndRelease(t *testing.T) {
	v, root := newTestVault(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockProcessHelper$")
	cmd.Env = append(os.Environ(), "GOVAULT_LOCK_HELPER=1", "GOVAULT_LOCK_ROOT="+root)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "LOCKED" {
		_ = cmd.Process.Kill()
		t.Fatalf("child lock signal %q, %v", line, err)
	}
	if _, err := acquireLock(root, true); err == nil {
		_ = cmd.Process.Kill()
		t.Fatal("second process acquired exclusive lock")
	}
	if _, err := acquireLock(root, false); err == nil {
		_ = cmd.Process.Kill()
		t.Fatal("reader acquired shared lock during writer")
	}
	_, _ = stdin.Write([]byte("release\n"))
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	lock, err := acquireLock(root, true)
	if err != nil {
		t.Fatalf("lock not released after child exit: %v", err)
	}
	releaseLock(lock)
	if entries, err := v.List(testPassphrase); err != nil || len(entries) != 0 {
		t.Fatalf("vault read failed: %d %v", len(entries), err)
	}
	if _, err := os.Stat(filepath.Join(root, ".lock")); err != nil {
		t.Fatalf("stable lock file missing: %v", err)
	}

	readerCmd := exec.Command(os.Args[0], "-test.run=^TestLockProcessHelper$")
	readerCmd.Env = append(os.Environ(), "GOVAULT_LOCK_HELPER=1", "GOVAULT_LOCK_ROOT="+root, "GOVAULT_LOCK_SHARED=1")
	readerIn, err := readerCmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	readerOut, err := readerCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := readerCmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err = bufio.NewReader(readerOut).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "LOCKED" {
		_ = readerCmd.Process.Kill()
		t.Fatalf("reader signal %q, %v", line, err)
	}
	shared, err := acquireLock(root, false)
	if err != nil {
		_ = readerCmd.Process.Kill()
		t.Fatalf("shared readers excluded: %v", err)
	}
	if _, err := acquireLock(root, true); err == nil {
		releaseLock(shared)
		_ = readerCmd.Process.Kill()
		t.Fatal("writer acquired while reader active")
	}
	releaseLock(shared)
	_, _ = readerIn.Write([]byte("release\n"))
	_ = readerIn.Close()
	if err := readerCmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestCrossProcessLockReleasedAfterAbnormalTermination(t *testing.T) {
	_, root := newTestVault(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockProcessHelper$")
	cmd.Env = append(os.Environ(), "GOVAULT_LOCK_HELPER=1", "GOVAULT_LOCK_ROOT="+root, "GOVAULT_LOCK_CRASH=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "LOCKED" {
		_ = cmd.Process.Kill()
		t.Fatalf("child lock signal %q, %v", line, err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("crash-helper unexpectedly exited successfully")
	}
	lock, err := acquireLock(root, true)
	if err != nil {
		t.Fatalf("OS lock survived process death: %v", err)
	}
	releaseLock(lock)
}
