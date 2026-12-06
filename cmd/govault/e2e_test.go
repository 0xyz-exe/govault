package main

import (
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNativeCLIWorkflow(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "govault")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-buildvcs=false", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build native CLI: %v\n%s", err, output)
	}
	root := filepath.Join(t.TempDir(), "vault")
	run := func(input string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command(binary, args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	const pass = "native E2E test-only passphrase"
	if out, err := run(pass+"\n"+pass+"\n", "init", "--vault", root); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	source := filepath.Join(t.TempDir(), "source.txt")
	want := []byte("native executable workflow content\n")
	if err := os.WriteFile(source, want, 0600); err != nil {
		t.Fatal(err)
	}
	addOut, err := run(pass+"\n", "add", source, "--vault", root)
	if err != nil {
		t.Fatalf("add: %v\n%s", err, addOut)
	}
	fields := strings.Fields(addOut)
	var id string
	for i := range fields {
		if strings.Trim(fields[i], "(") == "ID" && i+1 < len(fields) {
			id = strings.TrimRight(fields[i+1], ",.)")
			break
		}
	}
	if len(id) != 32 {
		t.Fatalf("could not extract entry ID from CLI output %q", addOut)
	}
	if out, err := run(pass+"\n", "list", "--vault", root); err != nil || !strings.Contains(out, id) {
		t.Fatalf("list: %v\n%s", err, out)
	}
	if out, err := run(pass+"\n", "verify", "--vault", root); err != nil || !strings.Contains(out, "verified") {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	extracted := filepath.Join(t.TempDir(), "extracted.txt")
	if out, err := run(pass+"\n", "extract", id, "--output", extracted, "--vault", root); err != nil {
		t.Fatalf("extract: %v\n%s", err, out)
	}
	got, err := os.ReadFile(extracted)
	if err != nil || sha256.Sum256(got) != sha256.Sum256(want) {
		t.Fatalf("extracted bytes mismatch: %q %v", got, err)
	}
	if out, err := run(pass+"\n", "remove", id, "--vault", root, "--dry-run"); err != nil || !strings.Contains(out, "Vault unchanged") {
		t.Fatalf("remove dry-run: %v\n%s", err, out)
	}
	if out, err := run(pass+"\ny\n", "remove", id, "--vault", root); err != nil || !strings.Contains(out, "Entry removed") {
		t.Fatalf("remove: %v\n%s", err, out)
	}
	if out, err := run(pass+"\n", "list", "--vault", root); err != nil || strings.Contains(out, id) {
		t.Fatalf("post-remove list: %v\n%s", err, out)
	}
	if out, err := run("wrong passphrase\n", "verify", "--vault", root); err == nil || out == "" {
		t.Fatalf("wrong authentication unexpectedly succeeded: %s", out)
	}
}
