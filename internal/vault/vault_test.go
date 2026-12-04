package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRoundTripAndRejectsTampering(t *testing.T) {
	root := filepath.Join(t.TempDir(), "vault")
	v, _ := Open(root)
	if err := v.Init("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "notes.txt")
	want := []byte("private sample\x00payload")
	if err := os.WriteFile(source, want, 0600); err != nil {
		t.Fatal(err)
	}
	e, err := v.Add(source, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.List("wrong password"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if err := v.Verify("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "restored")
	if err := v.Extract(e.ID, output, "correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("round-trip mismatch: %q", got)
	}
	if err := v.Extract(e.ID, output, "correct horse battery staple"); err == nil {
		t.Fatal("overwrote existing output")
	}
	object := filepath.Join(root, "objects", e.ID+".age")
	b, err := os.ReadFile(object)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 0xff
	if err := os.WriteFile(object, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify("correct horse battery staple"); err == nil {
		t.Fatal("tampered ciphertext passed verification")
	}
	failedOutput := filepath.Join(t.TempDir(), "must-not-exist")
	if err := v.Extract(e.ID, failedOutput, "correct horse battery staple"); err == nil {
		t.Fatal("tampered ciphertext extracted")
	}
	if _, err := os.Lstat(failedOutput); !os.IsNotExist(err) {
		t.Fatal("failed authenticated extraction published output")
	}
}

func TestRejectsInputSymlink(t *testing.T) {
	dir := t.TempDir()
	v, _ := Open(filepath.Join(dir, "vault"))
	if err := v.Init("passphrase"); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "plain")
	if err := os.WriteFile(source, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(source, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := v.Add(link, "passphrase"); err == nil {
		t.Fatal("accepted a symlink input")
	}
}
