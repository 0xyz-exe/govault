package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xyz-exe/govault/internal/vault"
)

func TestRemoveDryRunReportsEntryAndDoesNotMutateVault(t *testing.T) {
	root := filepath.Join(t.TempDir(), "vault")
	v, err := vault.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	const pass = "test-only passphrase"
	if err := v.Init(pass); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "synthetic.txt")
	if err := os.WriteFile(source, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	entry, err := v.Add(source, pass)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(root, "manifest.age")
	objectPath := filepath.Join(root, "objects", entry.ID+".age")
	manifestBefore, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	objectBefore, err := os.ReadFile(objectPath)
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	args := []string{"remove", entry.ID, "--vault", root, "--dry-run"}
	if err := Run(args, strings.NewReader(pass+"\n"), &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "would remove synthetic.txt") || !strings.Contains(out.String(), "Vault unchanged.") {
		t.Fatalf("unexpected output: %q", out.String())
	}
	manifestAfter, err := os.ReadFile(manifestPath)
	if err != nil || !bytes.Equal(manifestBefore, manifestAfter) {
		t.Fatalf("manifest changed: %v", err)
	}
	objectAfter, err := os.ReadFile(objectPath)
	if err != nil || !bytes.Equal(objectBefore, objectAfter) {
		t.Fatalf("object changed: %v", err)
	}
	if entries, err := v.List(pass); err != nil || len(entries) != 1 {
		t.Fatalf("entry not preserved: %d, %v", len(entries), err)
	}
}
