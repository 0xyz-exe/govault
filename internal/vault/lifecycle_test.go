package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

const testPassphrase = "correct horse battery staple"

func newTestVault(t *testing.T) (*Vault, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "vault")
	v, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Init(testPassphrase); err != nil {
		t.Fatal(err)
	}
	return v, root
}

func addTestEntry(t *testing.T, v *Vault, data []byte) Entry {
	t.Helper()
	src := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(src, data, 0600); err != nil {
		t.Fatal(err)
	}
	e, err := v.Add(src, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestInitRefusesExistingValidOrUnrelatedDirectory(t *testing.T) {
	v, root := newTestVault(t)
	manifestPath := filepath.Join(root, manifestName)
	before, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Init(testPassphrase); err == nil {
		t.Fatal("Init replaced a valid vault")
	}
	after, err := os.ReadFile(manifestPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("valid vault changed: %v", err)
	}
	unrelated := filepath.Join(t.TempDir(), "not-a-vault")
	if err := os.Mkdir(unrelated, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(unrelated, "operator-data")
	if err := os.WriteFile(marker, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	other, err := Open(unrelated)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Init(testPassphrase); err == nil {
		t.Fatal("Init accepted unrelated non-empty directory")
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "preserve" {
		t.Fatalf("unrelated data changed: %q %v", data, err)
	}
}

func TestRemoveAndInfoLifecycle(t *testing.T) {
	v, root := newTestVault(t)
	e := addTestEntry(t, v, []byte("synthetic data"))
	meta, count, size, err := v.Info(testPassphrase)
	if err != nil || meta.FormatVersion != formatVersion || meta.Backend != "age+scrypt" || count != 1 || size == 0 {
		t.Fatalf("info=(%+v,%d,%d), err=%v", meta, count, size, err)
	}
	if err := v.Remove(e.ID, "wrong passphrase"); err == nil {
		t.Fatal("Remove accepted incorrect passphrase")
	}
	if entries, err := v.List(testPassphrase); err != nil || len(entries) != 1 {
		t.Fatalf("wrong-password removal changed manifest: entries=%d err=%v", len(entries), err)
	}
	if err := v.Remove("../escape", testPassphrase); err == nil {
		t.Fatal("Remove accepted invalid identifier")
	}
	if err := v.Remove(e.ID, testPassphrase); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(testPassphrase); err != nil {
		t.Fatalf("empty vault failed verify: %v", err)
	}
	if entries, err := v.List(testPassphrase); err != nil || len(entries) != 0 {
		t.Fatalf("removed entry still listed: entries=%d err=%v", len(entries), err)
	}
	if _, err := os.Lstat(filepath.Join(root, "objects", e.ID+".age")); !os.IsNotExist(err) {
		t.Fatalf("encrypted object remains: %v", err)
	}
	if err := v.Remove(e.ID, testPassphrase); err == nil {
		t.Fatal("Remove accepted missing entry")
	}
}

func TestVerifyRejectsMissingAndUnexpectedObjects(t *testing.T) {
	v, root := newTestVault(t)
	e := addTestEntry(t, v, []byte("fixture"))
	object := filepath.Join(root, "objects", e.ID+".age")
	if err := os.Remove(object); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(testPassphrase); err == nil {
		t.Fatal("Verify accepted missing object")
	}
	if err := os.WriteFile(object, []byte("not a valid age stream"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(testPassphrase); err == nil {
		t.Fatal("Verify accepted malformed object")
	}
	if err := os.Remove(object); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "objects", "unknown.age"), []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(testPassphrase); err == nil {
		t.Fatal("Verify accepted unknown object")
	}
}

func TestExtractRejectsTruncatedObjectWithoutPublishingPlaintext(t *testing.T) {
	v, root := newTestVault(t)
	e := addTestEntry(t, v, bytes.Repeat([]byte("fixture"), 100))
	object := filepath.Join(root, "objects", e.ID+".age")
	b, err := os.ReadFile(object)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(object, b[:len(b)/2], 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "should-not-exist")
	if err := v.Extract(e.ID, out, testPassphrase); err == nil {
		t.Fatal("Extract accepted truncated authenticated stream")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatalf("plaintext output was published: %v", err)
	}
}

func TestPlanRemoveAuthenticatesAndLeavesVaultUnchanged(t *testing.T) {
	v, root := newTestVault(t)
	e := addTestEntry(t, v, []byte("preserve on dry run"))
	manifestPath := filepath.Join(root, manifestName)
	before, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	objectPath := filepath.Join(root, "objects", e.ID+".age")
	objectBefore, err := os.ReadFile(objectPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.PlanRemove(e.ID, "wrong passphrase"); err == nil {
		t.Fatal("dry-run accepted wrong passphrase")
	}
	got, err := v.PlanRemove(e.ID, testPassphrase)
	if err != nil || got.ID != e.ID || got.Name != e.Name {
		t.Fatalf("plan=(%+v), err=%v", got, err)
	}
	after, err := os.ReadFile(manifestPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("dry-run changed manifest: err=%v", err)
	}
	objectAfter, err := os.ReadFile(objectPath)
	if err != nil || !bytes.Equal(objectBefore, objectAfter) {
		t.Fatalf("dry-run changed object: err=%v", err)
	}
}

func TestAddRejectsLockedVaultAndPreservesSource(t *testing.T) {
	v, root := newTestVault(t)
	src := filepath.Join(t.TempDir(), "source")
	want := []byte("must remain untouched")
	if err := os.WriteFile(src, want, 0600); err != nil {
		t.Fatal(err)
	}
	lock, err := acquireLock(root, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Add(src, testPassphrase); err == nil {
		t.Fatal("Add ignored lock contention")
	}
	releaseLock(lock)
	got, err := os.ReadFile(src)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("source changed: %q err=%v", got, err)
	}
	if entries, err := v.List(testPassphrase); err != nil || len(entries) != 0 {
		t.Fatalf("locked add changed manifest: entries=%d err=%v", len(entries), err)
	}
}

func FuzzValidID(f *testing.F) {
	f.Add("0123456789abcdef0123456789abcdef")
	f.Add("../escape")
	f.Add("")
	f.Fuzz(func(t *testing.T, id string) {
		if validID(id) && len(id) != 32 {
			t.Fatalf("accepted invalid length %d", len(id))
		}
	})
}
