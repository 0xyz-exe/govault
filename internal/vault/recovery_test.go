package vault

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAddPublicationFailuresPreserveCommittedStateAndSource(t *testing.T) {
	for _, failAt := range []string{"object", "manifest"} {
		t.Run(failAt, func(t *testing.T) {
			v, root := newTestVault(t)
			committed := addTestEntry(t, v, []byte("committed baseline"))
			source := filepath.Join(t.TempDir(), "new.bin")
			original := []byte("source remains intact")
			if err := os.WriteFile(source, original, 0600); err != nil {
				t.Fatal(err)
			}
			previous := v.publish
			v.publish = func(src, dst string) error {
				base := filepath.Base(dst)
				if failAt == "object" && strings.HasSuffix(base, ".age") {
					return os.ErrPermission
				}
				if previous != nil {
					if err := previous(src, dst); err != nil {
						return err
					}
				} else if err := publish(src, dst); err != nil {
					return err
				}
				if failAt == "manifest" && base == manifestName {
					return os.ErrPermission // publication succeeded; report an uncertain outcome
				}
				return nil
			}
			if _, err := v.Add(source, testPassphrase); err == nil {
				t.Fatal("expected injected publication error")
			}
			gotSource, err := os.ReadFile(source)
			if err != nil || !bytes.Equal(gotSource, original) {
				t.Fatalf("source changed: %q, %v", gotSource, err)
			}
			entries, err := v.List(testPassphrase)
			wantEntries := 1
			if failAt == "manifest" {
				wantEntries = 2 // rename committed before the injected error
			}
			if err != nil || len(entries) != wantEntries {
				t.Fatalf("unexpected authoritative manifest: %+v, %v", entries, err)
			}
			baselineFound := false
			for _, entry := range entries {
				if entry.ID == committed.ID {
					baselineFound = true
				}
			}
			if !baselineFound {
				t.Fatal("previously committed entry missing from manifest")
			}
			if err := v.Verify(testPassphrase); err != nil {
				t.Fatalf("committed state invalid after injected publication error: %v", err)
			}
			if failAt == "manifest" {
				found := false
				for _, entry := range entries {
					if entry.Name == filepath.Base(source) {
						found = true
						out := filepath.Join(t.TempDir(), "recovered.bin")
						if err := v.Extract(entry.ID, out, testPassphrase); err != nil {
							t.Fatalf("extract entry committed before error: %v", err)
						}
						got, err := os.ReadFile(out)
						if err != nil || !bytes.Equal(got, original) {
							t.Fatalf("uncertain commit payload mismatch: %q, %v", got, err)
						}
					}
				}
				if !found {
					t.Fatal("new entry absent although manifest publication occurred")
				}
			}
			if _, err := os.Stat(filepath.Join(root, "objects", committed.ID+".age")); err != nil {
				t.Fatalf("committed object lost: %v", err)
			}
		})
	}
}

func TestAddObjectFailuresKeepCommittedDataAndSource(t *testing.T) {
	for _, failAt := range []string{"create", "write", "close", "sync"} {
		t.Run(failAt, func(t *testing.T) {
			v, _ := newTestVault(t)
			baseline := []byte("committed baseline payload")
			committed := addTestEntry(t, v, baseline)
			source := filepath.Join(t.TempDir(), "source.bin")
			original := []byte("new payload to preserve")
			if err := os.WriteFile(source, original, 0600); err != nil {
				t.Fatal(err)
			}
			switch failAt {
			case "create":
				v.createObject = func(string, string) (*os.File, error) { return nil, os.ErrPermission }
			case "write":
				v.writeObject = func(dst io.Writer, src io.Reader) (int64, error) {
					buf := make([]byte, 5)
					n, _ := src.Read(buf)
					_, _ = dst.Write(buf[:n])
					return int64(n), os.ErrPermission
				}
			case "close":
				v.closeObject = func(w io.WriteCloser) error {
					_ = w.Close()
					return os.ErrPermission
				}
			case "sync":
				v.syncObject = func(f *os.File) error { _ = f.Sync(); return os.ErrPermission }
			}
			if _, err := v.Add(source, testPassphrase); err == nil {
				t.Fatal("expected injected error")
			}
			entries, err := v.List(testPassphrase)
			if err != nil || len(entries) != 1 || entries[0].ID != committed.ID {
				t.Fatalf("manifest changed: entries=%+v err=%v", entries, err)
			}
			out := filepath.Join(t.TempDir(), "restored.bin")
			if err := v.Extract(committed.ID, out, testPassphrase); err != nil {
				t.Fatalf("extract committed entry: %v", err)
			}
			got, err := os.ReadFile(out)
			if err != nil || !bytes.Equal(got, baseline) {
				t.Fatalf("committed payload mismatch: %q err=%v", got, err)
			}
			gotSource, err := os.ReadFile(source)
			if err != nil || !bytes.Equal(gotSource, original) {
				t.Fatalf("source changed: %q err=%v", gotSource, err)
			}
			if err := v.Verify(testPassphrase); err != nil {
				t.Fatalf("vault invalid after pre-publication failure: %v", err)
			}
		})
	}
}

func TestManifestFailuresPreserveAuthoritativeState(t *testing.T) {
	for _, failAt := range []string{"create", "write", "close", "sync", "publish-after"} {
		t.Run(failAt, func(t *testing.T) {
			v, _ := newTestVault(t)
			baseline := addTestEntry(t, v, []byte("manifest baseline"))
			unknown := filepath.Join(v.root, "objects", "operator-file")
			if err := os.WriteFile(unknown, []byte("keep unknown data"), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := v.readManifest(testPassphrase)
			if err != nil {
				t.Fatal(err)
			}
			createTemp := v.createManifestFile
			encode := v.writeEncryptedManifest
			closeWriter := v.closeEncryptedManifest
			syncFile := v.syncManifestFile
			publishFile := v.publishFile
			switch failAt {
			case "create":
				createTemp = func(string, string) (*os.File, error) { return nil, os.ErrPermission }
			case "write":
				writerVault := *v
				writerVault.manifestWriteFn = func(w io.Writer, data []byte) error {
					_, _ = io.WriteString(w, "partial")
					return os.ErrPermission
				}
				encode = writerVault.writeEncryptedManifest
			case "close":
				closeWriter = func(w io.WriteCloser) error { _ = w.Close(); return os.ErrPermission }
			case "sync":
				syncFile = func(f *os.File) error { _ = f.Sync(); return os.ErrPermission }
			case "publish-after":
				publishFile = func(src, dst string) error {
					if err := publish(src, dst); err != nil {
						return err
					}
					return os.ErrPermission
				}
			}
			after := before
			if failAt == "publish-after" {
				after.Entries = append([]Entry(nil), before.Entries...)
				after.Entries[0].Name = "renamed-after-commit.bin"
			}
			if err := v.writeManifestWithOperations(after, testPassphrase, publishFile, createTemp, encode, closeWriter, syncFile); err == nil {
				t.Fatal("expected injected manifest failure")
			}
			got, err := v.readManifest(testPassphrase)
			if err != nil {
				t.Fatalf("manifest cannot be authenticated: %v", err)
			}
			wantName := before.Entries[0].Name
			if failAt == "publish-after" {
				wantName = "renamed-after-commit.bin"
			}
			if len(got.Entries) != len(before.Entries) || got.Entries[0].ID != baseline.ID || got.Entries[0].Name != wantName {
				t.Fatalf("unexpected manifest after %s failure: %+v", failAt, got.Entries)
			}
			if _, err := os.Stat(unknown); err != nil {
				t.Fatalf("unknown file removed: %v", err)
			}
		})
	}
}

func TestRecoverObjectsPreservesUnprovenOrphansAndCommittedFiles(t *testing.T) {
	v, root := newTestVault(t)
	entry := addTestEntry(t, v, []byte("committed data"))
	objects := filepath.Join(root, "objects")
	orphan := filepath.Join(objects, "0123456789abcdef0123456789abcdef.age")
	interrupted := filepath.Join(objects, ".object-interrupted.tmp")
	if err := os.WriteFile(orphan, []byte("orphan"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(interrupted, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := v.readManifest(testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := acquireLock(root, true)
	if err != nil {
		t.Fatal(err)
	}
	err = recoverObjects(root, m)
	releaseLock(lock)
	if err == nil || !strings.Contains(err.Error(), "requires explicit review") {
		t.Fatalf("recovery should stop on unproven orphan, got %v", err)
	}
	for _, path := range []string{orphan, interrupted} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("unproven file was deleted: %s: %v", filepath.Base(path), err)
		}
	}
	if _, err := os.Stat(filepath.Join(objects, entry.ID+".age")); err != nil {
		t.Fatalf("committed object was removed: %v", err)
	}
	// Verify intentionally reports the preserved unproven artifacts as unexpected.
	if err := os.Remove(orphan); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(interrupted); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(testPassphrase); err != nil {
		t.Fatalf("committed vault invalid after operator-reviewed cleanup: %v", err)
	}
}

func TestRecoverObjectsRefusesUnknownFilesWithoutDeletingThem(t *testing.T) {
	_, root := newTestVault(t)
	unknown := filepath.Join(root, "objects", "operator-data")
	if err := os.WriteFile(unknown, []byte("preserve me"), 0600); err != nil {
		t.Fatal(err)
	}
	lock, err := acquireLock(root, true)
	if err != nil {
		t.Fatal(err)
	}
	err = recoverObjects(root, manifest{Version: formatVersion})
	releaseLock(lock)
	if err == nil {
		t.Fatal("recovery accepted unknown file")
	}
	if b, err := os.ReadFile(unknown); err != nil || string(b) != "preserve me" {
		t.Fatalf("unknown file was changed or removed: %q, %v", b, err)
	}
}

func TestRemoveCompletesAfterManifestCommitBeforeObjectCleanup(t *testing.T) {
	v, root := newTestVault(t)
	removed := addTestEntry(t, v, []byte("removed entry"))
	keepSource := filepath.Join(t.TempDir(), "kept.bin")
	if err := os.WriteFile(keepSource, []byte("kept entry"), 0600); err != nil {
		t.Fatal(err)
	}
	kept, err := v.Add(keepSource, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}

	// Model a crash after publishing the new manifest but before deleting the object.
	m, err := v.readManifest(testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	for i := range m.Entries {
		if m.Entries[i].ID == removed.ID {
			m.Entries = append(m.Entries[:i], m.Entries[i+1:]...)
			break
		}
	}
	if err := v.writeManifest(m, testPassphrase); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "objects", removed.ID+".age")); err != nil {
		t.Fatalf("fixture failed to model committed manifest with orphan: %v", err)
	}
	if err := v.Remove(kept.ID, testPassphrase); err == nil || !strings.Contains(err.Error(), "requires explicit review") {
		t.Fatalf("removal should refuse to guess orphan ownership, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "objects", removed.ID+".age")); err != nil {
		t.Fatalf("orphan was deleted: %v", err)
	}
	if entries, err := v.List(testPassphrase); err != nil || len(entries) != 1 || entries[0].ID != kept.ID {
		t.Fatalf("committed manifest changed: entries=%+v err=%v", entries, err)
	}
	if err := os.Remove(filepath.Join(root, "objects", removed.ID+".age")); err != nil {
		t.Fatal(err)
	}
	if err := v.Remove(kept.ID, testPassphrase); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(testPassphrase); err != nil {
		t.Fatalf("vault invalid after explicit orphan resolution: %v", err)
	}
}

func TestAddRefusesMutationWhenUnprovenOrphanExists(t *testing.T) {
	v, root := newTestVault(t)
	orphan := filepath.Join(root, "objects", "0123456789abcdef0123456789abcdef.age")
	if err := os.WriteFile(orphan, []byte("interrupted add"), 0600); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "source.bin")
	original := []byte("source must be preserved")
	if err := os.WriteFile(source, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Add(source, testPassphrase); err == nil || !strings.Contains(err.Error(), "requires explicit review") {
		t.Fatalf("Add should fail closed on unproven orphan, got %v", err)
	}
	if b, err := os.ReadFile(orphan); err != nil || string(b) != "interrupted add" {
		t.Fatalf("orphan changed or deleted: %q %v", b, err)
	}
	if b, err := os.ReadFile(source); err != nil || !bytes.Equal(b, original) {
		t.Fatalf("original source changed: %q %v", b, err)
	}
	if entries, err := v.List(testPassphrase); err != nil || len(entries) != 0 {
		t.Fatalf("failed Add changed committed manifest: entries=%+v err=%v", entries, err)
	}
}
