package vault

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
			baselineData := []byte("manifest baseline")
			baseline := addTestEntry(t, v, baselineData)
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

func TestVaultCrashProcessHelper(t *testing.T) {
	stage := os.Getenv("GOVAULT_CRASH_STAGE")
	if stage == "" {
		return
	}
	root := os.Getenv("GOVAULT_CRASH_ROOT")
	v, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	pause := func() { _, _ = os.Stdout.WriteString("READY\n"); select {} }
	if stage == "holding-lock" {
		lock, err := acquireLock(root, true)
		if err != nil {
			t.Fatal(err)
		}
		_ = lock
		pause()
	}
	if stage == "during-object-create" {
		v.createObject = func(dir, pattern string) (*os.File, error) {
			f, err := os.CreateTemp(dir, pattern)
			if err == nil {
				pause()
			}
			return f, err
		}
	}
	if stage == "after-object-publish" || stage == "after-add-manifest" || stage == "after-remove-manifest" {
		v.publish = func(src, dst string) error {
			if err := publish(src, dst); err != nil {
				return err
			}
			name := filepath.Base(dst)
			if (stage == "after-object-publish" && strings.HasSuffix(name, ".age")) ||
				(stage == "after-add-manifest" && name == manifestName && os.Getenv("GOVAULT_CRASH_OP") == "add") ||
				(stage == "after-remove-manifest" && name == manifestName && os.Getenv("GOVAULT_CRASH_OP") == "remove") {
				pause()
			}
			return nil
		}
	}
	if os.Getenv("GOVAULT_CRASH_OP") == "remove" {
		if err := v.Remove(os.Getenv("GOVAULT_CRASH_ID"), testPassphrase); err != nil {
			t.Fatal(err)
		}
		return
	}
	if _, err := v.Add(os.Getenv("GOVAULT_CRASH_SOURCE"), testPassphrase); err != nil {
		t.Fatal(err)
	}
}

func TestVaultProcessCrashBoundaries(t *testing.T) {
	if os.Getenv("GOVAULT_SKIP_CRASH_TESTS") == "1" {
		t.Skip("subprocess crash cases run in the non-race matrix; avoid redundant crypto-heavy child processes")
	}
	for _, tc := range []struct {
		name, stage, op string
		wantEntries     int
		wantOrphan      bool
	}{
		{"during-object-create", "during-object-create", "add", 1, true},
		{"after-object-publication", "after-object-publish", "add", 1, true},
		{"after-add-manifest-publication", "after-add-manifest", "add", 2, false},
		{"after-remove-manifest-publication", "after-remove-manifest", "remove", 0, true},
		{"while-holding-exclusive-lock", "holding-lock", "lock", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, root := newTestVault(t)
			baselineData := []byte("committed before crash")
			baseline := addTestEntry(t, v, baselineData)
			source := filepath.Join(t.TempDir(), "crash-source.bin")
			if err := os.WriteFile(source, []byte("new committed payload"), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestVaultCrashProcessHelper$")
			cmd.Env = append(os.Environ(), "GOVAULT_CRASH_STAGE="+tc.stage, "GOVAULT_CRASH_ROOT="+root, "GOVAULT_CRASH_OP="+tc.op, "GOVAULT_CRASH_SOURCE="+source, "GOVAULT_CRASH_ID="+baseline.ID)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			ready := make(chan error, 1)
			go func() {
				line, readErr := bufio.NewReader(stdout).ReadString('\n')
				if readErr == nil && strings.TrimSpace(line) != "READY" {
					readErr = fmt.Errorf("unexpected child signal %q", line)
				}
				ready <- readErr
			}()
			select {
			case err := <-ready:
				if err != nil {
					t.Fatalf("child never reached crash boundary: %v", err)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("child did not reach crash boundary before timeout")
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatalf("terminate child: %v", err)
			}
			if err := cmd.Wait(); err == nil {
				t.Fatal("killed child exited successfully")
			}
			cmd.Process = nil
			fresh, err := Open(root)
			if err != nil {
				t.Fatal(err)
			}
			lock, err := acquireLock(root, true)
			if err != nil {
				t.Fatalf("lock not released after child termination: %v", err)
			}
			releaseLock(lock)
			entries, err := fresh.List(testPassphrase)
			if err != nil || len(entries) != tc.wantEntries {
				t.Fatalf("entries after crash=%+v err=%v", entries, err)
			}
			if tc.wantEntries > 0 {
				out := filepath.Join(t.TempDir(), "recovered.bin")
				if err := fresh.Extract(baseline.ID, out, testPassphrase); err != nil {
					t.Fatalf("extract baseline after crash: %v", err)
				}
				got, err := os.ReadFile(out)
				if err != nil || sha256.Sum256(got) != sha256.Sum256(baselineData) {
					t.Fatalf("baseline SHA-256 mismatch: %q %v", got, err)
				}
			}
			object := filepath.Join(root, "objects", baseline.ID+".age")
			if _, err := os.Stat(object); err != nil {
				t.Fatalf("committed baseline object missing: %v", err)
			}
			if tc.wantOrphan {
				items, err := os.ReadDir(filepath.Join(root, "objects"))
				if err != nil {
					t.Fatal(err)
				}
				wantObjects := 2
				if tc.stage == "after-remove-manifest" {
					wantObjects = 1
				}
				if len(items) != wantObjects {
					t.Fatalf("expected %d preserved object(s), found %d", wantObjects, len(items))
				}
				if tc.stage == "after-remove-manifest" && items[0].Name() != baseline.ID+".age" {
					t.Fatalf("unexpected removed-entry orphan: %s", items[0].Name())
				}
			}
			if tc.stage == "after-add-manifest" {
				for _, e := range entries {
					if e.Name == filepath.Base(source) {
						out := filepath.Join(t.TempDir(), "new.bin")
						if err := fresh.Extract(e.ID, out, testPassphrase); err != nil {
							t.Fatal(err)
						}
						data, err := os.ReadFile(out)
						if err != nil || string(data) != "new committed payload" {
							t.Fatalf("committed Add lost data: %q %v", data, err)
						}
					}
				}
			}
			if tc.stage == "holding-lock" {
				if err := fresh.Verify(testPassphrase); err != nil {
					t.Fatalf("vault unreadable after lock-holder death: %v", err)
				}
			}
		})
	}
}

func TestRemoveMissingObjectReportsCommittedRemoval(t *testing.T) {
	v, root := newTestVault(t)
	entry := addTestEntry(t, v, []byte("object missing"))
	object := filepath.Join(root, "objects", entry.ID+".age")
	if err := os.Remove(object); err != nil {
		t.Fatal(err)
	}
	if err := v.Remove(entry.ID, testPassphrase); err == nil || !strings.Contains(err.Error(), "manifest updated but object cleanup failed") {
		t.Fatalf("expected committed removal with cleanup error, got %v", err)
	}
	entries, err := v.List(testPassphrase)
	if err != nil || len(entries) != 0 {
		t.Fatalf("removal state=%+v, %v", entries, err)
	}
}

func TestRecoveryIsIdempotentAndRefusesUnauthenticatedManifest(t *testing.T) {
	v, root := newTestVault(t)
	entry := addTestEntry(t, v, []byte("recovery fixture"))
	manifestPath := filepath.Join(root, manifestName)
	before, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.List("wrong passphrase"); err == nil {
		t.Fatal("unauthenticated manifest accepted")
	}
	after, err := os.ReadFile(manifestPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("unauthenticated read changed manifest: %v", err)
	}
	lock, err := acquireLock(root, true)
	if err != nil {
		t.Fatal(err)
	}
	m, err := v.readManifestUnlocked(testPassphrase)
	if err == nil {
		err = recoverObjects(root, m)
	}
	if err == nil {
		err = recoverObjects(root, m)
	}
	releaseLock(lock)
	if err != nil {
		t.Fatalf("recovery was not repeatable: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "objects", entry.ID+".age")); err != nil {
		t.Fatalf("committed object removed: %v", err)
	}
}

func TestRemoveFailureBoundariesPreserveCommittedState(t *testing.T) {
	for _, failAt := range []string{"manifest-before", "manifest-after", "object-cleanup"} {
		t.Run(failAt, func(t *testing.T) {
			v, root := newTestVault(t)
			source := filepath.Join(t.TempDir(), "source.bin")
			original := []byte("remove fixture contents")
			if err := os.WriteFile(source, original, 0600); err != nil {
				t.Fatal(err)
			}
			entry, err := v.Add(source, testPassphrase)
			if err != nil {
				t.Fatal(err)
			}
			unknown := filepath.Join(root, "operator-file")
			if err := os.WriteFile(unknown, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			object := filepath.Join(root, "objects", entry.ID+".age")
			if failAt == "manifest-before" || failAt == "manifest-after" {
				v.writeManifestHook = func(m manifest, pass string) error {
					if failAt == "manifest-before" {
						return os.ErrPermission
					}
					if err := v.writeManifestWithPublisher(m, pass, func(src, dst string) error {
						if err := publish(src, dst); err != nil {
							return err
						}
						if filepath.Base(dst) == manifestName {
							return os.ErrPermission
						}
						return nil
					}); err != nil {
						return err
					}
					return os.ErrPermission
				}
			} else {
				v.removeObject = func(string) error { return os.ErrPermission }
			}
			err = v.Remove(entry.ID, testPassphrase)
			if err == nil {
				t.Fatal("expected injected failure")
			}
			entries, listErr := v.List(testPassphrase)
			committedRemoval := failAt != "manifest-before"
			wantEntries := 1
			if committedRemoval {
				wantEntries = 0
			}
			if listErr != nil || len(entries) != wantEntries {
				t.Fatalf("unexpected committed state: entries=%+v err=%v", entries, listErr)
			}
			if committedRemoval && !strings.Contains(err.Error(), "manifest updated") && failAt == "object-cleanup" {
				t.Fatalf("cleanup failure not reported as committed removal: %v", err)
			}
			_, objectErr := os.Stat(object)
			if failAt == "manifest-before" && objectErr != nil {
				t.Fatalf("prepublication failure lost object: %v", objectErr)
			}
			if failAt != "manifest-before" && objectErr != nil {
				t.Fatalf("uncertain/failed cleanup lost object: %v", objectErr)
			}
			if data, err := os.ReadFile(source); err != nil || !bytes.Equal(data, original) {
				t.Fatalf("source changed: %q %v", data, err)
			}
			if !committedRemoval {
				if err := v.Verify(testPassphrase); err != nil {
					t.Fatalf("baseline not readable: %v", err)
				}
			}
		})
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
