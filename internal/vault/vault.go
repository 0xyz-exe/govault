package vault

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
)

const formatVersion = 1
const manifestName = "manifest.age"

type Metadata struct {
	FormatVersion int    `json:"format_version"`
	Backend       string `json:"backend"`
}
type Entry struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	Created time.Time `json:"created"`
}
type manifest struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}
type Vault struct {
	root              string
	publish           func(src, dst string) error
	createObject      func(dir, pattern string) (*os.File, error)
	writeObject       func(io.Writer, io.Reader) (int64, error)
	closeObject       func(io.WriteCloser) error
	syncObject        func(*os.File) error
	createManifest    func(string, string) (*os.File, error)
	manifestWriteFn   func(io.Writer, []byte) error
	closeManifest     func(io.WriteCloser) error
	syncManifest      func(*os.File) error
	removeObject      func(string) error
	writeManifestHook func(manifest, string) error
}

func (v *Vault) publishFile(src, dst string) error {
	if v.publish != nil {
		return v.publish(src, dst)
	}
	return publish(src, dst)
}

func (v *Vault) createObjectFile(dir, pattern string) (*os.File, error) {
	if v.createObject != nil {
		return v.createObject(dir, pattern)
	}
	return os.CreateTemp(dir, pattern)
}

func (v *Vault) writeEncryptedObject(dst io.Writer, src io.Reader) (int64, error) {
	if v.writeObject != nil {
		return v.writeObject(dst, src)
	}
	return io.Copy(dst, src)
}

func (v *Vault) closeEncryptedObject(w io.WriteCloser) error {
	if v.closeObject != nil {
		return v.closeObject(w)
	}
	return w.Close()
}

func (v *Vault) syncObjectFile(f *os.File) error {
	if v.syncObject != nil {
		return v.syncObject(f)
	}
	return f.Sync()
}

func (v *Vault) createManifestFile(dir, pattern string) (*os.File, error) {
	if v.createManifest != nil {
		return v.createManifest(dir, pattern)
	}
	return os.CreateTemp(dir, pattern)
}

func (v *Vault) writeEncryptedManifest(w io.Writer, m manifest) error {
	if v.manifestWriteFn != nil {
		data, err := json.Marshal(m)
		if err != nil {
			return err
		}
		return v.manifestWriteFn(w, append(data, '\n'))
	}
	return json.NewEncoder(w).Encode(m)
}

func (v *Vault) closeEncryptedManifest(w io.WriteCloser) error {
	if v.closeManifest != nil {
		return v.closeManifest(w)
	}
	return w.Close()
}

func (v *Vault) syncManifestFile(f *os.File) error {
	if v.syncManifest != nil {
		return v.syncManifest(f)
	}
	return f.Sync()
}

func Open(root string) (*Vault, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	return &Vault{root: abs}, nil
}

func (v *Vault) Init(passphrase string) error {
	if passphrase == "" {
		return errors.New("passphrase must not be empty")
	}
	if _, err := os.Lstat(v.root); err == nil {
		return fmt.Errorf("vault path already exists: %s", v.root)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(v.root)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	if err := os.Mkdir(v.root, 0700); err != nil {
		return err
	}
	rollback := func(e error) error { _ = os.RemoveAll(v.root); return e }
	if err := os.Mkdir(filepath.Join(v.root, "objects"), 0700); err != nil {
		return rollback(err)
	}
	if err := writeJSON(filepath.Join(v.root, "vault.json"), Metadata{formatVersion, "age+scrypt"}); err != nil {
		return rollback(err)
	}
	if err := v.writeManifest(manifest{Version: formatVersion}, passphrase); err != nil {
		return rollback(err)
	}
	return nil
}

func acquireLock(root string, exclusive bool) (*os.File, error) {
	if _, err := os.Stat(filepath.Join(root, "vault.json")); err != nil {
		return nil, fmt.Errorf("open vault metadata: %w", err)
	}
	// Keep this file permanently: deleting a locked inode can split lockers across files.
	f, err := os.OpenFile(filepath.Join(root, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open vault lock: %w", err)
	}
	if err := platformLock(f, exclusive); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func releaseLock(f *os.File) { _ = platformUnlock(f); _ = f.Close() }

func (v *Vault) check() error {
	b, err := os.ReadFile(filepath.Join(v.root, "vault.json"))
	if err != nil {
		return fmt.Errorf("open vault metadata: %w", err)
	}
	var m Metadata
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("invalid vault metadata: %w", err)
	}
	if m.FormatVersion != formatVersion || m.Backend != "age+scrypt" {
		return errors.New("unsupported vault format or crypto backend")
	}
	info, err := os.Lstat(filepath.Join(v.root, "objects"))
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("objects path is not a safe directory")
	}
	return nil
}

// readManifest acquires a shared lock for snapshots; callers holding a lock use readManifestUnlocked.
func (v *Vault) readManifest(passphrase string) (manifest, error) {
	lock, err := acquireLock(v.root, false)
	if err != nil {
		return manifest{}, err
	}
	defer releaseLock(lock)
	return v.readManifestUnlocked(passphrase)
}

func (v *Vault) readManifestUnlocked(passphrase string) (manifest, error) {
	if err := v.check(); err != nil {
		return manifest{}, err
	}
	f, err := os.Open(filepath.Join(v.root, manifestName))
	if err != nil {
		return manifest{}, err
	}
	defer f.Close()
	id, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return manifest{}, err
	}
	id.SetMaxWorkFactor(20)
	r, err := age.Decrypt(f, id)
	if err != nil {
		return manifest{}, fmt.Errorf("authenticate manifest (wrong passphrase or damaged vault): %w", err)
	}
	b, err := io.ReadAll(io.LimitReader(r, 16<<20))
	if err != nil {
		return manifest{}, err
	}
	if len(b) == 16<<20 {
		return manifest{}, errors.New("manifest exceeds 16 MiB limit")
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return manifest{}, fmt.Errorf("invalid manifest: %w", err)
	}
	if m.Version != formatVersion {
		return manifest{}, errors.New("unsupported manifest version")
	}
	seen := map[string]bool{}
	for _, e := range m.Entries {
		if !validID(e.ID) || seen[e.ID] || e.Name == "" || filepath.Base(e.Name) != e.Name {
			return manifest{}, errors.New("manifest contains invalid entry")
		}
		seen[e.ID] = true
	}
	return m, nil
}

func (v *Vault) writeManifest(m manifest, passphrase string) error {
	if v.writeManifestHook != nil {
		return v.writeManifestHook(m, passphrase)
	}
	return v.writeManifestWithPublisher(m, passphrase, v.publishFile)
}

func (v *Vault) writeManifestWithPublisher(m manifest, passphrase string, publishFile func(string, string) error) error {
	return v.writeManifestWithOperations(m, passphrase, publishFile, v.createManifestFile, v.writeEncryptedManifest, v.closeEncryptedManifest, v.syncManifestFile)
}

func (v *Vault) writeManifestWithOperations(m manifest, passphrase string, publishFile func(string, string) error, createTemp func(string, string) (*os.File, error), encode func(io.Writer, manifest) error, closeWriter func(io.WriteCloser) error, syncFile func(*os.File) error) error {
	key, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return err
	}
	key.SetWorkFactor(18)
	f, err := createTemp(v.root, ".manifest-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	w, err := age.Encrypt(f, key)
	if err != nil {
		f.Close()
		return err
	}
	encErr := encode(w, m)
	closeErr := closeWriter(w)
	syncErr := syncFile(f)
	fileErr := f.Close()
	for _, e := range []error{encErr, closeErr, syncErr, fileErr} {
		if e != nil {
			return e
		}
	}
	return publishFile(name, filepath.Join(v.root, manifestName))
}

func (v *Vault) Add(src, passphrase string) (Entry, error) {
	lock, err := acquireLock(v.root, true)
	if err != nil {
		return Entry{}, err
	}
	defer releaseLock(lock)
	m, err := v.readManifestUnlocked(passphrase)
	if err != nil {
		return Entry{}, err
	}
	if err := recoverObjects(v.root, m); err != nil {
		return Entry{}, fmt.Errorf("recover vault objects: %w", err)
	}
	info, err := os.Lstat(src)
	if err != nil {
		return Entry{}, err
	}
	if !info.Mode().IsRegular() {
		return Entry{}, errors.New("input must be a regular file; symlinks and special files are not supported")
	}
	name := filepath.Base(src)
	for _, e := range m.Entries {
		if strings.EqualFold(e.Name, name) {
			return Entry{}, errors.New("an entry with this filename already exists")
		}
	}
	if err := ensureObjects(v.root); err != nil {
		return Entry{}, err
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Entry{}, err
	}
	id := hex.EncodeToString(raw[:])
	input, err := os.Open(src)
	if err != nil {
		return Entry{}, err
	}
	defer input.Close()
	objDir := filepath.Join(v.root, "objects")
	tmp, err := v.createObjectFile(objDir, ".object-*.tmp")
	if err != nil {
		return Entry{}, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return Entry{}, err
	}
	key, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		tmp.Close()
		return Entry{}, err
	}
	key.SetWorkFactor(18)
	w, err := age.Encrypt(tmp, key)
	if err != nil {
		tmp.Close()
		return Entry{}, err
	}
	if _, err := fmt.Fprintf(w, "GOV1 %s %d%c", id, info.Size(), 10); err != nil {
		w.Close()
		tmp.Close()
		return Entry{}, err
	}
	copied, copyErr := v.writeEncryptedObject(w, input)
	if copyErr == nil && copied != info.Size() {
		copyErr = errors.New("input file changed while it was being encrypted")
	}
	closeErr := v.closeEncryptedObject(w)
	syncErr := v.syncObjectFile(tmp)
	fileErr := tmp.Close()
	for _, e := range []error{copyErr, closeErr, syncErr, fileErr} {
		if e != nil {
			return Entry{}, e
		}
	}
	if err := v.publishFile(tmpName, filepath.Join(objDir, id+".age")); err != nil {
		return Entry{}, err
	}
	e := Entry{id, name, info.Size(), time.Now().UTC()}
	m.Entries = append(m.Entries, e)
	if err := v.writeManifest(m, passphrase); err != nil {
		// Manifest publication may have succeeded before a later durability error.
		// Keep the object; reconciliation preserves unproven files for review.
		return Entry{}, err
	}
	return e, nil
}

func (v *Vault) List(passphrase string) ([]Entry, error) {
	lock, err := acquireLock(v.root, false)
	if err != nil {
		return nil, err
	}
	defer releaseLock(lock)
	m, err := v.readManifestUnlocked(passphrase)
	if err != nil {
		return nil, err
	}
	sort.Slice(m.Entries, func(i, j int) bool { return m.Entries[i].Name < m.Entries[j].Name })
	return m.Entries, nil
}

func (v *Vault) Extract(id, output, passphrase string) error {
	lock, err := acquireLock(v.root, false)
	if err != nil {
		return err
	}
	defer releaseLock(lock)
	if !validID(id) {
		return errors.New("invalid entry ID")
	}
	m, err := v.readManifestUnlocked(passphrase)
	if err != nil {
		return err
	}
	var entry *Entry
	for i := range m.Entries {
		if m.Entries[i].ID == id {
			entry = &m.Entries[i]
			break
		}
	}
	if entry == nil {
		return errors.New("entry not found")
	}
	if _, err := os.Lstat(output); err == nil {
		return errors.New("output already exists; refusing to overwrite")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(output), 0700); err != nil {
		return err
	}
	src := filepath.Join(v.root, "objects", id+".age")
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	ident, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return err
	}
	ident.SetMaxWorkFactor(20)
	r, err := age.Decrypt(f, ident)
	if err != nil {
		return fmt.Errorf("decrypt object: %w", err)
	}
	payload := bufio.NewReader(r)
	header, err := payload.ReadString('\n')
	fields := strings.Fields(header)
	var gotSize int64
	if len(fields) == 3 {
		gotSize, _ = strconv.ParseInt(fields[2], 10, 64)
	}
	if err != nil || len(fields) != 3 || fields[0] != "GOV1" || fields[1] != id || gotSize != entry.Size {
		return errors.New("encrypted object metadata does not match manifest entry")
	}
	tmp, err := os.CreateTemp(filepath.Dir(output), ".govault-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	n, copyErr := io.Copy(tmp, payload)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	for _, e := range []error{copyErr, syncErr, closeErr} {
		if e != nil {
			return e
		}
	}
	if n != entry.Size {
		return errors.New("authenticated object size does not match manifest")
	}
	return publishNoReplace(tmpName, output)
}

func (v *Vault) Verify(passphrase string) error {
	lock, err := acquireLock(v.root, false)
	if err != nil {
		return err
	}
	defer releaseLock(lock)
	m, err := v.readManifestUnlocked(passphrase)
	if err != nil {
		return err
	}
	expected := map[string]bool{}
	for _, e := range m.Entries {
		expected[e.ID+".age"] = true
		f, err := os.Open(filepath.Join(v.root, "objects", e.ID+".age"))
		if err != nil {
			return fmt.Errorf("entry %s: %w", e.ID, err)
		}
		ident, _ := age.NewScryptIdentity(passphrase)
		ident.SetMaxWorkFactor(20)
		r, err := age.Decrypt(f, ident)
		if err != nil {
			f.Close()
			return fmt.Errorf("entry %s: %w", e.ID, err)
		}
		payload := bufio.NewReader(r)
		header, headerErr := payload.ReadString('\n')
		fields := strings.Fields(header)
		var gotSize int64
		if len(fields) == 3 {
			gotSize, _ = strconv.ParseInt(fields[2], 10, 64)
		}
		if headerErr != nil || len(fields) != 3 || fields[0] != "GOV1" || fields[1] != e.ID || gotSize != e.Size {
			f.Close()
			return fmt.Errorf("entry %s: encrypted object metadata mismatch", e.ID)
		}
		n, readErr := io.Copy(io.Discard, payload)
		closeErr := f.Close()
		if readErr != nil {
			return readErr
		}
		if closeErr != nil {
			return closeErr
		}
		if n != e.Size {
			return fmt.Errorf("entry %s: size mismatch", e.ID)
		}
	}
	items, err := os.ReadDir(filepath.Join(v.root, "objects"))
	if err != nil {
		return err
	}
	for _, item := range items {
		if !expected[item.Name()] {
			return fmt.Errorf("unexpected object: %s", item.Name())
		}
	}
	return nil
}

// PlanRemove authenticates the vault and resolves an entry without changing vault state.
func (v *Vault) PlanRemove(id, passphrase string) (Entry, error) {
	lock, err := acquireLock(v.root, false)
	if err != nil {
		return Entry{}, err
	}
	defer releaseLock(lock)
	if !validID(id) {
		return Entry{}, errors.New("invalid entry ID")
	}
	m, err := v.readManifestUnlocked(passphrase)
	if err != nil {
		return Entry{}, err
	}
	for _, entry := range m.Entries {
		if entry.ID == id {
			return entry, nil
		}
	}
	return Entry{}, errors.New("entry not found")
}

func (v *Vault) Remove(id, passphrase string) error {
	lock, err := acquireLock(v.root, true)
	if err != nil {
		return err
	}
	defer releaseLock(lock)
	if !validID(id) {
		return errors.New("invalid entry ID")
	}
	m, err := v.readManifestUnlocked(passphrase)
	if err != nil {
		return err
	}
	if err := recoverObjects(v.root, m); err != nil {
		return fmt.Errorf("recover vault objects: %w", err)
	}
	i := -1
	for n := range m.Entries {
		if m.Entries[n].ID == id {
			i = n
			break
		}
	}
	if i < 0 {
		return errors.New("entry not found")
	}
	old := m.Entries[i]
	m.Entries = append(m.Entries[:i], m.Entries[i+1:]...)
	writeManifest := v.writeManifest
	if v.publish != nil {
		writeManifest = func(m manifest, passphrase string) error {
			return v.writeManifestWithPublisher(m, passphrase, v.publish)
		}
	}
	if err := writeManifest(m, passphrase); err != nil {
		return err
	}
	objectPath := filepath.Join(v.root, "objects", old.ID+".age")
	removeObject := v.removeObject
	if removeObject == nil {
		removeObject = os.Remove
	}
	if err := removeObject(objectPath); err != nil {
		return fmt.Errorf("manifest updated but object cleanup failed for %s: %w", old.ID, err)
	}
	return nil
}

func (v *Vault) Info(passphrase string) (Metadata, int, int64, error) {
	lock, err := acquireLock(v.root, false)
	if err != nil {
		return Metadata{}, 0, 0, err
	}
	defer releaseLock(lock)
	m, err := v.readManifestUnlocked(passphrase)
	if err != nil {
		return Metadata{}, 0, 0, err
	}
	var n int64
	items, err := os.ReadDir(filepath.Join(v.root, "objects"))
	if err != nil {
		return Metadata{}, 0, 0, err
	}
	for _, item := range items {
		if i, e := item.Info(); e == nil {
			n += i.Size()
		}
	}
	return Metadata{formatVersion, "age+scrypt"}, len(m.Entries), n, nil
}

func validID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}
func ensureObjects(root string) error {
	i, e := os.Lstat(filepath.Join(root, "objects"))
	if e != nil {
		return e
	}
	if !i.IsDir() || i.Mode()&os.ModeSymlink != 0 {
		return errors.New("objects path is unsafe")
	}
	return nil
}
func writeJSON(path string, value any) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	return json.NewEncoder(f).Encode(value)
}
func publish(src, dst string) error {
	return os.Rename(src, dst)
}
func publishNoReplace(src, dst string) error {
	_, e := os.Lstat(dst)
	if e == nil {
		return errors.New("output already exists; refusing to overwrite")
	}
	if !errors.Is(e, fs.ErrNotExist) {
		return e
	}
	if err := os.Link(src, dst); err != nil {
		return err
	}
	return os.Remove(src)
}
