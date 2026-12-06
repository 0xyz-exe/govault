package vault

import (
	"fmt"
	"os"
	"path/filepath"
)

// recoverObjects refuses to guess ownership of unreferenced files. Without a
// durable transaction provenance record, even a valid-looking object filename
// could belong to an external actor. Call under the exclusive vault lock, after
// authenticating the manifest.
func recoverObjects(root string, committed manifest) error {
	if err := ensureObjects(root); err != nil {
		return err
	}
	referenced := make(map[string]struct{}, len(committed.Entries))
	for _, entry := range committed.Entries {
		referenced[entry.ID+".age"] = struct{}{}
	}
	objects := filepath.Join(root, "objects")
	items, err := os.ReadDir(objects)
	if err != nil {
		return err
	}
	for _, item := range items {
		name := item.Name()
		if _, ok := referenced[name]; ok {
			if item.IsDir() || item.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing unsafe committed object: %s", name)
			}
			continue
		}
		return fmt.Errorf("unreferenced object requires explicit review; preserved: %s", name)
	}
	return nil
}
