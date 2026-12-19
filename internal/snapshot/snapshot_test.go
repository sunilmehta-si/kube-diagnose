package snapshot

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWriteLeavesTheFileReadableByItsOwnerOnly holds Write to its comment and record's help: the file holds object
// names, labels and log lines, so only its owner may read it, also when it replaces a file that others could read.
func TestWriteLeavesTheFileReadableByItsOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"new.json", "old.json.gz"} {
		path := filepath.Join(dir, name)
		if name == "old.json.gz" {
			if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := Write(path, &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}}); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := fi.Mode().Perm(); mode != 0o600 {
			t.Errorf("%s: mode %o; want 600", name, mode)
		}
		back, err := Read(path)
		if err != nil || back.Namespaces[0] != "shop" {
			t.Errorf("%s: read back %v, %v", name, back, err)
		}
	}
}
