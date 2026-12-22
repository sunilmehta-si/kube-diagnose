package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"testing"
)

// A release archive holds the license as well as both binaries: the Apache License asks for a copy with every
// distribution, and Krew refuses a plugin whose archive has none.
func TestReleaseArchiveHoldsBinariesAndLicense(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a release archive")
	}
	dist := t.TempDir()
	cmd := exec.Command("make", "dist", "PLATFORMS=linux/amd64 windows/amd64", "VERSION=v0.0.0-test", "DIST="+dist)
	cmd.Dir = filepath.Join("..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make dist: %v\n%s", err, out)
	}
	license, err := os.ReadFile(filepath.Join("..", "..", "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	for archive, want := range map[string][]string{
		"kube-diagnose-v0.0.0-test-linux-amd64.tar.gz":   {"LICENSE", "kube-diagnose", "kubectl-diagnose"},
		"kube-diagnose-v0.0.0-test-windows-amd64.tar.gz": {"LICENSE", "kube-diagnose.exe", "kubectl-diagnose.exe"},
	} {
		files := readArchive(t, filepath.Join(dist, archive))
		var names []string
		for name := range files {
			names = append(names, name)
		}
		slices.Sort(names)
		if !slices.Equal(names, want) {
			t.Errorf("%s holds %v, want %v", archive, names, want)
		}
		if string(files["LICENSE"]) != string(license) {
			t.Errorf("%s: its LICENSE is not the repository's", archive)
		}
	}
}

func readArchive(t *testing.T, name string) map[string][]byte {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for r := tar.NewReader(gz); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if files[path.Clean(h.Name)], err = io.ReadAll(r); err != nil {
			t.Fatal(err)
		}
	}
}
