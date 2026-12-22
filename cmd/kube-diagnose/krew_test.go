package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// plugins/diagnose.yaml is what `kubectl krew install` reads. It is written by hand after a release, when the
// checksums are known, so a version bumped in one place and not in another would install the wrong archive or none.
func TestKrewManifestAgreesWithItself(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	manifest := read(filepath.Join("plugins", "diagnose.yaml"))
	m := regexp.MustCompile(`(?m)^  version: v(\d+\.\d+\.\d+)$`).FindStringSubmatch(manifest)
	if m == nil {
		t.Fatal("no version in plugins/diagnose.yaml")
	}
	version := m[1]
	if !strings.Contains(read("CHANGELOG.md"), "## ["+version+"] - ") {
		t.Errorf("plugins/diagnose.yaml installs %s, which the CHANGELOG has no release for", version)
	}

	platforms := regexp.MustCompile(`(?m)^PLATFORMS\s*[:?]?=\s*(.+)$`).FindStringSubmatch(read("Makefile"))
	if platforms == nil {
		t.Fatal("no PLATFORMS in the Makefile")
	}
	want := strings.Fields(platforms[1])
	blocks := strings.Split(manifest, "  - selector:\n")[1:]
	if len(blocks) != len(want) {
		t.Errorf("the manifest has %d platforms and a release has %d", len(blocks), len(want))
	}
	sums := map[string]string{}
	for _, platform := range want {
		goos, arch, _ := strings.Cut(platform, "/")
		found := false
		for _, block := range blocks {
			if !strings.Contains(block, "os: "+goos+"\n") || !strings.Contains(block, "arch: "+arch+"\n") {
				continue
			}
			found = true
			uri := fmt.Sprintf("uri: https://github.com/sunilmehta-si/kube-diagnose/releases/download/v%[1]s/kube-diagnose-v%[1]s-%[2]s-%[3]s.tar.gz\n",
				version, goos, arch)
			if !strings.Contains(block, uri) {
				t.Errorf("%s: want %s", platform, uri)
			}
			bin := "bin: kubectl-diagnose\n"
			if goos == "windows" {
				bin = "bin: kubectl-diagnose.exe\n"
			}
			if !strings.Contains(block, bin) {
				t.Errorf("%s: want %s", platform, bin)
			}
			sum := regexp.MustCompile(`sha256: ([0-9a-f]{64})\n`).FindStringSubmatch(block)
			if sum == nil {
				t.Errorf("%s has no sha256", platform)
			} else if other, dup := sums[sum[1]]; dup {
				t.Errorf("%s and %s have the same sha256", platform, other)
			} else {
				sums[sum[1]] = platform
			}
		}
		if !found {
			t.Errorf("the manifest has no %s", platform)
		}
	}
}
