# kube-diagnose: make test runs what CI's test job runs.
GO      ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/sunilmehta-si/kube-diagnose/internal/cli.version=$(VERSION)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
DIST := dist

.PHONY: build test vuln docs dist

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/kube-diagnose ./cmd/kube-diagnose

# Twice: with the race detector and -short, where the tests that read every recording read one in eight, and without
# the detector, where they read them all.
test:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "run gofmt -w ."; exit 1; }
	$(GO) vet ./...
	$(GO) test -race -short -count=1 ./...
	$(GO) test -count=1 ./...

vuln:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...

# Rewrite docs/rules.md from the rule catalogue after adding or changing a rule.
docs:
	$(GO) test ./internal/diagnose -run TestRulesDocIsCurrent -update-docs

# Release binaries for every platform, with checksums. Each archive holds kube-diagnose, kubectl-diagnose and the license.
# COPYFILE_DISABLE keeps macOS's tar from adding ._ files.
dist:
	@mkdir -p $(DIST)
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "build $$os/$$arch"; \
		mkdir -p $(DIST)/$$os-$$arch && \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags '$(LDFLAGS)' \
			-o $(DIST)/$$os-$$arch/kube-diagnose$$ext ./cmd/kube-diagnose || exit 1; \
		cp $(DIST)/$$os-$$arch/kube-diagnose$$ext $(DIST)/$$os-$$arch/kubectl-diagnose$$ext; \
		cp LICENSE $(DIST)/$$os-$$arch/LICENSE || exit 1; \
		COPYFILE_DISABLE=1 tar -czf $(DIST)/kube-diagnose-$(VERSION)-$$os-$$arch.tar.gz -C $(DIST)/$$os-$$arch . || exit 1; \
	done
	cd $(DIST) && (sha256sum kube-diagnose-$(VERSION)-*.tar.gz 2>/dev/null || shasum -a 256 kube-diagnose-$(VERSION)-*.tar.gz) > checksums.txt
