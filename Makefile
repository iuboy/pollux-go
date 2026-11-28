## pollux-go build & test targets
##
## Usage:
##   make test             # run all tests incl. integration (race detector on)
##   make test-unit        # run only unit/functional tests (skips //go:build integration)
##   make test-integration # run only the integration suite (-tags=integration)
##   make cover            # coverage with -coverpkg (counts test/ integration coverage)
##   make cover-html       # same, rendered as HTML (opens coverage.html)
##   make vet              # go vet
##   make gosec            # security scan (excludes reviewed-as-safe rules)
##   make build            # build all packages
##   make doc              # preview package docs locally (what pkg.go.dev renders)
##
## Integration tests are gated behind the `integration` build tag because they
## need external resources (Tongsuo binary, real sockets, RFC 8998 interop).
## `make test` and `make test-integration` enable it; `make test-unit` does not.

GO ?= go
COVER_PROFILE ?= coverage.out
COVER_HTML ?= coverage.html

# gosec rules excluded after manual review (see .gosec.json for the rationale):
#   G104 — ignored errors are conn.Close() on already-failed TLS handshakes
#   G115 — integer narrowing in protocol fixed-width field encoding (big-endian
#          length/version/cipher bytes, nonce counter XOR); values are protocol-bounded
#   G304 — path inclusion from configurable cert/key paths (caller-controlled config)
#   G401/G405/G501/G502/G505 — legacy crypto (MD5/SHA1/DES) used only by smx509
#          PBE/legacy-cert compatibility paths
#   G402  — InsecureSkipVerify is a caller config flag with fail-closed defaults
# Listed on the command line because gosec dev ignores the config's "exclude" key.
# G103 (unsafe) is NOT excluded: a new unsafe call anywhere outside the
# `#nosec`-annotated memsecure zeroing helpers is reported and fails the gate.
GOSEC_EXCLUDE ?= G104,G115,G304,G401,G402,G405,G501,G502,G505

.PHONY: test test-unit test-integration cover cover-html vet gosec build clean fmt fmt-check doc

## build: compile all packages
build:
	$(GO) build ./...

## vet: run go vet
vet:
	$(GO) vet ./...

## gosec: run gosec, excluding reviewed-as-safe rules (see GOSEC_EXCLUDE above).
## The vendored quic-go/ fork is excluded (upstream code with its own unsafe
## socket helpers that we cannot change) — same exclusion CI applies, keeping
## local `make gosec` in sync with the CI lint job.
##
## gosec is fed DIRECTORIES, not `go list` import paths: since v2.30.0 an
## argument gosec cannot resolve as a path is skipped ("Skipping: … Path
## doesn't exist") with exit status 0, so the import-path form scanned zero
## files while staying green (and `-quiet` hid the Skipping lines). Without
## `-quiet` the run ends in a summary whose `Files:` count must be non-zero.
gosec:
	@dirs=$$(go list ./... | grep -v '/quic-go' \
		| sed -e 's#^github.com/iuboy/pollux-go$$#.#' -e 's#^github\.com/iuboy/pollux-go/#./#'); \
	out=$$(printf '%s\n' "$$dirs" | xargs gosec -exclude $(GOSEC_EXCLUDE) 2>&1) && rc=0 || rc=$$?; \
	esc=$$(printf '\033'); \
	plain=$$(printf '%s\n' "$$out" | sed -E "s/$${esc}\\[[0-9;]*m//g"); \
	printf '%s\n' "$$plain"; \
	if printf '%s\n' "$$plain" | grep -Eq '^[[:space:]]*Files[[:space:]]*:[[:space:]]*0$$'; then \
		echo "gosec scanned 0 files"; exit 1; fi; \
	exit $$rc

## test: run all tests incl. integration (race detector enabled).
test:
	$(GO) test -race -tags=integration ./...

## test-unit: run unit + functional tests only (integration files are excluded
## by the `integration` build tag). Fast feedback loop for day-to-day work.
test-unit:
	$(GO) test -race ./...

## test-integration: run the integration suite (files with //go:build
## integration). Requires the Tongsuo binary at /opt/local/tongsuo for the
## cross-library interop tests; missing deps are reported via t.Skip.
##
## NOTE: Go build tags are additive — -tags=integration only ADDS integration
## files to the build, it does not exclude unit tests. So this target runs the
## full suite (unit + integration), same as `make test`. To run a single
## integration test by name, use:
##   go test -race -tags=integration -run '<TestName>' ./<pkg>/...
## Convention: integration test functions live in files gated by the build
## tag, so they only execute under this target (or `make test`).
test-integration:
	$(GO) test -race -tags=integration ./...

## cover: line coverage counting integration tests in test/ against every package.
## The default `go test -cover ./...` only credits each package with its own
## _test.go files; protocol packages (tlcp, http, smx509) are exercised by the
## integration suite under test/, so -coverpkg=./... is required to reflect the
## true coverage of those wrapper layers.
cover:
	$(GO) test -race -tags=integration -coverprofile=$(COVER_PROFILE) -coverpkg=./... ./...
	@echo "--- Total coverage (integration-inclusive) ---"
	@$(GO) tool cover -func=$(COVER_PROFILE) | tail -1
	@echo "--- Per-package aggregate (avg of function coverage) ---"
	@$(GO) tool cover -func=$(COVER_PROFILE) \
		| awk -F'\t' '/github.com\/iuboy\/pollux-go\// { \
			path=$$1; sub(/github.com\/iuboy\/pollux-go\//, "", path); \
			split(path, a, "/"); pkg=a[1]; \
			if (a[1]=="internal") pkg=a[1]"/"a[2]; \
			pct=$$NF; sub(/%/, "", pct); \
			sum[pkg]+=pct; n[pkg]++; \
		} END { \
			for (p in n) printf "  %-18s %.1f%%\n", p, sum[p]/n[p]; \
		}' | sort

## cover-html: render coverage as HTML
cover-html: cover
	$(GO) tool cover -html=$(COVER_PROFILE) -o $(COVER_HTML)
	@echo "Coverage report: $(COVER_HTML)"

## fmt: format all Go sources
fmt:
	$(GO) fmt ./...

## fmt-check: verify all sources are gofmt-clean (CI gate, non-destructive).
## Lists any files needing formatting; exits non-zero on drift. The vendored
## quic-go/ fork is excluded (upstream code, PATCHES.md), matching the CI
## gosec/staticcheck exclusions. Run before pushing to catch the same drift
## CI's gofmt step would flag.
fmt-check:
	@if diff=$$(gofmt -l . | grep -v '^quic-go/'); then \
		echo "gofmt drift in:"; echo "$$diff"; \
		echo "fix with: make fmt  (or gofmt -w <file>)"; exit 1; \
	fi

## clean: remove coverage artifacts
clean:
	rm -f $(COVER_PROFILE) $(COVER_HTML)

## doc: preview package documentation locally with pkgsite (the same renderer
## as pkg.go.dev). Install once with:
##   go install golang.org/x/pkgsite/cmd/pkgsite@latest
doc:
	pkgsite -open .
