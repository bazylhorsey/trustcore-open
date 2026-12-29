# Everyday commands. Each one is a plain go command you can also type yourself.

GO ?= go

.PHONY: all test race vet fmt check fuzz crosscheck demo airgap service witness attacks build cross verifier-is-independent

all: check

# The whole test suite.
test:
	$(GO) test ./...

# The same, with the race detector.
race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

# Fails if any file is not gofmt-formatted.
fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "not formatted:"; echo "$$out"; exit 1; fi

# What CI runs.
check: fmt vet race verifier-is-independent

# The verifier must not link the library that writes the log.
verifier-is-independent:
	@if $(GO) list -deps ./cmd/trustcore-verify | grep -E 'transparency-dev/tessera|cedar-policy|/logstore$$|/broker$$'; then \
		echo "trustcore-verify must not depend on the log writer, the broker or the language for office rules"; exit 1; fi

# A short run of every fuzz target.
fuzz:
	$(GO) test ./token -run '^$$' -fuzz FuzzVerify -fuzztime 20s -fuzzminimizetime 2s
	$(GO) test ./egress -run '^$$' -fuzz FuzzParse -fuzztime 20s -fuzzminimizetime 2s
	$(GO) test ./receipt -run '^$$' -fuzz FuzzParse -fuzztime 20s -fuzzminimizetime 2s
	$(GO) test ./audit -run '^$$' -fuzz FuzzReplay -fuzztime 20s -fuzzminimizetime 2s
	$(GO) test ./label -run '^$$' -fuzz FuzzResolve -fuzztime 20s -fuzzminimizetime 2s
	$(GO) test ./officerules -run '^$$' -fuzz FuzzParse -fuzztime 20s -fuzzminimizetime 2s
	$(GO) test ./quarantine -run '^$$' -fuzz FuzzNarrow -fuzztime 20s -fuzzminimizetime 2s

# Thousands of made-up logs, each judged by both checkers. Needs Python.
crosscheck:
	$(GO) test ./crosscheck -run BadLogs -v -rounds 10000 -timeout 30m

# Play the demo, then check what it wrote. The demo refuses to write over an
# existing demo-out directory; delete it yourself between runs.
demo:
	$(GO) run ./examples/demo
	$(GO) run ./cmd/trustcore-verify log demo-out/log --key demo-out/box.pub
	$(GO) run ./cmd/trustcore-verify receipt demo-out/receipt.txt --key demo-out/box.pub --log demo-out/log

# The air-gapped machine example, then check what it wrote. Like the demo, it
# refuses to write over an existing airgap-out directory.
airgap:
	$(GO) run ./examples/airgap
	$(GO) run ./cmd/trustcore-verify log airgap-out/log --key airgap-out/box.pub
	$(GO) run ./cmd/trustcore-verify receipt airgap-out/receipt.txt --key airgap-out/box.pub --log airgap-out/log

# The broker service, end to end, in a throwaway directory under /tmp.
service:
	sh examples/service/try.sh

# A box's log countersigned from outside, then written again by its owner.
witness:
	sh examples/witness/try.sh

# Run the injection test set and print what happened.
attacks:
	$(GO) run ./examples/attacks

build:
	$(GO) build -o trustcore-verify ./cmd/trustcore-verify
	$(GO) build -o trustcore-broker ./cmd/trustcore-broker
	$(GO) build -o trustcore-witness ./cmd/trustcore-witness

# The verifier and the witness for every platform, and the service for Linux
# and macOS, written to dist/. Each is one static file.
cross:
	@for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
		os=$${t%/*}; arch=$${t#*/}; ext=""; [ $$os = windows ] && ext=".exe"; \
		echo "$$t"; GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 $(GO) build -trimpath -o dist/trustcore-verify-$$os-$$arch$$ext ./cmd/trustcore-verify || exit 1; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 $(GO) build -trimpath -o dist/trustcore-witness-$$os-$$arch$$ext ./cmd/trustcore-witness || exit 1; \
		[ $$os = windows ] || GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 $(GO) build -trimpath -o dist/trustcore-broker-$$os-$$arch ./cmd/trustcore-broker || exit 1; \
	done
