BINARY  := awg-manager
PREFIX  ?= /usr/local
DESTDIR ?=

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X github.com/tunaflsh/awg-manager/internal/cli.Version=$(VERSION) \
	-X github.com/tunaflsh/awg-manager/internal/cli.Commit=$(COMMIT) \
	-X github.com/tunaflsh/awg-manager/internal/cli.Date=$(DATE)

.PHONY: build test test-race vet install clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/awg-manager

test:
	go test -v ./...

test-race:
	go test -v -race ./...

vet:
	go vet ./...

install: build
	install -Dm755 $(BINARY) $(DESTDIR)$(PREFIX)/bin/$(BINARY)
	install -Dm644 examples/config.toml $(DESTDIR)$(PREFIX)/share/doc/$(BINARY)/config.toml.example
	install -Dm644 sysctl.d/30-awg-manager.conf $(DESTDIR)$(PREFIX)/lib/sysctl.d/30-awg-manager.conf
	install -Dm644 tmpfiles.d/awg-manager.conf $(DESTDIR)$(PREFIX)/lib/tmpfiles.d/awg-manager.conf
	install -Dm644 firewalld/services/awg-manager.xml $(DESTDIR)$(PREFIX)/lib/firewalld/services/awg-manager.xml
	install -Dm644 firewalld/zones/awg-manager.xml $(DESTDIR)$(PREFIX)/lib/firewalld/zones/awg-manager.xml
	install -Dm644 firewalld/policies/awg-manager-forward.xml $(DESTDIR)$(PREFIX)/lib/firewalld/policies/awg-manager-forward.xml
	sed 's|/usr/bin/awg-manager|$(PREFIX)/bin/awg-manager|g' systemd/system/awg-manager-ddns.service \
		| install -Dm644 /dev/stdin $(DESTDIR)$(PREFIX)/lib/systemd/system/awg-manager-ddns.service

clean:
	rm -f $(BINARY) coverage.out
