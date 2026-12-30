# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Landstrip Contributors

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man
VARLINKDIR ?= $(PREFIX)/share/landstrip/varlink
INTERFACES := $(wildcard ../landstrip-protocol/varlink/*.varlink)
CARGO ?= cargo
CARGO_ZIGBUILD ?= cargo-zigbuild
CONTAINER ?= $(if $(shell command -v container),container,docker)
INSTALL ?= install
NODE ?= node
RM ?= rm -f

.PHONY: all clippy package install uninstall clean

all:
	$(CARGO) build

clippy:
	$(CARGO) clippy --workspace --all-targets

package:
	CARGO_ZIGBUILD="$(CARGO_ZIGBUILD)" CONTAINER="$(CONTAINER)" NODE="$(NODE)" \
		./scripts/package.sh $(PLATFORMS)

install: SHELL := /bin/bash
install:
	set -euo pipefail; \
	executable="$$( $(CARGO) build --release --bin landstrip \
		--message-format=json-render-diagnostics | \
		$(NODE) scripts/landstrip-executable.mjs )"; \
	$(INSTALL) -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)/man1" \
		"$(DESTDIR)$(VARLINKDIR)"; \
	$(INSTALL) -m 755 "$$executable" "$(DESTDIR)$(BINDIR)/landstrip"
	$(INSTALL) -m 644 man/man1/landstrip.1 "$(DESTDIR)$(MANDIR)/man1/landstrip.1"
	$(INSTALL) -m 644 $(INTERFACES) "$(DESTDIR)$(VARLINKDIR)/"

uninstall:
	$(RM) "$(DESTDIR)$(BINDIR)/landstrip" "$(DESTDIR)$(MANDIR)/man1/landstrip.1"
	for file in $(notdir $(INTERFACES)); do \
		$(RM) "$(DESTDIR)$(VARLINKDIR)/$$file" || exit 1; \
	done

clean:
	$(CARGO) clean
