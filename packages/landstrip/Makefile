# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) Landstrip Contributors

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man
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
	$(CARGO) clippy --all-targets

package:
	CARGO_ZIGBUILD="$(CARGO_ZIGBUILD)" CONTAINER="$(CONTAINER)" NODE="$(NODE)" \
		./scripts/package.sh $(PLATFORMS)

install:
	$(CARGO) build --release
	$(INSTALL) -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)/man1"
	$(INSTALL) -m 755 target/release/landstrip "$(DESTDIR)$(BINDIR)/landstrip"
	$(INSTALL) -m 644 man/man1/landstrip.1 "$(DESTDIR)$(MANDIR)/man1/landstrip.1"

uninstall:
	$(RM) "$(DESTDIR)$(BINDIR)/landstrip" "$(DESTDIR)$(MANDIR)/man1/landstrip.1"

clean:
	$(CARGO) clean
	$(RM) -r ../../artifacts
	$(RM) -r ../../npm/*/bin
