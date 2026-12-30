# SPDX-License-Identifier: Apache-2.0 AND LGPL-2.1-or-later
# Copyright (C) Landstrip Contributors

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man
VARLINKDIR ?= $(PREFIX)/share/landstrip/varlink
INTERFACES := $(wildcard crates/landstrip-protocol/varlink/*.varlink)
CARGO ?= cargo
CARGO_ZIGBUILD ?= cargo-zigbuild
CONTAINER ?= $(if $(shell command -v container),container,docker)
INSTALL ?= install
NODE ?= node
RM ?= rm -f
GROFF ?= groff
LEXGROG ?= lexgrog
MANDOC ?= mandoc

.PHONY: default help all ci clippy check-artwork check-man package publish-check publish
.PHONY: install uninstall clean

help: ## Show this help
	@awk -F ':[^#]*## ?' '/^[a-z_-]+:[^#]*##/{printf "  make %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

default: help

all: ## Build landstrip
	$(CARGO) build

clippy: ## Lint with clippy
	$(CARGO) clippy --workspace --all-targets

check-artwork: ## Lint artwork copyright and license notices
	$(NODE) scripts/check-artwork.mjs

check-man: man/man1/landstrip.1 ## Lint landstrip(1)
	$(LEXGROG) $<
	$(MANDOC) -Tlint -Wstyle $<
	@warnings="$$( $(GROFF) -man -Tutf8 -ww -z $< 2>&1 )" && test -z "$$warnings" || \
		{ printf '%s\n' "$$warnings" >&2; exit 1; }

package: ## Package release binaries
	CARGO="$(CARGO)" CARGO_ZIGBUILD="$(CARGO_ZIGBUILD)" CONTAINER="$(CONTAINER)" \
		NODE="$(NODE)" ./scripts/package.sh $(PLATFORMS)

publish-check: ## Check native release inputs and crates.io before tagging
publish: ## Publish the signed native release and workspace crates
publish publish-check: SHELL := /bin/bash
publish publish-check:
	@set -euo pipefail; \
		work="$$(mktemp -d "$${TMPDIR:-/tmp}/landstrip-publish.XXXXXXXX")"; \
		trap 'rm -rf "$$work"' EXIT; \
		CARGO="$(CARGO)" "$(NODE)" scripts/publish.mjs "$@" "$$work"

install: SHELL := /bin/bash
install: ## Install landstrip
	set -euo pipefail; \
	executable="$$( $(CARGO) build --release --bin landstrip \
		--message-format=json-render-diagnostics | \
		$(NODE) scripts/landstrip-executable.mjs )"; \
	$(INSTALL) -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)/man1" \
		"$(DESTDIR)$(VARLINKDIR)"; \
	$(INSTALL) -m 755 "$$executable" "$(DESTDIR)$(BINDIR)/landstrip"
	$(INSTALL) -m 644 man/man1/landstrip.1 "$(DESTDIR)$(MANDIR)/man1/landstrip.1"
	$(INSTALL) -m 644 $(INTERFACES) "$(DESTDIR)$(VARLINKDIR)/"

uninstall: ## Uninstall landstrip
	$(RM) "$(DESTDIR)$(BINDIR)/landstrip" "$(DESTDIR)$(MANDIR)/man1/landstrip.1"
	for file in $(notdir $(INTERFACES)); do \
		$(RM) "$(DESTDIR)$(VARLINKDIR)/$$file" || exit 1; \
	done

clean: SHELL := /bin/bash
clean: ## Remove build artifacts
	$(CARGO) clean
	@set -euo pipefail; \
	version='[0-9]+\.[0-9]+\.[0-9]+'; \
	suffix='\.(AppImage|tar\.gz)(\.(sha256|commit))?'; \
	for platform in {darwin,linux,win32}-{arm64,x64}; do \
		[[ ! -L artifacts ]] || continue; \
		pattern="^artifacts/landstrip-$$version-$$platform$$suffix$$"; \
		for file in artifacts/landstrip-*-$$platform.*; do \
			[[ $$file =~ $$pattern ]] || continue; \
			[[ ! -L $$file && -f $$file ]] || continue; \
			$(RM) "$$file"; \
		done; \
	done

ci: ## Check native builds, services and sandbox behavior
	CARGO="$(CARGO)" NODE="$(NODE)" ./scripts/ci.sh
