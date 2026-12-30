# SPDX-License-Identifier: Apache-2.0
# Copyright (C) Landstrip Contributors

CARGO ?= cargo
CARGO_ZIGBUILD ?= cargo-zigbuild
CONTAINER ?= $(if $(shell command -v container),container,docker)
GH ?= gh
GROFF ?= groff
LEXGROG ?= lexgrog
MANDOC ?= mandoc
NODE ?= node
NPM ?= npm
RM ?= rm -f
VERSION ?=

.PHONY: default help all ci clippy check-artwork check-man package release publish install uninstall clean

help: ## Show this help
	@awk -F ':[^#]*## ?' '/^[a-z_-]+:[^#]*##/{printf "  make %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

default: help

all: ## Build landstrip

clippy: ## Lint with clippy

check-artwork: ## Lint artwork copyright and license notices
	$(NODE) scripts/check-artwork.mjs

check-man: packages/landstrip/man/man1/landstrip.1 ## Lint landstrip(1)
	$(LEXGROG) $<
	$(MANDOC) -Tlint -Wstyle $<
	@warnings="$$( $(GROFF) -man -Tutf8 -ww -z $< 2>&1 )" && test -z "$$warnings" || \
		{ printf '%s\n' "$$warnings" >&2; exit 1; }

package: ## Package release binaries
	$(MAKE) -C packages/landstrip $@ CARGO="$(CARGO)" \
		CARGO_ZIGBUILD="$(CARGO_ZIGBUILD)" CONTAINER="$(CONTAINER)" NODE="$(NODE)"

install: ## Install landstrip

uninstall: ## Uninstall landstrip

clean: SHELL := /bin/bash
clean: ## Remove build artifacts
	$(MAKE) -C packages/landstrip $@ CARGO="$(CARGO)"
	@set -euo pipefail; \
	version='[0-9]+\.[0-9]+\.[0-9]+'; \
	suffix='\.(AppImage|tar\.gz)(\.(sha256|commit))?'; \
	for platform in {darwin,linux,win32}-{arm64,x64}; do \
		dir=npm/$$platform; \
		if [[ ! -L npm && ! -L $$dir && ! -L $$dir/bin ]]; then \
			binary=$$dir/bin/landstrip; \
			if [[ $$platform == win32-* ]]; then binary+=.exe; fi; \
			if [[ ! -L $$binary && -f $$binary ]]; then \
				$(RM) "$$binary"; \
			fi; \
		fi; \
		[[ ! -L artifacts ]] || continue; \
		pattern="^artifacts/landstrip-$$version-$$platform$$suffix$$"; \
		for file in artifacts/landstrip-*-$$platform.*; do \
			[[ $$file =~ $$pattern ]] || continue; \
			[[ ! -L $$file && -f $$file ]] || continue; \
			$(RM) "$$file"; \
		done; \
	done

all clippy install uninstall:
	$(MAKE) -C packages/landstrip $@ CARGO="$(CARGO)" \
		CARGO_ZIGBUILD="$(CARGO_ZIGBUILD)" NODE="$(NODE)"

ci: ## Run the local CI script
	CARGO="$(CARGO)" MANDOC="$(MANDOC)" NODE="$(NODE)" NPM="$(NPM)" \
		./scripts/ci.sh

release: ## Bump versions and create a signed tag (VERSION=X.Y.Z)
	CARGO="$(CARGO)" NODE="$(NODE)" NPM="$(NPM)" \
		./scripts/release.sh "$(VERSION)"

publish: ## Publish the release, waiting for npm provenance and verifying the result
	CARGO="$(CARGO)" GH="$(GH)" NODE="$(NODE)" NPM="$(NPM)" \
		./scripts/publish.sh "$(VERSION)"
