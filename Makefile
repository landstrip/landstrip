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
VERSION ?=

.PHONY: default help all ci clippy check-man package publish install uninstall clean

help: ## Show this help
	@awk -F ':[^#]*## ?' '/^[a-z_-]+:[^#]*##/{printf "  make %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

default: help

all: ## Build landstrip
	$(MAKE) -C packages/landstrip $@ CARGO="$(CARGO)" \
		CARGO_ZIGBUILD="$(CARGO_ZIGBUILD)" NODE="$(NODE)"

clippy: ## Lint with clippy
	$(MAKE) -C packages/landstrip $@ CARGO="$(CARGO)" \
		CARGO_ZIGBUILD="$(CARGO_ZIGBUILD)" NODE="$(NODE)"

check-man: packages/landstrip/man/man1/landstrip.1 ## Lint landstrip(1)
	$(LEXGROG) $<
	$(MANDOC) -Tlint -Wstyle $<
	@warnings="$$( $(GROFF) -man -Tutf8 -ww -z $< 2>&1 )" && test -z "$$warnings" || \
		{ printf '%s\n' "$$warnings" >&2; exit 1; }

package: ## Package release binaries
	$(MAKE) -C packages/landstrip $@ CARGO="$(CARGO)" \
		CARGO_ZIGBUILD="$(CARGO_ZIGBUILD)" CONTAINER="$(CONTAINER)" NODE="$(NODE)"

install: ## Install landstrip
	$(MAKE) -C packages/landstrip $@ CARGO="$(CARGO)" \
		CARGO_ZIGBUILD="$(CARGO_ZIGBUILD)" NODE="$(NODE)"

uninstall: ## Uninstall landstrip
	$(MAKE) -C packages/landstrip $@ CARGO="$(CARGO)" \
		CARGO_ZIGBUILD="$(CARGO_ZIGBUILD)" NODE="$(NODE)"

clean: ## Remove build artifacts
	$(MAKE) -C packages/landstrip $@ CARGO="$(CARGO)" \
		CARGO_ZIGBUILD="$(CARGO_ZIGBUILD)" NODE="$(NODE)"

ci: ## Run the local CI script
	CARGO="$(CARGO)" MANDOC="$(MANDOC)" NODE="$(NODE)" NPM="$(NPM)" \
		./scripts/ci.sh

publish: ## Publish the release, waiting for npm provenance and verifying the result
	CARGO="$(CARGO)" GH="$(GH)" NODE="$(NODE)" NPM="$(NPM)" \
		./scripts/publish.sh "$(VERSION)"
