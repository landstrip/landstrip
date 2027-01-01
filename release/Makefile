# SPDX-License-Identifier: Apache-2.0 AND LGPL-2.1-or-later
# Copyright (C) Landstrip Contributors

export MAKE WORKSPACE

.PHONY: help integration check-release

help:
	@printf '%s\n' \
		'make integration            Test both extensions with a local build' \
		'make check-release          Verify versions and build the site'

integration check-release:
	bash scripts/integration.sh $@
