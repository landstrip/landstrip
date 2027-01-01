# SPDX-License-Identifier: Apache-2.0 AND LGPL-2.1-or-later
# Copyright (C) Landstrip Contributors

export MAKE WORKSPACE VERSION ORGWIDE

.PHONY: help integration check-release release push publish

help:
	@printf '%s\n' \
		'make integration            Test both extensions with a local build' \
		'make check-release          Verify versions and build the site' \
		'make release VERSION=X.Y.Z  Prepare and sign all five releases' \
		'make push VERSION=X.Y.Z     Push each branch with its signed tag' \
		'make publish [VERSION=X.Y.Z] Publish the signed releases'

integration check-release release push publish:
	bash scripts/integration.sh $@
