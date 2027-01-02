# SPDX-License-Identifier: Apache-2.0 AND LGPL-2.1-or-later
# Copyright (C) Landstrip Contributors

export MAKE WORKSPACE VERSION ORGWIDE ORGWIDE_CONFIG ORGWIDE_PUBLISHERS

.PHONY: help integration check-release release push publish

help:
	@printf '%s\n' \
		'make integration    Test both extensions with a local build' \
		'make check-release  Verify versions and build the site' \
		'' \
		'From the workspace root:' \
		'  orgwide landstrip/orgwide.kdl verify' \
		'  orgwide landstrip/orgwide.kdl release X.Y.Z' \
		'  orgwide landstrip/orgwide.kdl push X.Y.Z' \
		'  orgwide landstrip/orgwide.kdl publish X.Y.Z'

integration check-release release push publish:
	bash scripts/integration.sh $@
