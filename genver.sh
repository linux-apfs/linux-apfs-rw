#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Script to generate the module version header
#

if command -v git >/dev/null 2>&1 && [ -d .git ]; then
	GIT_COMMIT=$(git describe --tags HEAD 2>/dev/null | tail -c 9)
	if [ -z "$GIT_COMMIT" ]; then
		GIT_COMMIT=$(git rev-parse --short=8 HEAD 2>/dev/null)
	fi
fi
if [ -z "$GIT_COMMIT" ]; then
	GIT_COMMIT="$(grep PACKAGE_VERSION dkms.conf | cut -d '"' -f2)?"
fi

printf '#define GIT_COMMIT\t"%s"\n' "$GIT_COMMIT" > version.h
