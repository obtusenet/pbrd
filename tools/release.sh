#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
#
# Make a release: tools/release.sh VERSION [SKIP_PUSH]   (make release VERSION=x.y.z)
#   1. clean tree on main, make test
#   2. version commit: lib/PBR/Version.pm and the port's V
#   3. dist/pbrd-VERSION.tar.gz (git archive of that commit) and its SBOM, made once
#   4. distinfo commit: the port's checksum of exactly that tarball
#   5. check-dist, annotated tag vVERSION on the distinfo commit
#   6. push main and the tag to origin by name, unless SKIP_PUSH is set
# The GitHub release must attach the two dist/ files unchanged: the port's distinfo
# is made from them. Nothing here pushes anywhere but origin.
set -eu
v=${1:?usage: release.sh VERSION [SKIP_PUSH]}
skip=${2:-}
port=packages/openbsd/net/pbrd
echo "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "release: bad version '$v'" >&2; exit 1; }
cd "$(dirname "$0")/.."
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || { echo "release: not on main" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "release: the tree is not clean" >&2; exit 1; }
! git rev-parse -q --verify "refs/tags/v$v" >/dev/null || { echo "release: v$v exists" >&2; exit 1; }
make test

sed -i.bak "s/^our \$VERSION = '.*';/our \$VERSION = '$v';/" lib/PBR/Version.pm
sed -i.bak "s/^V =[[:space:]].*/V =			$v/" $port/Makefile
rm -f lib/PBR/Version.pm.bak $port/Makefile.bak
git add lib/PBR/Version.pm $port/Makefile
git diff --cached --quiet || git commit -q -m "pbrd $v"   # nothing to commit if already $v

mkdir -p dist
tar=dist/pbrd-$v.tar.gz
git archive --format=tar.gz --prefix=pbrd-$v/ -o "$tar" HEAD
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) tools/sbom.sh "$v" "$tar" > dist/pbrd-$v.spdx.json

sha=$(openssl dgst -sha256 -binary "$tar" | openssl base64)
size=$(wc -c < "$tar" | tr -d ' ')
printf 'SHA256 (pbrd-%s.tar.gz) = %s\nSIZE (pbrd-%s.tar.gz) = %s\n' "$v" "$sha" "$v" "$size" > $port/distinfo
git add $port/distinfo
git commit -q -m "pbrd $v: port distinfo"

git archive --format=tar.gz --prefix=pbrd-$v/ HEAD^ | cmp - "$tar"   # check-dist before the tag exists
git tag -a "v$v" -m "pbrd $v"
echo "release: v$v tagged; dist/pbrd-$v.tar.gz dist/pbrd-$v.spdx.json"
if [ -z "$skip" ]; then
	git push origin main
	git push origin "refs/tags/v$v"
fi
