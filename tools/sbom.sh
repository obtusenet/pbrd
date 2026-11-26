#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
#
# SPDX 2.3 software bill of materials for a pbrd release tarball, on stdout.
# Usage: tools/sbom.sh VERSION TARBALL
# pbrd is perl from OpenBSD base with no third-party code; the SBOM names the tarball,
# its checksum and licence, and what it runs on: perl (base) and, optionally, fping.
# The creation time is the commit time (SOURCE_DATE_EPOCH), so the file is reproducible.
set -eu
v=${1:?usage: sbom.sh VERSION TARBALL}
t=${2:?usage: sbom.sh VERSION TARBALL}
[ -f "$t" ] || { echo "sbom.sh: $t: no such file" >&2; exit 1; }
if command -v sha256sum >/dev/null; then sum=$(sha256sum "$t" | cut -d' ' -f1)
else sum=$(sha256 -q "$t"); fi
epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}
created=$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$epoch" +%Y-%m-%dT%H:%M:%SZ)
name=$(basename "$t")
cat <<JSON
{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "pbrd-$v",
  "documentNamespace": "https://github.com/obtusenet/pbrd/releases/download/v$v/pbrd-$v.spdx.json",
  "creationInfo": {
    "created": "$created",
    "creators": ["Organization: Obtuse Networking LLC", "Tool: pbrd tools/sbom.sh"]
  },
  "packages": [
    {
      "name": "pbrd",
      "SPDXID": "SPDXRef-Package-pbrd",
      "versionInfo": "$v",
      "packageFileName": "$name",
      "supplier": "Organization: Obtuse Networking LLC",
      "downloadLocation": "https://github.com/obtusenet/pbrd/releases/download/v$v/$name",
      "homepage": "https://github.com/obtusenet/pbrd",
      "filesAnalyzed": false,
      "checksums": [{ "algorithm": "SHA256", "checksumValue": "$sum" }],
      "licenseConcluded": "MIT",
      "licenseDeclared": "MIT",
      "copyrightText": "Copyright (c) 2026 Obtuse Networking LLC",
      "externalRefs": [
        { "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
          "referenceLocator": "pkg:github/obtusenet/pbrd@v$v" }
      ]
    },
    {
      "name": "perl",
      "SPDXID": "SPDXRef-Package-perl",
      "versionInfo": "NOASSERTION",
      "supplier": "Organization: OpenBSD",
      "downloadLocation": "NOASSERTION",
      "filesAnalyzed": false,
      "licenseConcluded": "NOASSERTION",
      "licenseDeclared": "NOASSERTION",
      "copyrightText": "NOASSERTION",
      "comment": "perl 5.36 or later with its core modules, from the OpenBSD base system"
    },
    {
      "name": "fping",
      "SPDXID": "SPDXRef-Package-fping",
      "versionInfo": "NOASSERTION",
      "downloadLocation": "NOASSERTION",
      "filesAnalyzed": false,
      "licenseConcluded": "NOASSERTION",
      "licenseDeclared": "NOASSERTION",
      "copyrightText": "NOASSERTION",
      "comment": "optional probe engine (health engine fping), from OpenBSD packages"
    }
  ],
  "relationships": [
    { "spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-pbrd" },
    { "spdxElementId": "SPDXRef-Package-pbrd", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Package-perl" },
    { "spdxElementId": "SPDXRef-Package-fping", "relationshipType": "OPTIONAL_DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-Package-pbrd" }
  ]
}
JSON
