#!/bin/sh
# Copyright 2026 Lee Hetherington <lee@edgenative.net>
# SPDX-License-Identifier: Apache-2.0
# Fetch a pinned CRS release and lay it out for CrowdSec. Run at build time;
# nothing here should fetch at runtime.
#   ./fetch_crs.sh 4.22.0 b0e3f9683ec5d39c68ccbc95677e3d77981c53161f651eac279ee706bf813dd7 OUTDIR
set -eu
v=$1 sum=$2 out=$3
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/crs.tgz" "https://github.com/coreruleset/coreruleset/archive/refs/tags/v$v.tar.gz"
echo "$sum  $tmp/crs.tgz" | sha256sum -c -
mkdir -p "$out/crs-$v"
tar -xzf "$tmp/crs.tgz" -C "$out/crs-$v" --strip-components=1
cp "$out/crs-$v/crs-setup.conf.example" "$out/crs-$v/crs-setup.conf"
for f in "$out/crs-$v"/rules/*.conf.example; do cp "$f" "${f%.example}"; done
cp "$out/crs-$v"/rules/*.data "$out/"   # @pmFromFile resolves against the data dir root
