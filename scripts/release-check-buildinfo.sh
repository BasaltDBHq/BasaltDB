#!/bin/sh
# Fail unless every release binary embeds the tag as its Go module version.
# Usage: release-check-buildinfo.sh <tag> <binary>...
set -eu

tag=${1:?usage: release-check-buildinfo.sh <tag> <binary>...}
shift
[ "$#" -gt 0 ] || { echo "release-check-buildinfo: no binaries given" >&2; exit 1; }
rc=0
for bin in "$@"; do
	got=$(go version -m "$bin" | awk '$1 == "mod" { print $3; exit }')
	if [ "$got" != "$tag" ]; then
		echo "release-check-buildinfo: $bin embeds module version '${got}', want ${tag}" >&2
		rc=1
	fi
done
exit $rc
