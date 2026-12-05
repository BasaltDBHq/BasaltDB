#!/bin/sh
# Fail unless every release binary embeds the tag as its Go module version
# and was built with no build tag: a tag picks another control plane
# profile (staging, local), and a release trusts only production's hosts.
# Usage: release-check-buildinfo.sh <tag> <binary>...
set -eu

tag=${1:?usage: release-check-buildinfo.sh <tag> <binary>...}
shift
[ "$#" -gt 0 ] || { echo "release-check-buildinfo: no binaries given" >&2; exit 1; }
rc=0
for bin in "$@"; do
	info=$(go version -m "$bin")
	got=$(printf '%s\n' "$info" | awk '$1 == "mod" { print $3; exit }')
	if [ "$got" != "$tag" ]; then
		echo "release-check-buildinfo: $bin embeds module version '${got}', want ${tag}" >&2
		rc=1
	fi
	tags=$(printf '%s\n' "$info" | awk '$1 == "build" && index($2, "-tags=") == 1 { print substr($2, 7); exit }')
	if [ -n "$tags" ]; then
		echo "release-check-buildinfo: $bin was built with -tags=${tags}; a release is built with no tag (production hosts)" >&2
		rc=1
	fi
done
exit $rc
