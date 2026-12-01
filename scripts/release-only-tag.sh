#!/bin/sh
# Leave only the tag being released on the checked-out commit.
# Usage: release-only-tag.sh <tag>
#
# `go build` stamps the module version from the git tags on HEAD. A commit that
# carries both v0.1.0-alpha-rc.17 and v0.1.0-alpha gets one of them, not
# necessarily the one being built. GORELEASER_CURRENT_TAG steers GoReleaser,
# not the Go toolchain. Deleting the other tags in this checkout (never on the
# remote) makes the stamp the tag in <tag>.
set -eu

tag=${1:?usage: release-only-tag.sh <tag>}
git rev-parse -q --verify "refs/tags/${tag}" >/dev/null || {
	echo "release-only-tag: no tag ${tag} in this checkout" >&2
	exit 1
}
git tag --points-at HEAD | while IFS= read -r t; do
	[ "$t" = "$tag" ] || git tag -d "$t" >/dev/null
done
git tag --points-at HEAD | grep -qx -- "$tag" || {
	echo "release-only-tag: ${tag} does not point at HEAD" >&2
	exit 1
}
