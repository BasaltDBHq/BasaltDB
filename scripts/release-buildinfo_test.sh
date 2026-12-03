#!/bin/sh
# A commit with an rc tag and the stable tag: after release-only-tag.sh, a
# plain `go build` embeds the tag being built, and the check agrees.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out=$(mktemp -d)
work=$out/repo
mkdir "$work"
trap 'rm -rf "$out"' EXIT
fail=0

cd "$work"
git init -q .
git config user.email t@example.com
git config user.name t
printf 'module example.com/m\n\ngo 1.21\n' > go.mod
printf 'package main\n\nfunc main() {}\n' > main.go
git add . && git commit -qm init
git tag v0.1.0-alpha-rc.17
git tag v0.1.0-alpha

build_with() {
	(cd "$work" && sh "$ROOT/scripts/release-only-tag.sh" "$1" && go build -o "$out/bin-$1" .) || return 1
}

# Without the script Go picks one of the two; that is the bug being guarded.
go build -o "$out/bin-before" .
if sh "$ROOT/scripts/release-check-buildinfo.sh" v0.1.0-alpha "$out/bin-before" 2>/dev/null &&
	sh "$ROOT/scripts/release-check-buildinfo.sh" v0.1.0-alpha-rc.17 "$out/bin-before" 2>/dev/null; then
	echo "FAIL a binary cannot match two tags" >&2
	fail=1
fi

build_with v0.1.0-alpha
sh "$ROOT/scripts/release-check-buildinfo.sh" v0.1.0-alpha "$out/bin-v0.1.0-alpha" || fail=1
if sh "$ROOT/scripts/release-check-buildinfo.sh" v0.1.0-alpha-rc.17 "$out/bin-v0.1.0-alpha" 2>/dev/null; then
	echo "FAIL check accepted the wrong tag" >&2
	fail=1
fi

git tag v0.1.0-alpha-rc.17
build_with v0.1.0-alpha-rc.17
sh "$ROOT/scripts/release-check-buildinfo.sh" v0.1.0-alpha-rc.17 "$out/bin-v0.1.0-alpha-rc.17" || fail=1

# A build tag selects another control plane profile: the right version
# with a tag is still refused, by name.
(cd "$work" && go build -tags staging -o "$out/bin-tagged" .)
if msg=$(sh "$ROOT/scripts/release-check-buildinfo.sh" v0.1.0-alpha-rc.17 "$out/bin-tagged" 2>&1); then
	echo "FAIL check accepted a binary built with -tags staging" >&2
	fail=1
else
	case $msg in
	*"-tags=staging"*) ;;
	*) echo "FAIL the refusal does not name the tag: $msg" >&2; fail=1 ;;
	esac
fi
(cd "$work" && GOFLAGS=-tags=local go build -o "$out/bin-goflags" .)
if sh "$ROOT/scripts/release-check-buildinfo.sh" v0.1.0-alpha-rc.17 "$out/bin-goflags" 2>/dev/null; then
	echo "FAIL check accepted a binary built with GOFLAGS=-tags=local" >&2
	fail=1
fi

if (cd "$work" && sh "$ROOT/scripts/release-only-tag.sh" v9.9.9 2>/dev/null); then
	echo "FAIL release-only-tag accepted a missing tag" >&2
	fail=1
fi

[ "$fail" = 0 ] && echo "release-buildinfo_test: ok"
exit $fail
