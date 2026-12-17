#!/bin/bash
# Make the IDS's release archive (Z1 and choice 9 of
# docs/install/development-plan-install.md).
#
#   tools/release.sh VERSION                  from the commit HEAD
#   tools/release.sh -commit REV VERSION      from another commit
#   tools/release.sh -working-tree VERSION    from the working tree, to test
#                                             what is not committed yet
#
# A release is built from a commit, in a temporary clone of its own
# (shared with this repository's objects, so nothing is copied), so that
# nothing uncommitted or untracked goes in and every program's revision is
# the commit's, without "-modified". A clone, not a Git worktree: Go
# records no revision in a build in a worktree, whose .git is a file.
# -working-tree builds the folder as it is; its programs say "-modified"
# and its archive is only for tests.
#
# The archive is dist/ids-VERSION-linux-amd64.tar.gz (dist/ is ignored by
# Git), with:
#   install.sh                  the installer
#   bin/                        ids-live, ids-dashboard, ids-config,
#                               ids-offline, ids-alerts, ids-mcp, and
#                               Caddy with ids_copy; static
#   share/rule-sets/            each coreruleset-VERSION: its setup file,
#                               rules/ and LICENSE
#   share/crs-tests/            CRS's tests as requests, for the Sandbox
#   share/models/               each ML model package, NAME-VERSION, as
#                               in models/
#   systemd/ sysusers.d/ tmpfiles.d/ etc/    from install/
#   doc/                        the installation and format documents
#   licenses/                   the licenses of what it ships, and
#                               ML-models.txt: the sources of the models'
#                               training data with their licences
#   SHA256SUMS                  of every file above
# Nothing is published: the archive stays in dist/.
set -euo pipefail

CADDY_VERSION=v2.11.9
MODULE=github.com/EfeSipahi/ids-system
REPO=$(cd "$(dirname "$0")/.." && pwd)

usage() {
	sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
}

commit=HEAD
tree=no
while [ $# -gt 1 ]; do
	case "$1" in
	-commit) commit="$2"; shift 2 ;;
	-working-tree) tree=yes; shift ;;
	*) usage ;;
	esac
done
[ $# -eq 1 ] || usage
VERSION="$1"
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
	echo "release: $VERSION is not a version such as 0.1.0 or 0.2.0-rc.1" >&2
	exit 2
fi

fail() {
	echo "release: $*" >&2
	exit 1
}

for tool in go git tar sha256sum; do
	command -v "$tool" >/dev/null || fail "$tool is not installed"
done
XCADDY=$(command -v xcaddy || echo "$(go env GOPATH)/bin/xcaddy")
[ -x "$XCADDY" ] || fail "xcaddy is not installed (go install github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7)"

# A fixed folder, not a random one: Caddy's build records the path of the
# IDS's source it was given, so the same commit gives the same Caddy only
# when it is built in the same place.
WORK=/tmp/ids-release
mkdir -m 0700 "$WORK" 2>/dev/null || fail "$WORK exists: another release is being built, or one stopped; remove it first"
cleanup() {
	rm -rf "$WORK"
}
trap cleanup EXIT

if [ "$tree" = yes ]; then
	SRC="$REPO"
	echo "Building from the working tree: an archive for tests, not a release."
else
	rev=$(git -C "$REPO" rev-parse --verify "$commit^{commit}") || fail "no commit $commit"
	git clone --quiet --shared --no-checkout "$REPO" "$WORK/src" || fail "git clone"
	git -C "$WORK/src" checkout --quiet --detach "$rev" || fail "git checkout $rev"
	SRC="$WORK/src"
	echo "Building commit $rev."
fi

NAME="ids-$VERSION-linux-amd64"
OUT="$WORK/$NAME"
mkdir -p "$OUT/bin" "$OUT/share/rule-sets" "$OUT/doc" "$OUT/licenses"

echo "The programs ..."
(cd "$SRC" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
	-ldflags "-s -w -X $MODULE/internal/version.Version=$VERSION" \
	-o "$OUT/bin/" ./cmd/ids-live ./cmd/ids-dashboard ./cmd/ids-config ./cmd/ids-offline ./cmd/ids-alerts ./cmd/ids-mcp) || fail "go build"

echo "Caddy $CADDY_VERSION with ids_copy ..."
(cd "$SRC" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 XCADDY_GO_BUILD_FLAGS="-trimpath -ldflags=-s" \
	"$XCADDY" build "$CADDY_VERSION" --with "$MODULE/caddy-module=./caddy-module" \
	--replace "$MODULE=." --output "$OUT/bin/caddy") >"$WORK/xcaddy.log" 2>&1 || {
	tail -n 20 "$WORK/xcaddy.log" >&2
	fail "xcaddy build"
}
"$OUT/bin/caddy" list-modules 2>/dev/null | grep -qx 'http.handlers.ids_copy' || fail "the Caddy build has no ids_copy"

echo "The rule sets and CRS's tests ..."
found=0
for crs in "$SRC"/coreruleset-*; do
	[ -f "$crs/crs-setup.conf.example" ] || continue
	to="$OUT/share/rule-sets/$(basename "$crs")"
	mkdir -p "$to"
	cp "$crs/crs-setup.conf.example" "$crs/LICENSE" "$to/"
	cp -r "$crs/rules" "$to/"
	found=$((found + 1))
done
[ "$found" -gt 0 ] || fail "no coreruleset-VERSION folder in $SRC"
cp -r "$SRC/testdata/requests/crs" "$OUT/share/crs-tests"

# The ML model packages (stage 10 of docs/ml/build-plan-ml-layer.md), each
# opened as the IDS opens it (every file against its SHA-256, the vectors)
# by ml-licences, which writes their sources and licences.
echo "The ML models ..."
mkdir -p "$OUT/share/models"
found=0
for pkg in "$SRC"/models/*/; do
	[ -f "$pkg/model.json" ] || continue
	cp -r "${pkg%/}" "$OUT/share/models/"
	found=$((found + 1))
done
[ "$found" -gt 0 ] || fail "no model package in $SRC/models"
(cd "$SRC" && go run ./tools/ml-licences "$OUT/share/models") >"$OUT/licenses/ML-models.txt" || fail "a model package does not open, or lists no licences"

echo "The installer, units and starter files ..."
cp "$SRC/install/install.sh" "$OUT/"
chmod 0755 "$OUT/install.sh"
cp -r "$SRC/install/systemd" "$SRC/install/sysusers.d" "$SRC/install/tmpfiles.d" "$SRC/install/etc" "$OUT/"
for doc in install/install.md engine/policy-format.md engine/profile-format.md live/copy-format.md records/records-format.md alerts/alerts-format.md mcp/mcp-server.md; do
	[ -f "$SRC/docs/$doc" ] || fail "docs/$doc is missing"
	cp "$SRC/docs/$doc" "$OUT/doc/"
done

echo "The licenses ..."
modcache=$(go env GOMODCACHE)
goroot=$(go env GOROOT)
golicense=$goroot/LICENSE
[ -f "$golicense" ] || golicense=/usr/share/licenses/golang/LICENSE
libinjection=$(cd "$SRC" && go list -m -f '{{.Dir}}' github.com/corazawaf/libinjection-go)
gore2=$(cd "$SRC" && go list -m -f '{{.Dir}}' github.com/wasilibs/go-re2)
brotli=$(cd "$SRC" && go list -m -f '{{.Dir}}' github.com/andybalholm/brotli)
compress=$(cd "$SRC" && go list -m -f '{{.Dir}}' github.com/klauspost/compress)
copy_license() {
	[ -f "$2" ] || fail "no license file $2"
	cp "$2" "$OUT/licenses/$1"
}
copy_license Go.txt "$golicense"
copy_license OWASP-CRS.txt "$(ls -d "$SRC"/coreruleset-* | head -n 1)/LICENSE"
copy_license Caddy.txt "$modcache/github.com/caddyserver/caddy/v2@$CADDY_VERSION/LICENSE"
copy_license IBM-Carbon.txt "$SRC/internal/dashboard/web/static/carbon/LICENSE"
copy_license IBM-Plex.txt "$SRC/internal/dashboard/web/static/fonts/OFL-1.1-IBM-Plex.txt"
copy_license libinjection-go.txt "$libinjection/LICENSE"
copy_license brotli.txt "$brotli/LICENSE"
copy_license klauspost-compress.txt "$compress/LICENSE"
# RE2 through go-re2, and what its build compiles in (tools/licenses/README.md).
copy_license go-re2.txt "$gore2/LICENSE"
copy_license cre2.txt "$gore2/internal/cre2/NOTICE.txt"
copy_license RE2.txt "$SRC/tools/licenses/RE2.txt"
copy_license Abseil.txt "$SRC/tools/licenses/Abseil.txt"
copy_license wasi-libc.txt "$SRC/tools/licenses/wasi-libc.txt"
# ids-mcp's modules (docs/mcp/development-plan-mcp.md, note 1). The
# golang.org/x modules (oauth2, sync, sys, time; x/sys in ids-dashboard
# too) share one license, Go's text.
module_license() {
	local dir
	dir=$(cd "$SRC" && go list -m -f '{{.Dir}}' "$2") || fail "no module $2"
	copy_license "$1" "$dir/LICENSE"
}
module_license mcp-go-sdk.txt github.com/modelcontextprotocol/go-sdk
module_license jsonschema-go.txt github.com/google/jsonschema-go
module_license segmentio-encoding.txt github.com/segmentio/encoding
module_license segmentio-asm.txt github.com/segmentio/asm
module_license uritemplate.txt github.com/yosida95/uritemplate/v3
module_license golang-x.txt golang.org/x/sys

echo "$VERSION" >"$OUT/VERSION"
(cd "$OUT" && find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum >SHA256SUMS)

# The same files give the same archive: names sorted, one owner, and the
# commit's time on every file.
when=$(git -C "$SRC" log -1 --format=%ct 2>/dev/null || date +%s)
mkdir -p "$REPO/dist"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$when" \
	-C "$WORK" -czf "$REPO/dist/$NAME.tar.gz" "$NAME"
echo "Made dist/$NAME.tar.gz ($(du -h "$REPO/dist/$NAME.tar.gz" | cut -f1))."
"$OUT/bin/ids-config" version
