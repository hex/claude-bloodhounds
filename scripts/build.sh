#!/bin/bash
# ABOUTME: Builds the universal macOS bloodhounds executable with the pinned Go toolchain.
# ABOUTME: Packages the executable, checksums, and build metadata in the plugin tree.
set -euo pipefail

CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

worktree_status=$(git status --porcelain --untracked-files=all)
if [[ -n $worktree_status ]]; then
    printf 'Build requires a clean worktree: %s\n' "${worktree_status%%$'\n'*}" >&2
    exit 1
fi

if ! command -v go >/dev/null; then
    printf 'go is not available on PATH\n' >&2
    exit 1
fi

toolchain=$(awk '$1 == "toolchain" { print $2 }' go.mod)
if [[ -z $toolchain ]]; then
    printf 'go.mod is missing a toolchain line\n' >&2
    exit 1
fi

export GOTOOLCHAIN=local GOPROXY=off GOENV=off GOWORK=off GOFLAGS=''
go_version=$(go env GOVERSION)
if [[ $go_version != "$toolchain" ]]; then
    printf 'Go version mismatch: go.mod pins %s, installed Go is %s\n' "$toolchain" "$go_version" >&2
    exit 1
fi

export CGO_ENABLED=1 GOOS=darwin GOAMD64=v1 GOARM64=v8.0 MACOSX_DEPLOYMENT_TARGET=15.0
export GOEXPERIMENT='' GOFIPS140=off CGO_CPPFLAGS='' CGO_CXXFLAGS=''
export CGO_CFLAGS="-mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
export CGO_LDFLAGS="$CGO_CFLAGS"
build_flags=(-trimpath -buildvcs=false)
arm64_cc=/usr/bin/clang
amd64_cc='/usr/bin/clang -arch x86_64'
binary=build/bin/bloodhounds

commit=$(git rev-parse HEAD)
clang_version=$("$arm64_cc" --version | sed -n '1p')
sdk_version=$(/usr/bin/xcrun --show-sdk-version)
developer_dir=$(xcode-select -p)
xcode_version=$(/usr/bin/plutil -extract CFBundleShortVersionString raw -o - "$developer_dir/../Info.plist")
xcode_build=$(/usr/bin/plutil -extract ProductBuildVersion raw -o - "$developer_dir/../version.plist")

rm -rf -- build
mkdir -p build/bin build/slices build/plugin
GOARCH=arm64 CC="$arm64_cc" go build "${build_flags[@]}" -o build/slices/arm64 ./cmd/bloodhounds
GOARCH=amd64 CC="$amd64_cc" go build "${build_flags[@]}" -o build/slices/amd64 ./cmd/bloodhounds
/usr/bin/lipo -create build/slices/arm64 build/slices/amd64 -output "$binary"
chmod 755 "$binary"

for arch in arm64 x86_64; do
    minos=$(/usr/bin/otool -arch "$arch" -l "$binary" | awk '
        $1 == "cmd" { build_version = ($2 == "LC_BUILD_VERSION") }
        build_version && $1 == "minos" { print $2 }
    ')
    if [[ $minos != "$MACOSX_DEPLOYMENT_TARGET" ]]; then
        printf 'Expected %s minos %s, found %s\n' "$arch" "$MACOSX_DEPLOYMENT_TARGET" \
            "${minos:-no LC_BUILD_VERSION minos}" >&2
        exit 1
    fi
done

(cd build && /usr/bin/shasum -a 256 bin/bloodhounds > bin/SHA256SUMS)

cat > build/bin/BUILDINFO <<EOF
Commit: $commit
Go: $go_version
Clang: $clang_version
Xcode: $xcode_version ($xcode_build)
macOS SDK: $sdk_version
GOTOOLCHAIN=$GOTOOLCHAIN
GOPROXY=$GOPROXY
GOENV=$GOENV
GOWORK=$GOWORK
GOFLAGS=$GOFLAGS
CGO_ENABLED=$CGO_ENABLED
GOOS=$GOOS
GOAMD64=$GOAMD64
GOARM64=$GOARM64
GOEXPERIMENT=$GOEXPERIMENT
GOFIPS140=$GOFIPS140
MACOSX_DEPLOYMENT_TARGET=$MACOSX_DEPLOYMENT_TARGET
CGO_CFLAGS=$CGO_CFLAGS
CGO_LDFLAGS=$CGO_LDFLAGS
CGO_CPPFLAGS=$CGO_CPPFLAGS
CGO_CXXFLAGS=$CGO_CXXFLAGS
CC paths below are relative to the macOS filesystem root.
GOARCH=arm64 CC="${arm64_cc#/}" go build ${build_flags[*]} -o build/slices/arm64 ./cmd/bloodhounds
GOARCH=amd64 CC="${amd64_cc#/}" go build ${build_flags[*]} -o build/slices/amd64 ./cmd/bloodhounds
EOF

git archive "$commit" | tar -xf - -C build/plugin
mkdir -p build/plugin/bin
cp -p build/bin/* build/plugin/bin/

read -r sha256 _ < build/bin/SHA256SUMS
size=$(/usr/bin/stat -f '%z' "$binary")
printf '%s (%s bytes) sha256 %s\n' "$binary" "$size" "$sha256"
