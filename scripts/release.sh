#!/bin/bash
# ABOUTME: Makes one commit on the release branch from a tagged main: main's tree with the built binaries in bin/.
# ABOUTME: Refuses unless main is clean, tagged and versioned above the release tip; it pushes nothing.
set -euo pipefail

CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

refuse() {
    printf 'release.sh: %s\n' "$1" >&2
    exit 1
}

version_pattern='^[0-9]{4}\.([1-9]|1[0-2])\.[1-9][0-9]*$'
if [[ $# -ne 1 || ! $1 =~ $version_pattern ]]; then
    printf 'usage: scripts/release.sh <version>, such as 2026.12.1\n' >&2
    exit 2
fi
version=$1

branch=$(git symbolic-ref -q --short HEAD || true)
if [[ -z $branch ]]; then
    refuse 'run it on main, not a detached HEAD'
fi
if [[ $branch != main ]]; then
    refuse "run it on main, not $branch"
fi

worktree_status=$(git status --porcelain --untracked-files=all)
if [[ -n $worktree_status ]]; then
    refuse "the worktree is not clean: ${worktree_status%%$'\n'*}"
fi

head=$(git rev-parse HEAD)
tagged=$(git rev-parse -q --verify "refs/tags/v$version^{commit}" || true)
if [[ -z $tagged ]]; then
    refuse "tag v$version does not exist"
fi
if [[ $tagged != "$head" ]]; then
    refuse "tag v$version points at $tagged, not HEAD $head"
fi

plugin_version=$(/usr/bin/jq -er '.version | strings' .claude-plugin/plugin.json) ||
    refuse '.claude-plugin/plugin.json has no version string'
if [[ $plugin_version != "$version" ]]; then
    refuse ".claude-plugin/plugin.json says $plugin_version, not $version"
fi

release_tip=$(git rev-parse -q --verify 'refs/heads/release^{commit}' || true)
if [[ -z $release_tip ]]; then
    refuse 'there is no release branch'
fi
release_version=$(git show "$release_tip:.claude-plugin/plugin.json" | /usr/bin/jq -er '.version | strings') ||
    refuse "the release branch's .claude-plugin/plugin.json has no version string"
if [[ ! $release_version =~ $version_pattern ]]; then
    refuse "the release branch's version $release_version is not a version"
fi

# Succeeds when version $1 is above version $2, comparing year, month and build as numbers.
is_above() {
    local -a first second
    IFS=. read -r -a first <<<"$1"
    IFS=. read -r -a second <<<"$2"
    local part
    for part in 0 1 2; do
        if ((10#${first[part]} != 10#${second[part]})); then
            ((10#${first[part]} > 10#${second[part]}))
            return
        fi
    done
    return 1
}
if ! is_above "$version" "$release_version"; then
    refuse "$version is not above $release_version, the release branch's version"
fi

# build.sh's summary goes to stderr, so stdout holds only the release line.
scripts/build.sh >&2

work=$(mktemp -d "${TMPDIR:-/tmp}/release.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
git_dir=$(git rev-parse --absolute-git-dir)
plugin_tree=$(pwd)/build/plugin
# A separate index takes build/plugin as it is, ignored files included, and leaves main's index alone.
GIT_INDEX_FILE=$work/index git -C "$plugin_tree" --git-dir="$git_dir" --work-tree="$plugin_tree" add -A -f .
tree=$(GIT_INDEX_FILE=$work/index git --git-dir="$git_dir" write-tree)
commit=$(git commit-tree "$tree" -p "$release_tip" -m "Release $version from main $head")

mkdir "$work/check"
git archive "$commit" | tar -xf - -C "$work/check"
if ! (cd "$work/check" && /usr/bin/shasum -a 256 -c --status bin/SHA256SUMS); then
    refuse 'bin/SHA256SUMS in the release commit does not match the binaries it lists'
fi
if ! diff -r "$plugin_tree" "$work/check" >/dev/null; then
    refuse 'the release commit differs from build/plugin'
fi

git update-ref -m "release $version" refs/heads/release "$commit" "$release_tip"
printf 'release.sh: committed %s on release for %s, from main %s; nothing is pushed\n' "$commit" "$version" "$head"
