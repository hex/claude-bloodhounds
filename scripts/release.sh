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
# Moving a branch another worktree has checked out would leave that worktree's files out of step.
worktrees=$(git worktree list --porcelain)
if [[ $'\n'$worktrees$'\n' == *$'\nbranch refs/heads/release\n'* ]]; then
    refuse 'the release branch is checked out in another worktree'
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/release.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
# build.sh's summary goes to stderr, so stdout holds only the release line.
scripts/build.sh >&2
plugin_tree=$(pwd)/build/plugin
# The build/plugin this run built goes when the script ends, whether the release succeeds or not: left
# behind, its copy of main's tests runs in claude plugin test beside the mod's own and fails once main moves on.
# A build that refuses before it starts leaves alone the one an earlier build made.
trap 'rm -rf -- "$work" "$plugin_tree"' EXIT

git_dir=$(git rev-parse --absolute-git-dir)
# A separate index takes build/plugin as it is, ignored files included, and leaves main's index alone.
# core.fileMode=true keeps the executable bits where the repository records none.
GIT_INDEX_FILE=$work/index git -c core.fileMode=true -C "$plugin_tree" --git-dir="$git_dir" \
    --work-tree="$plugin_tree" add -A -f .
tree=$(GIT_INDEX_FILE=$work/index git --git-dir="$git_dir" write-tree)
commit=$(git commit-tree "$tree" -p "$release_tip" -m "Release $version from main $head")

# The release is main's tree with only bin/ replaced: same files, contents and modes elsewhere.
differences=$(git diff-tree -r --no-renames --name-only "$head" "$commit")
while IFS= read -r path; do
    if [[ -n $path && $path != bin/* ]]; then
        refuse "the release commit changes $path, outside bin/, from main's tree"
    fi
done <<<"$differences"

# Check the commit out into a new folder, and check its checksums and its files against build/plugin.
mkdir "$work/check"
GIT_INDEX_FILE=$work/check-index git --git-dir="$git_dir" --work-tree="$work/check" read-tree "$commit"
GIT_INDEX_FILE=$work/check-index git --git-dir="$git_dir" --work-tree="$work/check" checkout-index -a
if ! (cd "$work/check" && /usr/bin/shasum -a 256 -c --status bin/SHA256SUMS); then
    refuse 'bin/SHA256SUMS in the release commit does not match the binaries it lists'
fi
for binary in "$work/check"/bin/*; do
    name=bin/${binary##*/}
    if [[ $name != bin/SHA256SUMS && $name != bin/BUILDINFO ]] &&
        ! awk -v name="$name" '$2 == name { found = 1 } END { exit !found }' "$work/check/bin/SHA256SUMS"; then
        refuse "bin/SHA256SUMS in the release commit does not list $name"
    fi
done
while read -r _ name || [[ -n $name ]]; do
    if [[ $(git ls-tree "$commit" -- "$name") != 100755* ]]; then
        refuse "$name in the release commit is not executable"
    fi
done <"$work/check/bin/SHA256SUMS"
# diff -r exits 0 past a file it cannot read, such as a dangling link, so its stderr counts too.
compared=0
diff -r "$plugin_tree" "$work/check" >/dev/null 2>"$work/diff-errors" || compared=$?
if [[ -s $work/diff-errors ]]; then
    diff_error=$(head -n 1 "$work/diff-errors")
    refuse "diff could not read every file: $diff_error"
fi
if ((compared != 0)); then
    refuse 'the release commit differs from build/plugin'
fi

if ! git update-ref -m "release $version" refs/heads/release "$commit" "$release_tip" 2>"$work/update-errors"; then
    if [[ $(git rev-parse -q --verify refs/heads/release) != "$release_tip" ]]; then
        refuse "the release branch moved from $release_tip while release.sh ran; run it again"
    fi
    update_error=$(head -n 1 "$work/update-errors")
    refuse "could not move the release branch: $update_error"
fi
printf 'release.sh: committed %s on release for %s, from main %s; nothing is pushed\n' "$commit" "$version" "$head"
