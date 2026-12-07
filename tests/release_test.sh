#!/bin/bash
# ABOUTME: Checks what scripts/release.sh refuses and the release commit it makes, in throwaway repositories.
# ABOUTME: A stand-in build.sh writes build/plugin there, so no Go build runs and nothing is pushed.
set -euo pipefail

repo_root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
scratch=$(CDPATH='' cd -- "$(mktemp -d "${TMPDIR:-/tmp}/release-test.XXXXXX")" && pwd)
trap 'rm -rf -- "$scratch"' EXIT
failures=0

export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

# Writes a stand-in build.sh: it refuses a dirty worktree as the real one does, writes a binary and its
# SHA256SUMS, and lays out build/plugin as main's tree with the binary in bin/. RELEASE_TEST_BUILD
# makes it fail ("fail"), change the binary after its checksum ("corrupt"), add a binary SHA256SUMS
# does not list ("unlisted"), add a file outside bin/ ("extra") or an empty folder ("empty-folder"), leave
# the binary not executable ("not-executable") or move the release branch ("move-release").
write_build() {
    cat > "$1/scripts/build.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ -n $(git status --porcelain --untracked-files=all) ]]; then
    printf 'Build requires a clean worktree\n' >&2
    exit 1
fi
if [[ ${RELEASE_TEST_BUILD:-} == fail ]]; then
    printf 'go build failed\n' >&2
    exit 1
fi
rm -rf -- build
mkdir -p build/bin build/plugin
printf 'binary of %s\n' "$(git rev-parse HEAD)" > build/bin/bloodhounds
chmod 755 build/bin/bloodhounds
(cd build && /usr/bin/shasum -a 256 bin/bloodhounds > bin/SHA256SUMS)
if [[ ${RELEASE_TEST_BUILD:-} == corrupt ]]; then
    printf 'changed\n' >> build/bin/bloodhounds
fi
if [[ ${RELEASE_TEST_BUILD:-} == unlisted ]]; then
    printf 'another binary\n' > build/bin/helper
fi
git archive HEAD | tar -xf - -C build/plugin
mkdir -p build/plugin/bin
cp -p build/bin/* build/plugin/bin/
if [[ ${RELEASE_TEST_BUILD:-} == extra ]]; then
    printf 'not on main\n' > build/plugin/bin.txt
fi
if [[ ${RELEASE_TEST_BUILD:-} == empty-folder ]]; then
    mkdir build/plugin/empty
fi
if [[ ${RELEASE_TEST_BUILD:-} == not-executable ]]; then
    chmod 644 build/plugin/bin/bloodhounds
    # Without its last newline too, so the binary's line is one read sees only at end of file.
    sums=$(cat build/plugin/bin/SHA256SUMS)
    printf '%s' "$sums" > build/plugin/bin/SHA256SUMS
fi
if [[ ${RELEASE_TEST_BUILD:-} == move-release ]]; then
    git update-ref refs/heads/release "$(git commit-tree -p release -m moved 'release^{tree}')"
fi
printf 'build/bin/bloodhounds built\n'
EOF
    chmod 755 "$1/scripts/build.sh"
}

# Makes a repository: a release branch at version $2 (none when empty), then main at version $1 with
# release.sh and the stand-in build.sh, tagged v$1. Prints its path.
make_repo() {
    local main_version=$1 release_version=$2
    local dir
    dir=$(mktemp -d "$scratch/repo.XXXXXX")
    git init -q -b main "$dir"
    mkdir -p "$dir/.claude-plugin" "$dir/scripts" "$dir/bin"
    if [[ -n $release_version ]]; then
        git -C "$dir" checkout -q --orphan release
        printf '{"name": "example", "version": "%s"}\n' "$release_version" > "$dir/.claude-plugin/plugin.json"
        printf 'old release binary\n' > "$dir/bin/bloodhounds"
        git -C "$dir" add -A
        git -C "$dir" commit -q -m "Release $release_version"
        git -C "$dir" checkout -q --orphan main
        git -C "$dir" rm -rq --cached .
        rm -rf "${dir:?}/bin" "${dir:?}/.claude-plugin"
        mkdir -p "$dir/.claude-plugin" "$dir/bin"
    fi
    printf '{"name": "example", "version": "%s"}\n' "$main_version" > "$dir/.claude-plugin/plugin.json"
    printf '#!/usr/bin/python3\n' > "$dir/bin/bloodhounds"
    chmod 755 "$dir/bin/bloodhounds"
    printf 'build/\n*.log\n' > "$dir/.gitignore"
    printf 'tracked although ignored\n' > "$dir/notes.log"
    cp "$repo_root/scripts/release.sh" "$dir/scripts/release.sh"
    write_build "$dir"
    git -C "$dir" add -A
    git -C "$dir" add -f notes.log
    git -C "$dir" commit -q -m "Prepare $main_version"
    git -C "$dir" tag "v$main_version"
    printf '%s\n' "$dir"
}

# Runs release.sh in repository $1 with the remaining arguments; sets out, err and code.
run_release() {
    local dir=$1
    shift
    code=0
    out=$(cd "$dir" && scripts/release.sh "$@" 2>"$scratch/err") || code=$?
    err=$(cat "$scratch/err")
}

fail() {
    printf 'FAIL %s: %s\n' "$1" "$2" >&2
    failures=$((failures + 1))
}

# Checks exit code $2, empty stdout and stderr $3 for test $1, and that the release branch is still $4.
expect_refusal() {
    local name=$1 want_code=$2 want_err=$3 dir=$4 want_release=$5
    [[ $code == "$want_code" ]] || fail "$name" "exit $code, want $want_code"
    [[ -z $out ]] || fail "$name" "stdout $out"
    [[ $err == "$want_err" ]] || fail "$name" "stderr '$err', want '$want_err'"
    local release
    release=$(git -C "$dir" rev-parse -q --verify refs/heads/release || true)
    [[ $release == "$want_release" ]] || fail "$name" "release branch at $release, want $want_release"
}

usage='usage: scripts/release.sh <version>, such as 2026.12.1'
# What the stand-in build prints, on stderr, before a refusal that comes after the build.
built='build/bin/bloodhounds built'

dir=$(make_repo 2026.12.1 2026.11.1)
tip=$(git -C "$dir" rev-parse release)
for args in '' '2026.12' '2026.12.1 extra' 'v2026.12.1' '2026.13.1' '2026.0.1' '2026.12.0' '26.12.1' '2026.012.1'; do
    # shellcheck disable=SC2086 # each case is a word list
    run_release "$dir" $args
    expect_refusal "usage '$args'" 2 "$usage" "$dir" "$tip"
done

git -C "$dir" checkout -q -b topic
run_release "$dir" 2026.12.1
expect_refusal 'another branch' 1 'release.sh: run it on main, not topic' "$dir" "$tip"
git -C "$dir" checkout -q --detach main
run_release "$dir" 2026.12.1
expect_refusal 'detached HEAD' 1 'release.sh: run it on main, not a detached HEAD' "$dir" "$tip"
git -C "$dir" checkout -q main

printf 'edit\n' >> "$dir/.claude-plugin/plugin.json"
run_release "$dir" 2026.12.1
expect_refusal 'tracked change' 1 'release.sh: the worktree is not clean:  M .claude-plugin/plugin.json' "$dir" "$tip"
git -C "$dir" checkout -q -- .claude-plugin/plugin.json
printf 'new\n' > "$dir/stray.txt"
run_release "$dir" 2026.12.1
expect_refusal 'untracked file' 1 'release.sh: the worktree is not clean: ?? stray.txt' "$dir" "$tip"
rm "$dir/stray.txt"

dir=$(make_repo 2026.12.1 2026.11.1)
tip=$(git -C "$dir" rev-parse release)
head=$(git -C "$dir" rev-parse HEAD)
git -C "$dir" tag -d v2026.12.1 >/dev/null
run_release "$dir" 2026.12.1
expect_refusal 'no tag' 1 'release.sh: tag v2026.12.1 does not exist' "$dir" "$tip"
git -C "$dir" tag v2026.12.1 "$tip"
run_release "$dir" 2026.12.1
expect_refusal 'tag elsewhere' 1 "release.sh: tag v2026.12.1 points at $tip, not HEAD $head" "$dir" "$tip"
git -C "$dir" tag -d v2026.12.1 >/dev/null
git -C "$dir" tag -a -m 'Release 2026.12.1' v2026.12.1
run_release "$dir" 2026.12.2
expect_refusal 'tag of another version' 1 'release.sh: tag v2026.12.2 does not exist' "$dir" "$tip"
git -C "$dir" tag v2026.12.2
run_release "$dir" 2026.12.2
expect_refusal 'plugin.json of another version' 1 'release.sh: .claude-plugin/plugin.json says 2026.12.1, not 2026.12.2' "$dir" "$tip"

dir=$(make_repo 2026.12.1 '')
run_release "$dir" 2026.12.1
expect_refusal 'no release branch' 1 'release.sh: there is no release branch' "$dir" ''

for case in '2026.11.1 2026.11.1' '2026.11.9 2026.11.10' '2026.9.1 2026.10.1' '2026.10.5 2026.11.1' '2025.12.9 2026.1.1'; do
    read -r main_version release_version <<<"$case"
    dir=$(make_repo "$main_version" "$release_version")
    tip=$(git -C "$dir" rev-parse release)
    run_release "$dir" "$main_version"
    expect_refusal "version $main_version against $release_version" 1 \
        "release.sh: $main_version is not above $release_version, the release branch's version" "$dir" "$tip"
done

dir=$(make_repo 2026.12.1 2026.11.1)
tip=$(git -C "$dir" rev-parse release)
mkdir -p "$dir/build/plugin"
printf 'an earlier build\n' > "$dir/build/plugin/marker"
RELEASE_TEST_BUILD=fail run_release "$dir" 2026.12.1
expect_refusal 'build fails' 1 'go build failed' "$dir" "$tip"
[[ -f $dir/build/plugin/marker ]] || fail 'build fails' "deleted the earlier build's build/plugin"
rm -rf -- "$dir/build"

mkdir "$scratch/tmp-corrupt"
TMPDIR=$scratch/tmp-corrupt RELEASE_TEST_BUILD=corrupt run_release "$dir" 2026.12.1
expect_refusal 'checksum mismatch' 1 "$built"$'\n''release.sh: bin/SHA256SUMS in the release commit does not match the binaries it lists' "$dir" "$tip"
[[ -z $(ls -A "$scratch/tmp-corrupt") ]] || fail 'checksum mismatch' "left $(ls -A "$scratch/tmp-corrupt") in TMPDIR"
[[ ! -e $dir/build/plugin ]] || fail 'checksum mismatch' 'left build/plugin'

dir=$(make_repo 2026.12.1 2026.11)
tip=$(git -C "$dir" rev-parse release)
run_release "$dir" 2026.12.1
expect_refusal 'release version not a version' 1 "release.sh: the release branch's version 2026.11 is not a version" "$dir" "$tip"

dir=$(make_repo 2026.12.1 2026.11.1)
tip=$(git -C "$dir" rev-parse release)
git -C "$dir" worktree add -q "$scratch/release-checkout" release
run_release "$dir" 2026.12.1
expect_refusal 'release checked out' 1 'release.sh: the release branch is checked out in another worktree' "$dir" "$tip"
git -C "$dir" worktree remove --force "$scratch/release-checkout"

RELEASE_TEST_BUILD=unlisted run_release "$dir" 2026.12.1
expect_refusal 'unlisted binary' 1 "$built"$'\n''release.sh: bin/SHA256SUMS in the release commit does not list bin/helper' "$dir" "$tip"
RELEASE_TEST_BUILD=extra run_release "$dir" 2026.12.1
expect_refusal 'file outside bin' 1 "$built"$'\n'"release.sh: the release commit changes bin.txt, outside bin/, from main's tree" "$dir" "$tip"

RELEASE_TEST_BUILD=empty-folder run_release "$dir" 2026.12.1
expect_refusal 'empty folder' 1 "$built"$'\n''release.sh: the release commit differs from build/plugin' "$dir" "$tip"
RELEASE_TEST_BUILD=not-executable run_release "$dir" 2026.12.1
expect_refusal 'binary not executable' 1 "$built"$'\n''release.sh: bin/bloodhounds in the release commit is not executable' "$dir" "$tip"
: > "$dir/.git/refs/heads/release.lock"
run_release "$dir" 2026.12.1
rm "$dir/.git/refs/heads/release.lock"
expect_refusal 'release locked' 1 "$built"$'\n'"release.sh: could not move the release branch: fatal: update_ref failed for ref 'refs/heads/release': cannot lock ref 'refs/heads/release': Unable to create '$dir/.git/refs/heads/release.lock': File exists." "$dir" "$tip"

RELEASE_TEST_BUILD=move-release run_release "$dir" 2026.12.1
moved=$(git -C "$dir" rev-parse release)
[[ $(git -C "$dir" log -1 --format=%s release) == moved ]] || fail 'release moved' 'the moved commit is gone'
expect_refusal 'release moved' 1 "$built"$'\n'"release.sh: the release branch moved from $tip while release.sh ran; run it again" "$dir" "$moved"

dir=$(make_repo 2026.12.1 2026.11.1)
tip=$(git -C "$dir" rev-parse release)
ln -s missing "$dir/dangling"
git -C "$dir" add dangling
git -C "$dir" commit -q -m 'Track a dangling link'
git -C "$dir" tag -f v2026.12.1 >/dev/null
run_release "$dir" 2026.12.1
expect_refusal 'dangling link' 1 "$built"$'\n'"release.sh: diff could not read every file: diff: $dir/build/plugin/dangling: No such file or directory" "$dir" "$tip"

dir=$(make_repo 2026.11.10 2026.11.9)
tip=$(git -C "$dir" rev-parse release)
head=$(git -C "$dir" rev-parse HEAD)
# An annotated tag, and a repository that records no file modes.
git -C "$dir" tag -d v2026.11.10 >/dev/null
git -C "$dir" tag -a -m 'Release 2026.11.10' v2026.11.10
git -C "$dir" config core.fileMode false
mkdir "$scratch/tmp-release"
TMPDIR=$scratch/tmp-release run_release "$dir" 2026.11.10
release=$(git -C "$dir" rev-parse release)
[[ $code == 0 ]] || fail release "exit $code, stderr $err"
[[ $err == 'build/bin/bloodhounds built' ]] || fail release "stderr $err"
[[ $out == "release.sh: committed $release on release for 2026.11.10, from main $head; nothing is pushed" ]] ||
    fail release "stdout $out"
[[ $(git -C "$dir" rev-parse "$release^") == "$tip" ]] || fail release 'its parent is not the old release tip'
[[ $(git -C "$dir" rev-list --count "$tip..release") == 1 ]] || fail release 'more than one commit'
[[ $(git -C "$dir" log -1 --format=%B release) == "Release 2026.11.10 from main $head" ]] ||
    fail release "message $(git -C "$dir" log -1 --format=%B release)"
[[ $(git -C "$dir" show release:bin/bloodhounds) == "binary of $head" ]] || fail release 'bin/bloodhounds is not the build'
[[ $(git -C "$dir" ls-tree release bin/bloodhounds | cut -c1-6) == 100755 ]] || fail release 'bin/bloodhounds is not executable'
want_files=$(printf '%s\n' .claude-plugin/plugin.json .gitignore bin/SHA256SUMS bin/bloodhounds notes.log \
    scripts/build.sh scripts/release.sh)
[[ $(git -C "$dir" ls-tree -r --name-only release) == "$want_files" ]] ||
    fail release "files $(git -C "$dir" ls-tree -r --name-only release | tr '\n' ' ')"
[[ $(git -C "$dir" rev-parse HEAD) == "$head" && $(git -C "$dir" symbolic-ref --short HEAD) == main ]] ||
    fail release 'main moved'
[[ -z $(git -C "$dir" status --porcelain --untracked-files=all) ]] || fail release 'the worktree changed'
[[ -z $(ls -A "$scratch/tmp-release") ]] || fail release "left $(ls -A "$scratch/tmp-release") in TMPDIR"
[[ ! -e $dir/build/plugin ]] || fail release 'left build/plugin'
[[ -f $dir/build/bin/bloodhounds ]] || fail release 'deleted build/bin'

if ((failures > 0)); then
    printf '%d failed\n' "$failures" >&2
    exit 1
fi
printf 'release.sh tests passed\n'
