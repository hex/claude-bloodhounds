#!/bin/bash
# ABOUTME: Captures the README banner's screens: Claude Code with this plugin, over the made-up data folder, in both themes.
# ABOUTME: Usage: bash assets/capture/capture.sh (from the checkout root, on a Mac with tmux and a logged-in claude).
set -euo pipefail

root=$(pwd)
[[ -f assets/capture/capture.sh ]] || { echo "capture.sh: run it from the checkout root" >&2; exit 2; }
claude_bin=${CLAUDE_BIN:-$HOME/.local/bin/claude}
[[ -x $claude_bin ]] || { echo "capture.sh: no claude at $claude_bin; set CLAUDE_BIN" >&2; exit 2; }
socket=bhcap
if tmux -L "$socket" has-session 2>/dev/null; then
  echo "capture.sh: the tmux server -L $socket already has a session; stop it first" >&2
  exit 1
fi

# /tmp keeps the user's name out of every path the screens show.
work=$(mktemp -d /tmp/bh-banner.XXXXXX)
# Claude Code keeps a transcript folder for each folder it runs in; the one for the demo folder goes with it.
transcripts=$HOME/.claude/projects/$(cd "$work" && pwd -P | tr '/.' '--')-demo
[[ $transcripts == "$HOME/.claude/projects/-private-tmp-bh-banner-"* || $transcripts == "$HOME/.claude/projects/-tmp-bh-banner-"* ]] ||
  { echo "capture.sh: unexpected transcript folder name" >&2; exit 1; }
cleanup() {
  tmux -L "$socket" kill-server 2>/dev/null || true
  rm -rf "$work" "$transcripts"
}
trap cleanup EXIT

mkdir -p "$work/demo" "$work/plugin"
git -C "$root" archive release | tar -xf - -C "$work/plugin"
if ! fixture=$(go test -count=1 -tags banner ./assets/capture -run TestWriteBannerFixture -args -out "$work/data" 2>&1); then
  printf '%s\n' "$fixture" >&2
  echo "capture.sh: the fixture did not build" >&2
  exit 1
fi

# pane prints the screen as text, with $HOME written as ~.
pane() {
  local text tilde='~'
  text=$(tmux -L "$socket" capture-pane -p "$@" -t cap) || { echo "capture.sh: tmux capture-pane failed" >&2; return 1; }
  printf '%s\n' "${text//"$HOME"/$tilde}"
}

# line_of prints the number of the first screen line holding the text, or nothing.
line_of() {
  pane | grep -n -m1 -F -- "$1" | cut -d: -f1 || true
}

# save writes the rows from the session-start note to the band into a file, so Claude Code's welcome box, which
# names the account and the folder, never reaches it. The file changes only when the whole screen was found.
save() {
  local first last
  first=$(line_of "SessionStart")
  last=$(line_of "◉ bloodhounds")
  [[ -n $first && -n $last ]] || { echo "capture.sh: no session-start note or no band on the screen" >&2; pane >&2; return 1; }
  pane -e -S $((first - 1)) -E $((last - 1)) > "$work/screen.ansi"
  mv "$work/screen.ansi" "$1"
}

wait_for() {
  local text=$1 tries=${2:-60}
  for _ in $(seq 1 "$tries"); do
    [[ -n $(line_of "$text") ]] && return 0
    sleep 0.5
  done
  return 1
}

need() {
  wait_for "$1" || { echo "capture.sh: gave up waiting for: $1" >&2; pane >&2; return 1; }
}

for theme in dark light; do
  tmux -L "$socket" -f /dev/null new-session -d -s cap -x 120 -y 120 -c "$work/demo"
  tmux -L "$socket" set-option -g default-terminal tmux-256color
  tmux -L "$socket" set-option -t cap remain-on-exit on
  tmux -L "$socket" respawn-pane -k -t cap env -i HOME="$HOME" USER="$USER" PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin \
    TERM=xterm-256color COLORTERM=truecolor LANG=en_US.UTF-8 BLOODHOUNDS_DATA_DIR="$work/data" \
    "$claude_bin" --plugin-dir "$work/plugin" --setting-sources "" --settings "{\"theme\":\"$theme\"}"
  # The folder-trust question shows the first time Claude Code opens the demo folder, with "No, exit" selected. Move the
  # selection to the option that trusts the folder, and confirm only once it is there.
  if [[ $theme == dark ]] && wait_for "Yes, I trust this folder"; then
    tmux -L "$socket" send-keys -t cap Down
    need "❯ Yes, I trust this folder"
    tmux -L "$socket" send-keys -t cap Enter
  fi
  need "◉ bloodhounds"
  sleep 1
  save "$root/assets/capture/start-$theme.ansi"
  tmux -L "$socket" send-keys -t cap -l /bloodhounds
  sleep 1
  tmux -L "$socket" send-keys -t cap Enter
  need "New in KEV"
  sleep 1
  save "$root/assets/capture/pane-$theme.ansi"
  tmux -L "$socket" kill-server
done
echo "capture.sh: wrote assets/capture/{start,pane}-{dark,light}.ansi"
