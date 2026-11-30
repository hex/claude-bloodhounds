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
cleanup() {
  tmux -L "$socket" kill-server 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/demo" "$work/plugin"
git -C "$root" archive release | tar -xf - -C "$work/plugin"
go test -count=1 -tags banner ./assets/capture -run TestWriteBannerFixture -args -out "$work/data" >/dev/null

# screen writes the rows from the session-start note to the band, so Claude Code's welcome box, which names the
# account and the folder, never reaches a file.
screen() {
  local first last
  first=$(tmux -L "$socket" capture-pane -p -t cap | grep -n -m1 -F "SessionStart" | cut -d: -f1)
  last=$(tmux -L "$socket" capture-pane -p -t cap | grep -n -m1 -F "◉ bloodhounds" | cut -d: -f1)
  [[ -n $first && -n $last ]] || { echo "capture.sh: no note or no band on the screen" >&2; return 1; }
  tmux -L "$socket" capture-pane -p -e -t cap -S $((first - 1)) -E $((last - 1)) | sed "s|$HOME|~|g"
}

wait_for() {
  local text=$1
  for _ in $(seq 1 60); do
    if tmux -L "$socket" capture-pane -p -t cap | grep -qF -- "$text"; then
      return 0
    fi
    sleep 0.5
  done
  echo "capture.sh: gave up waiting for: $text" >&2
  tmux -L "$socket" capture-pane -p -t cap | sed "s|$HOME|~|g" >&2
  return 1
}

for theme in dark light; do
  tmux -L "$socket" -f /dev/null new-session -d -s cap -x 120 -y 120 -c "$work/demo"
  tmux -L "$socket" set-option -g default-terminal tmux-256color
  tmux -L "$socket" set-option -t cap remain-on-exit on
  tmux -L "$socket" respawn-pane -k -t cap env -i HOME="$HOME" USER="$USER" PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin \
    TERM=xterm-256color COLORTERM=truecolor LANG=en_US.UTF-8 BLOODHOUNDS_DATA_DIR="$work/data" \
    "$claude_bin" --plugin-dir "$work/plugin" --setting-sources "" --settings "{\"theme\":\"$theme\"}"
  if wait_for "Yes, I trust this folder" 2>/dev/null; then
    tmux -L "$socket" send-keys -t cap Down Enter
  fi
  wait_for "◉ bloodhounds"
  sleep 1
  screen > "$root/assets/capture/start-$theme.ansi"
  tmux -L "$socket" send-keys -t cap -l /bloodhounds
  sleep 1
  tmux -L "$socket" send-keys -t cap Enter
  wait_for "New in KEV"
  sleep 1
  screen > "$root/assets/capture/pane-$theme.ansi"
  tmux -L "$socket" kill-server
done
echo "capture.sh: wrote assets/capture/{start,pane}-{dark,light}.ansi"
