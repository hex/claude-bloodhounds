# Banner capture

`assets/banner.svg` is the README's banner. The screens in it are real: Claude Code with this plugin, captured
in tmux, over a made-up Mac. The checkout's own scan code runs over fake system tools with fixture output and
writes a data folder, and the release build of the plugin shows it, so every finding, app and CVE in the banner
is example data (the CVE ids are in the year 2099).

## Rebuild

Run both from the checkout root, on a Mac with tmux, Go and a signed-in `claude`:

1. `bash assets/capture/capture.sh` captures the session-start note and the `/bloodhounds` pane, in the dark
   and the light theme, into `assets/capture/*.ansi`. It plays the `release` branch's plugin from a folder
   under `/tmp`, with no settings from your machine, and deletes the folder when it ends.
2. `go run ./assets/capture/banner` draws `assets/banner.svg` from those captures and `assets/icon.png`.
   `-at 9.6 -out /tmp/frame.svg` writes the animation frozen at 9.6 seconds, for looking at one moment.

Then check that nothing personal reached `assets/`:

```sh
go test -count=1 -tags banner ./assets/capture -run TestAssetsArePrivate
```

It fails on an IP address, a home path, an email address, plan text, or the names of your account, home
folder, host and git identity, and prints the file and line, never the match. It reads every file under
`assets/` except PNG images and the test itself, and it runs only when you run it.

## Files

| File | Contents |
|---|---|
| `capture.sh` | Runs Claude Code in a private tmux server and saves the screens |
| `fixture_test.go` | Builds the made-up Mac's data folder with the plugin's own scan code |
| `privacy_test.go` | The privacy check |
| `banner/` | The SVG generator: the terminal-code reader, the traced hound and the timeline |
| `*.ansi` | The captured screens, with their color codes |
