# Task 2 Report: Add pqcscan web CLI Command with Embedded Server

## Summary

Implemented the `pqcscan web` subcommand that starts an embedded HTTP server and optionally opens a browser.

## Changes

- **Created** `cmd/pqcscan/web.go` — Cobra command (`newWebCommand`) with `--port` (default 8080) and `--open` flags; uses Go `embed.FS` to serve static files from `webui/dist/`; opens browser on supported platforms via `xdg-open` / `open` / `cmd`.
- **Created** `cmd/pqcscan/web_test.go` — Tests for command structure (`TestWebCommandStarts`) and flag setup (`TestWebServerServesIndex`).
- **Modified** `cmd/pqcscan/main.go:36` — Registered `newWebCommand()` with the root Cobra command.
- **Created** `webui/dist/index.html` — Placeholder "coming soon" page so the embed directive compiles (at project root for reference; actual embedded copy at `cmd/pqcscan/webui/dist/`).

## Verification

- Tests: 2 passed (`TestWebCommandStarts`, `TestWebServerServesIndex`)
- Build: `go build ./cmd/pqcscan/` — success
