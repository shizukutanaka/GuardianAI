# Changelog

All notable changes to GuardianAI. Format follows
[Keep a Changelog](https://keepachangelog.com/); versions follow
[SemVer](https://semver.org/).

## [Unreleased]

### Changed
- One name: the command, artifacts and settings are now GuardianAI -
  `guardianai` CLI / `guardianai@>` prompt, `dist/guardianai.pyz`,
  `guardianai-<os>` binaries, `GuardianAI-Setup-<ver>.exe`
  (`scripts/guardianai.iss`), `GUARDIANAI_*` env vars,
  `%LOCALAPPDATA%\GuardianAI` / `~/.guardianai`, `guardianai.license`,
  SBOM component and license product `GuardianAI`. ShieldAI installs
  need no action: `SHIELDAI_*` env vars, an existing ShieldAI data
  dir, `shieldai.license` and product="ShieldAI" licenses are read as
  fallbacks, and the installer keeps `AppId=ShieldAI` so it upgrades
  in place.

### Added
- MCP (Model Context Protocol) stdio server: `shieldai mcp`
  (`guardian_ai/mcp_server.py`, stdlib-only JSON-RPC - no new
  dependency). Exposes five read-only tools to AI agents:
  `classify_request` (analysis only - no execution, no audit write),
  `scan_sensitive` (pattern names only, never the secret),
  `redact_text`, `audit_integrity` (default DB only, no path
  parameter), `list_agents`. The Executor, file paths, config
  writes and the update check are deliberately not reachable
  through MCP.
- Forensic evidence scope for backup / export / restore, fixed as a
  spec (docs/ARCHITECTURE.md, "Forensic evidence scope") and pinned
  by tests: backups carry the main DB only and exports carry the
  entries plus the signed chain_state head - the machine-local
  high-water store, its signing key and the presence markers never
  leave `.shield_keys`. A backup restored on a new machine or path
  imports no evidence; the chain is adopted trust-on-first-use with
  a signed re-anchor event and a warning, and a backup alone does
  not prove cross-machine continuity.
- Anchor rows are retained per DB path (never implicitly deleted):
  a DB file returning to a previously used path is still checked
  against its original anchor, and rows for unused paths are inert
  because every read is keyed by the live DB's exact resolved
  path. `verify <file>` now discloses when the live chain it was
  compared against was itself anchored trust-on-first-use on this
  machine (`live_anchor_trust_on_first_use`, plus a CLI warning) -
  a 'current' match proves equality with that chain, not the
  chain's continuity before its local anchor.
- The web UI's verification boundary is pinned by test: it renders
  only the live chain's verify result (with the same evidence
  advisories as the CLI) and has no backup-verify or restore
  surface, so the `verify <file>` trust-on-first-use disclosure
  has no web-UI counterpart to miss. The pin also covers
  /api/status, whose chain is the same live verification, after
  an independent re-check of the adopted-foreign-backup scenario.
- The MCP server's verification boundary is pinned by test the
  same way: `audit_integrity` takes no path argument, returns
  only the live chain's verify result on the default DB (a
  trust-on-first-use adoption stays visible in it), and no
  backup-verify tool is exposed.
- The CLI's ambient verification surface is pinned by test the
  same way: `status --json` returns only the live chain's
  audit_integrity result (the same shape the MCP tool returns)
  plus the product version, and takes no file argument, so it
  cannot pronounce a verdict about a backup file either - a
  trust-on-first-use adoption stays visible in it as the
  high-water event count, never as a 'current' claim. The one
  CLI surface that judges a backup file remains `verify
  <file>`, where the disclosure lives.

## [1.0.0-rc1] - 2026-11

### Added
- Tamper-evident audit: HMAC chain + signed chain_state + append-only
  triggers; forged work-record detection (tasks + task_queue row_hmac)
- Web dashboard: localhost-only, per-run session token (X-Token),
  CSRF/Origin checks, JA/EN i18n with header selector, aria/focus/
  keyboard-tab a11y, forged table, health badges
- CLI: one-shot argv mode, `--version`/`--help` flags, `verify`,
  `history`, `tasks`, `forged`, `export`, `backup`, `decrypt`,
  `license`, `update`, `diag`, `report`, `doctor`, `ui [ja|en]`
  - `--json` variants on every command
- Distribution: PyInstaller one-file exe (frozen->dashboard),
  SHA256SUMS, CycloneDX SBOM, Inno Setup installer, release.yml
  (tag -> build+test+artifacts on win/macos/ubuntu)
- Licensing: offline Ed25519 license verification +
  vendor keygen (soft enforcement - donation model)
- Observability: crash.log on unhandled exceptions, `diag` support
  info, `report` opt-in pre-filled GitHub issue
- Environment self-check (`doctor`) shared between CLI and UI

### Security
- Web UI requires the per-run session token on every /api/ call
- Noninteractive mode fails closed on a broken audit chain
- Secrets redacted before audit logging

### Notes
- Funding: MIT + GitHub Sponsors only (`.github/FUNDING.yml`)
- The product's only outbound call: `update`/`/api/update` and
  `report` opening a GitHub issue - both user-invoked, read-only

### Post-tag fixes (verified by the first real release run)
- requirements.txt had `python>=3.11` as a package line - release jobs
  failed on all 3 OSes
- release publish needed `contents: write` on GITHUB_TOKEN
- per-OS artifact names (ubuntu/macos uploaded `dist/shieldai` and
  silently overwrote each other); .iss paths were script-relative
- bandit: nosec belongs on the flagged line and inside real comments
  (a `# nosec` inside a triple-quoted string is string content)

### Post-tag additions
- complete i18n - every UI string lives in the JA/EN dict (tabs,
  buttons, badges, tables, stages, toasts, aria-labels, interpolated
  strings via tf())
- CLI i18n - banner, help, warnings, prompts, result display labels
  via SHIELDAI_LANG / --lang / OS locale
- `doctor` + GET /api/doctor + Doctor button - environment self-check
  shared between CLI and UI (crypto / data_dir / db / chain tip /
  ollama / license / network state)
- `update`/`report`/`/api/update` honor SHIELDAI_NO_NETWORK - hard-cut
  for air-gapped installs
- `ui` saves the token URL to data_dir/ui_url.txt - a second launch
  opens the live dashboard instead of crashing on EADDRINUSE
- arrow-key tab navigation + role=tabpanel + th scope + :focus-visible
  (keyboard and screen-reader a11y)
- /api/backup + Backup button - last CLI/UI parity gap
- version shown on status (text), status --json, /api/status, UI badge
- README badges (CI status, release, license, Sponsors) + bug report
  template that asks for `shieldai diag`
- generated test files gitignored - the templates are the source of
  truth
- PyInstaller 64-bit bootloader repaired (C: disk-full partial install
  had wiped it - found by actually rebuilding the exe)
