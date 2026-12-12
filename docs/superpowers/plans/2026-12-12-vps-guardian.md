# VPS Guardian Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a working, low-resource VPS Guardian that monitors infra + Laravel/Redis/queues/backups, stores JSON state/history, generates Markdown reports, and uses OpenCode CLI (`--server http://127.0.0.1:4096`) for intelligent analysis only when needed.

**Architecture:** Modular Python 3 collectors write a normalized snapshot to `data/state/latest.json` and append history; an analyzer compares against thresholds/state to emit incidents (deduped) and decide when to call OpenCode; reporter renders Markdown. Bash scripts provide lightweight system checks. `main.py` CLI orchestrates. systemd user timers (with XDG_RUNTIME_DIR export) schedule periodic runs; cron fallback documented.

**Tech Stack:** Python 3.11 stdlib (+ psutil if available, else /proc fallback), Bash, systemd --user timers, OpenCode CLI, JSON/Markdown files.

**Spec:** User prompt in conversation (VPS Guardian spec, 2026-12-12). No separate spec file; this plan is the operative spec.

## Global Constraints

- No OpenClaw. No other AI agent/provider/model install. Do not touch OpenCode auth/global config.
- No secrets in files/logs/reports: never read/print `.env` values, tokens, passwords, private keys.
- Read/diagnose/report only. No service restarts, no deploys, no firewall/apache/db config changes, no migrations, no DB writes, no Redis FLUSH*, no destructive commands, no root/sudo.
- Low resource: no resident daemons, no Docker, no extra DB, no Redis for monitoring storage, no permanent loops. Timeouts on subprocesses. Log rotation/size limits. No concurrent AI analyses.
- Use `opencode run --server http://127.0.0.1:4096 --format json --auto --archived --title <t>`; only on anomaly/new incident/daily/manual. Dedupe incidents/calls.
- Environment facts: Debian 12, user `antrax`, no sudo. Services: apache2, mariadb (MySQL-compatible, no "mysql" unit name), redis-server, php8.6-fpm, supervisor, opencode. No postgres service (client only). Horizon running as artisan process; supervisorctl not accessible to antrax. Project `/home/antrax/index`, domain `guiverso.org`. Existing user timer `guiverso-monitor.timer` must not be modified.

## Review Focus

- Service name mismatch (mariadb vs mysql, postgres absent) treated as missing service instead of "not installed/ignored".
- Secret leakage: `.env`, OPENCODE_SERVER_PASSWORD, DB/Redis passwords appearing in JSON/MD/logs/command output.
- OpenCode called too often / concurrently / on unchanged incidents; missing `--server` causes auth/model failure.
- systemd --user unavailable without XDG_RUNTIME_DIR/DBUS_SESSION_BUS_ADDRESS; timers configured but never fire.
- Checks that mutate state (artisan commands that write, redis FLUSH, migrations) accidentally used.

---

### Task 1: Scaffold + config + CLI skeleton

**Files:**
- Create: `config/guardian.json`, `config/thresholds.json`, `.gitignore`, `requirements.txt`, `main.py`
- Create dirs: `scripts/`, `engine/`, `prompts/`, `reports/daily/`, `reports/incidents/`, `data/history/`, `data/state/`, `logs/`, `systemd/`

**Interfaces:** Produces config schema used by all modules; `main.py` CLI entrypoint with subcommands status/collect/analyze/report/incidents/test/doctor/last.

- [ ] Create directory structure.
- [ ] Write `config/guardian.json` with real paths/names: project_path `/home/antrax/index`, domain `guiverso.org`, opencode server `http://127.0.0.1:4096`, opencode cmd/flags, services map (`apache2`,`mariadb`,`redis-server`,`php8.6-fpm`,`supervisor`,`opencode`), optional services (`postgresql` marked optional/absent), log/report/data paths, history max entries, ai cooldown/dedupe settings.
- [ ] Write `config/thresholds.json` with sane defaults (cpu/load, ram/swap percent, disk percent/inodes, log size growth, queue backlog, redis memory).
- [ ] Write `main.py` argparse CLI dispatching to engine modules; `doctor` validates python, paths, commands, opencode server.
- [ ] Write `.gitignore` (data state/history, logs, reports generated? keep reports optionally but ignore logs/data; decide: ignore `logs/*.log`, `data/state/*.tmp`, `__pycache__`), `requirements.txt` (psutil optional note; stdlib only required).

### Task 2: Collectors (infra + services)

**Files:**
- Create: `scripts/check_memory.py`, `scripts/check_disk.py`, `scripts/check_services.py`, `scripts/collect.py` (or engine collector module)
- Test: `tests/test_collect.py` (lightweight)

**Interfaces:** Produces snapshot dict: timestamp, host, cpu, load, memory, swap, disks, services, network, top_processes. Uses config service list; absent optional service => status `absent` not `critical`.

- [ ] Implement memory/load/cpu via /proc and psutil fallback; top processes by CPU/mem (read-only).
- [ ] Implement disk partitions/inode usage via `shutil.disk_usage`/`os.statvfs`; flag large dirs under configured watch paths (limited depth/timeout).
- [ ] Implement service checks via `systemctl is-active` (no sudo); horizon via process match + `php artisan horizon:status` in project dir (timeout, safe).
- [ ] Implement network: local listen ports (ss), connectivity check (DNS/HTTP local), interface up.
- [ ] Implement `collect.py` to assemble snapshot and write atomically to `data/state/latest.json`.

### Task 3: Laravel / Redis / queue / backup checks

**Files:**
- Create: `scripts/check_laravel.py`, `scripts/check_redis.py`, `scripts/check_backups.py`

**Interfaces:** Returns structured dicts merged into snapshot.

- [ ] Laravel: verify key files exist (`artisan`, `composer.json`, `public/index.php`, `storage/logs`); scan recent log files for ERROR/Exception counts (tail, no full read of huge logs; never emit content with secrets); check failed jobs via `php artisan queue:failed --json` if supported else safe parse (read-only) with timeout; horizon status; HTTP check to `https://guiverso.org` (HEAD/GET timeout). No .env reading.
- [ ] Redis: `redis-cli ping`, `info memory/clients/stats` parse (read-only), `llen` for configured queues if discoverable; no FLUSH.
- [ ] Backups: find backup artifacts in configured locations (`/home/antrax/apps_python/backup/backups`, other configured paths); report latest mtime/size/count; flag absent/stale (>threshold). No deletion/creation.

### Task 4: Engine (state, alerts, analyzer, reporter)

**Files:**
- Create: `engine/history.py`, `engine/alerts.py`, `engine/analyzer.py`, `engine/reporter.py`

**Interfaces:** `history.append(snapshot)`, `alerts.evaluate(snapshot, thresholds, state) -> incidents`, `analyzer.maybe_analyze(incidents, snapshot)`, `reporter.render_*`.

- [ ] History: append compact snapshot summary to JSONL/JSON with max size/rotation.
- [ ] Alerts: evaluate thresholds; produce incidents with stable fingerprint for dedupe; persist state in `data/state/state.json`; statuses new/ongoing/resolved; no repeat spam.
- [ ] Analyzer: build compact redacted prompt payload; call OpenCode only when new/critical incidents or manual/daily; enforce cooldown/lockfile; capture stdout/stderr; parse JSON response; timeout.
- [ ] Reporter: generate Markdown for infra/incident/daily into `reports/` with timestamped filenames; include recommendations, no secrets.

### Task 5: OpenCode integration + prompts

**Files:**
- Create: `prompts/infrastructure_audit.md`, `prompts/incident_analysis.md`
- Update: `engine/analyzer.py`

- [ ] Prompts instruct model to return strict JSON block (summary, severity, probable_causes, recommendations, safe_actions_only=true).
- [ ] Integration command: `opencode run --server http://127.0.0.1:4096 --format json --auto --archived --title "VPS Guardian ..."` with message via stdin/arg; redact sensitive strings; handle errors gracefully.
- [ ] Test real call with small redacted payload.

### Task 6: Systemd user timers + cron fallback doc

**Files:**
- Create: `systemd/vps-guardian-collect.service/.timer`, `vps-guardian-services.service/.timer` (or combined), `vps-guardian-laravel.*`, `vps-guardian-backups.*`, `vps-guardian-daily.*`
- Create: install script/instructions in README (no sudo).

- [ ] Units run as user, `WorkingDirectory=/home/antrax/vps-guardian`, use `/usr/bin/python3 main.py ...`.
- [ ] Install by symlinking into `~/.config/systemd/user/` and enabling with XDG_RUNTIME_DIR/DBUS_SESSION_BUS_ADDRESS exported.
- [ ] Verify `systemctl --user list-timers` shows them.
- [ ] Document cron fallback.

### Task 7: Tests, validation, docs

**Files:**
- Create: `tests/test_*.py`, `README.md`

- [ ] Unit tests for threshold evaluation, dedupe, redaction, report rendering, config loading.
- [ ] Run `python3 main.py doctor`, `collect`, `status`, `report`, `incidents`, `test`.
- [ ] Simulate anomaly by passing synthetic snapshot (no real service disruption).
- [ ] Validate timers active.
- [ ] Write README with architecture, config, commands, scheduling, OpenCode integration, security, troubleshooting, uninstall.

## Execution Handoff

Plan saved. User already said "é só mergulhar" and asked for direct delivery; executing natively in this session (no subagent-driven split). I will proceed with implementation, tests, and timer setup.
