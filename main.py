#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))

from engine.alerts import evaluate
from engine.analyzer import analyze, should_analyze
from engine.common import BASE_DIR as CBASE, ensure_dirs, get_logger, load_config, load_thresholds, now_iso, redact, safe_cmd
from engine.history import append_history, load_recent_history
from engine.reporter import render_daily_report, render_incidents_report, render_infra_report, write_report
from scripts.collect import collect_all, save_snapshot


def cmd_collect(args):
    config = load_config()
    thresholds = load_thresholds()
    ensure_dirs(config)
    logger = get_logger(config)
    snapshot = collect_all(config, thresholds)
    save_snapshot(snapshot, config)
    alert_result = evaluate(snapshot, thresholds, config)
    append_history(snapshot, alert_result, config)
    logger.info("collect ok open=%s new=%s", alert_result["counts"]["open"], alert_result["counts"]["new"])

    # maybe analyze on anomalies
    if args.with_analyze:
        ar = analyze(snapshot, alert_result, config, force=False, reason="anomaly")
        print(json.dumps({"summary": snapshot["summary"], "alerts": alert_result["counts"], "analysis": {"ran": ar.get("ran"), "reason": ar.get("reason")}}, ensure_ascii=False, indent=2))
    else:
        # auto-analyze only when new incidents (and cooldown allows) - lightweight default
        ar = analyze(snapshot, alert_result, config, force=False, reason="anomaly")
        print(json.dumps({"summary": snapshot["summary"], "alerts": alert_result["counts"], "analysis": {"ran": ar.get("ran"), "reason": ar.get("reason")}}, ensure_ascii=False, indent=2))
    return 0


def cmd_status(args):
    config = load_config()
    thresholds = load_thresholds()
    ensure_dirs(config)
    state_path = CBASE / config["paths"]["state_file"]
    if not state_path.exists():
        print("Nenhum snapshot encontrado. Rode: python3 main.py collect")
        return 1
    snapshot = json.loads(state_path.read_text(encoding="utf-8"))
    alert_result = evaluate(snapshot, thresholds, config)  # re-evaluate for current view (idempotent)
    print("VPS Guardian — status")
    print(f"Gerado em: {snapshot.get('generated_at_local') or snapshot.get('generated_at')}")
    s = snapshot.get("summary", {})
    print(f"RAM: {s.get('ram_percent')}% | Swap: {s.get('swap_percent')}% | Disco pior: {s.get('worst_disk_percent')}%")
    print(f"Redis: {'ok' if s.get('redis_ok') else 'falha'} | Horizon: {'ok' if s.get('horizon_ok') else 'falha'} | HTTP: {'ok' if s.get('http_ok') else 'falha'} | Backup: {'ok' if s.get('backup_found') else 'ausente'}")
    print(f"Serviços com problema: {', '.join(s.get('services_down') or []) or 'nenhum'}")
    c = alert_result["counts"]
    print(f"Incidentes abertos: {c['open']} (critical={c['critical']}, warning={c['warning']}, new={c['new']}, resolved={c['resolved']})")
    return 0


def cmd_analyze(args):
    config = load_config()
    thresholds = load_thresholds()
    ensure_dirs(config)
    state_path = CBASE / config["paths"]["state_file"]
    if not state_path.exists():
        snapshot = collect_all(config, thresholds)
        save_snapshot(snapshot, config)
    else:
        snapshot = json.loads(state_path.read_text(encoding="utf-8"))
    alert_result = evaluate(snapshot, thresholds, config)
    reason = "daily" if args.daily else "manual"
    ar = analyze(snapshot, alert_result, config, force=not args.daily, reason=reason)
    print(json.dumps({"ran": ar.get("ran"), "reason": ar.get("reason"), "result": (ar.get("result", {}) or {}).get("analysis")}, ensure_ascii=False, indent=2))
    return 0 if ar.get("ran") or ar.get("reason") in ("no_new_incidents", "cooldown", "same_incidents") else 1


def cmd_report(args):
    config = load_config()
    thresholds = load_thresholds()
    ensure_dirs(config)
    state_path = CBASE / config["paths"]["state_file"]
    if not state_path.exists() or args.fresh:
        snapshot = collect_all(config, thresholds)
        save_snapshot(snapshot, config)
    else:
        snapshot = json.loads(state_path.read_text(encoding="utf-8"))
    alert_result = evaluate(snapshot, thresholds, config)
    history = load_recent_history(config, limit=50)

    ai_summary = None
    # daily report may trigger AI if requested or if daily mode
    if args.daily:
        ar = analyze(snapshot, alert_result, config, force=False, reason="daily")
        if ar.get("ran"):
            ai_summary = (ar.get("result") or {}).get("analysis")
            ai_summary = ai_summary or {"summary": (ar.get("result") or {}).get("text", "")[:1000], "meta": "opencode"}
        elif (ar.get("reason") == "cooldown"):
            # load last analysis if any
            st = json.loads((CBASE / config["paths"]["analysis_state_file"]).read_text(encoding="utf-8")) if (CBASE / config["paths"]["analysis_state_file"]).exists() else {}
            ai_summary = {"summary": f"Análise IA em cooldown (última: {st.get('last_analysis_at')}).", "recommendations": [], "meta": "cooldown"}
    infra = render_infra_report(snapshot, alert_result, config)
    inc = render_incidents_report(alert_result, config)
    daily = render_daily_report(snapshot, alert_result, history, ai_summary, config)
    p1 = write_report(infra, "infra", config)
    p2 = write_report(inc, "incident", config)
    p3 = write_report(daily, "daily", config)
    print(json.dumps({"infra": str(p1), "incidents": str(p2), "daily": str(p3)}, ensure_ascii=False, indent=2))
    return 0


def cmd_incidents(args):
    config = load_config()
    ensure_dirs(config)
    path = CBASE / config["paths"]["incidents_file"]
    if not path.exists():
        print("Nenhum incidente registrado.")
        return 0
    state = json.loads(path.read_text(encoding="utf-8"))
    incidents = list(state.get("incidents", {}).values())
    incidents.sort(key=lambda x: (x.get("status") != "open", x.get("last_seen_at","")), reverse=False)
    # show open first
    incidents.sort(key=lambda x: (0 if x.get("status") == "open" else 1, {"CRITICAL":0,"WARNING":1,"INFO":2}.get(x.get("severity"),9), x.get("last_seen_at","")))
    for inc in incidents[: args.limit]:
        mark = "OPEN" if inc.get("status") == "open" else "RESOLVED"
        print(f"[{mark}] [{inc.get('severity')}] {inc.get('title')} (id={inc.get('id')}, last={inc.get('last_seen_at')})")
        print(f"  recomendação: {inc.get('recommendation')}")
    return 0


def cmd_last(args):
    config = load_config()
    kind = args.kind
    p = CBASE / "reports" / f"latest-{kind}.md"
    if not p.exists():
        print(f"Relatório não encontrado: {p}")
        return 1
    print(p.read_text(encoding="utf-8"))
    return 0


def cmd_dashboard(args):
    config = load_config()
    thresholds = load_thresholds()
    ensure_dirs(config)
    state_path = CBASE / config["paths"]["state_file"]
    if not state_path.exists() or args.fresh:
        snapshot = collect_all(config, thresholds)
        save_snapshot(snapshot, config)
    else:
        snapshot = json.loads(state_path.read_text(encoding="utf-8"))
    alert_result = evaluate(snapshot, thresholds, config)
    out = {
        "generated_at": snapshot.get("generated_at"),
        "generated_at_local": snapshot.get("generated_at_local"),
        "host": snapshot.get("host"),
        "domain": config.get("domain"),
        "summary": snapshot.get("summary"),
        "alerts": alert_result.get("counts"),
        "services": snapshot.get("services", {}).get("services", []),
        "supervisor_programs": snapshot.get("services", {}).get("supervisor_programs", []),
        "open_incidents": [{k: i.get(k) for k in ["id", "severity", "title", "recommendation", "last_seen_at", "category"]} for i in alert_result.get("open_incidents", [])],
    }
    docs = CBASE / "docs"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "status.json").write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"dashboard": str(docs / "index.html"), "status_json": str(docs / "status.json")}, ensure_ascii=False))
    return 0


def cmd_doctor(args):
    config = load_config()
    thresholds = load_thresholds()
    ensure_dirs(config)
    checks = []
    checks.append(("python", sys.version.split()[0], True))
    checks.append(("config", str(CBASE / "config/guardian.json"), (CBASE / "config/guardian.json").exists()))
    checks.append(("thresholds", str(CBASE / "config/thresholds.json"), (CBASE / "config/thresholds.json").exists()))
    checks.append(("project_path", config.get("project_path"), Path(config.get("project_path"," ")).exists()))
    checks.append(("opencode_bin", "opencode", safe_cmd(["which","opencode"], timeout=5)["ok"]))
    # server check
    oc = safe_cmd(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", config.get("opencode",{}).get("server","http://127.0.0.1:4096") + "/"], timeout=10)
    checks.append(("opencode_server", config.get("opencode",{}).get("server"), oc["stdout"].strip() in ("200","301","302","404","401","403")))
    # services
    for name in ["systemctl","ss","redis-cli","php","curl"]:
        checks.append((f"bin:{name}", name, safe_cmd(["which", name], timeout=5)["ok"]))
    # systemd user
    env = os_environ_for_user_systemd()
    r = safe_cmd(["systemctl", "--user", "show-environment"], timeout=10, env=env)
    checks.append(("systemd_user_bus", "systemctl --user", r["ok"]))
    # sudo
    s = safe_cmd(["sudo", "-n", "true"], timeout=5)
    checks.append(("sudo_nopasswd", "sudo -n", s["ok"]))

    ok_all = True
    for name, detail, ok in checks:
        status = "OK" if ok else "FAIL"
        if not ok:
            ok_all = False
        print(f"[{status}] {name}: {detail}")
    return 0 if ok_all else 2


def os_environ_for_user_systemd():
    import os
    env = os.environ.copy()
    env.setdefault("XDG_RUNTIME_DIR", "/run/user/1000")
    env.setdefault("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
    return env


def cmd_test(args):
    import unittest

    loader = unittest.TestLoader()
    suite = loader.discover(str(CBASE / "tests"))
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


def build_parser():
    p = argparse.ArgumentParser(prog="vps-guardian", description="VPS Guardian - monitoramento e auditoria")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("collect", help="Executa coleta e avaliação")
    s.add_argument("--with-analyze", action="store_true")
    s.set_defaults(func=cmd_collect)

    s = sub.add_parser("status", help="Mostra status geral")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("analyze", help="Solicita análise IA")
    s.add_argument("--daily", action="store_true")
    s.set_defaults(func=cmd_analyze)

    s = sub.add_parser("report", help="Gera relatórios")
    s.add_argument("--daily", action="store_true")
    s.add_argument("--fresh", action="store_true")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("incidents", help="Lista incidentes")
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(func=cmd_incidents)

    s = sub.add_parser("last", help="Mostra último relatório")
    s.add_argument("kind", choices=["infra", "incident", "daily"], default="daily", nargs="?")
    s.set_defaults(func=cmd_last)

    s = sub.add_parser("dashboard", help="Gera docs/status.json para GitHub Pages")
    s.add_argument("--fresh", action="store_true")
    s.set_defaults(func=cmd_dashboard)

    s = sub.add_parser("doctor", help="Verifica dependências/configuração")
    s.set_defaults(func=cmd_doctor)

    s = sub.add_parser("test", help="Executa testes")
    s.set_defaults(func=cmd_test)

    return p


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as e:
        print(f"Erro: {redact(str(e), 500)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
