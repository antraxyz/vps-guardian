from __future__ import annotations

import json
from pathlib import Path

from engine.common import BASE_DIR, fmt_bytes, load_json, local_now_iso, now_iso, redact


def _md_table(headers: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for r in rows:
        out.append("| " + " | ".join(r) + " |")
    return "\n".join(out)


def render_infra_report(snapshot: dict, alert_result: dict, config: dict) -> str:
    s = snapshot
    summary = s.get("summary", {})
    lines = []
    lines.append(f"# Relatório de Infraestrutura — VPS Guardian")
    lines.append("")
    lines.append(f"- Gerado em: {s.get('generated_at_local') or s.get('generated_at')}")
    lines.append(f"- Host: {s.get('host',{}).get('hostname')}")
    lines.append(f"- Domínio: {config.get('domain')}")
    lines.append("")

    lines.append("## Resumo")
    lines.append("")
    lines.append(f"- RAM: {summary.get('ram_percent')}% | Swap: {summary.get('swap_percent')}% | Disco pior caso: {summary.get('worst_disk_percent')}%")
    lines.append(f"- Serviços com problema: {', '.join(summary.get('services_down') or []) or 'nenhum'}")
    lines.append(f"- Horizon: {'ok' if summary.get('horizon_ok') else 'problema'} | HTTP: {'ok' if summary.get('http_ok') else 'problema'} | Redis: {'ok' if summary.get('redis_ok') else 'problema'} | Backup: {'ok' if summary.get('backup_found') else 'não encontrado'}")
    counts = alert_result.get("counts", {})
    lines.append(f"- Incidentes abertos: {counts.get('open',0)} (críticos: {counts.get('critical',0)}, warning: {counts.get('warning',0)})")
    lines.append("")

    # CPU/Load
    load = s.get("load", {})
    lines.append("## CPU / Load")
    lines.append("")
    lines.append(f"- Load: {load.get('load1')} / {load.get('load5')} / {load.get('load15')} (CPUs: {load.get('cpu_count')})")
    lines.append("")

    # Memory
    mem = s.get("memory", {}).get("ram", {})
    swap = s.get("memory", {}).get("swap", {})
    lines.append("## Memória")
    lines.append("")
    lines.append(f"- RAM: {fmt_bytes(mem.get('used_bytes',0))} / {fmt_bytes(mem.get('total_bytes',0))} ({mem.get('percent')}%) | disponível: {fmt_bytes(mem.get('available_bytes',0))}")
    lines.append(f"- Swap: {fmt_bytes(swap.get('used_bytes',0))} / {fmt_bytes(swap.get('total_bytes',0))} ({swap.get('percent')}%)")
    lines.append("")

    # Disks
    lines.append("## Disco")
    lines.append("")
    rows = []
    for d in s.get("disk", {}).get("disks", []):
        rows.append([str(d.get("mount")), str(d.get("device")), f"{d.get('percent')}%", fmt_bytes(d.get('used_bytes',0)), fmt_bytes(d.get('total_bytes',0)), fmt_bytes(d.get('free_bytes',0)), f"{d.get('inodes_percent')}%"])
    if rows:
        lines.append(_md_table(["Mount", "Device", "Uso", "Usado", "Total", "Livre", "Inodes"], rows))
    lines.append("")

    # Services
    lines.append("## Serviços")
    lines.append("")
    rows = []
    for svc in s.get("services", {}).get("services", []):
        rows.append([svc.get("name",""), svc.get("type",""), "sim" if svc.get("required") else "não", str(svc.get("status")), "ok" if svc.get("ok") else "PROBLEMA"])
    if rows:
        lines.append(_md_table(["Serviço", "Tipo", "Obrigatório", "Status", "Saúde"], rows))
    lines.append("")

    sup = s.get("services", {}).get("supervisor_programs", [])
    if sup:
        lines.append("## Supervisor (programas)")
        lines.append("")
        rows = []
        for p in sup:
            rows.append([p.get("name",""), "sim" if p.get("required") else "não", str(p.get("status")), "ok" if p.get("ok") else "PROBLEMA", redact(str(p.get("detail","")), 80)])
        lines.append(_md_table(["Programa", "Obrigatório", "Status", "Saúde", "Detalhe"], rows))
        lines.append("")

    # Network
    net = s.get("network", {})
    lines.append("## Rede")
    lines.append("")
    lines.append(f"- Conectividade básica: {'ok' if net.get('ok') else 'problema'}")
    for c in net.get("checks", []):
        lines.append(f"- Host {c.get('host')}: {'ok' if c.get('resolve') else 'falha'}")
    ports = net.get("ports", [])
    if ports:
        lines.append("- Portas locais: " + ", ".join([f"{p['port']}={'up' if p['listening'] else 'down'}" for p in ports]))
    lines.append("")

    # Laravel
    lar = s.get("laravel", {})
    lines.append("## Laravel / Filas")
    lines.append("")
    lines.append(f"- Projeto: `{lar.get('project_path')}`")
    hz = lar.get("checks", {}).get("horizon", {})
    fj = lar.get("checks", {}).get("failed_jobs", {})
    http = lar.get("checks", {}).get("http", {})
    logs = lar.get("checks", {}).get("logs", {})
    lines.append(f"- Horizon: {hz.get('status')} ({hz.get('detail','')})")
    lines.append(f"- Jobs falhos: {fj.get('count')}")
    lines.append(f"- HTTP {http.get('url')}: {'ok' if http.get('ok') else 'falha'} (status={http.get('status_code')}, erro={redact(str(http.get('error','')) ,120)})")
    lines.append(f"- Marcadores de erro recentes em logs: {logs.get('error_count')} (exceções: {logs.get('exception_marker_count')})")
    lines.append("")

    # Redis
    r = s.get("redis", {})
    lines.append("## Redis")
    lines.append("")
    lines.append(f"- Disponível: {'sim' if r.get('ok') else 'não'} | Memória: {r.get('used_memory_human')} | Clientes: {r.get('connected_clients')}")
    qrows = []
    for q, v in (r.get("queues") or {}).items():
        qrows.append([q, str(v.get("name")), str(v.get("length"))])
    if qrows:
        lines.append(_md_table(["Fila", "Chave", "Tamanho"], qrows))
    lines.append("")

    # Backups
    b = s.get("backups", {})
    lines.append("## Backups")
    lines.append("")
    latest = b.get("latest")
    if latest:
        lines.append(f"- Último backup: `{latest.get('path')}` | tamanho: {fmt_bytes(latest.get('size_bytes',0))} | idade: {latest.get('age_hours')}h")
    else:
        lines.append("- Nenhum backup encontrado nos caminhos monitorados.")
    lines.append("")

    # Top processes
    procs = s.get("processes", {})
    lines.append("## Processos (top memória)")
    lines.append("")
    rows = []
    for p in procs.get("top_by_memory", [])[:5]:
        rows.append([str(p.get("pid")), fmt_bytes(p.get("rss_bytes",0)), redact(p.get("cmd",""), 120)])
    if rows:
        lines.append(_md_table(["PID", "RSS", "Comando"], rows))
    lines.append("")

    return "\n".join(lines) + "\n"


def render_incidents_report(alert_result: dict, config: dict) -> str:
    lines = []
    lines.append("# Relatório de Incidentes — VPS Guardian")
    lines.append("")
    lines.append(f"- Gerado em: {local_now_iso(config.get('timezone'))}")
    counts = alert_result.get("counts", {})
    lines.append(f"- Abertos: {counts.get('open',0)} | Novos: {counts.get('new',0)} | Resolvidos: {counts.get('resolved',0)}")
    lines.append("")
    for inc in alert_result.get("open_incidents", []):
        lines.append(f"## [{inc.get('severity')}] {inc.get('title')}")
        lines.append("")
        lines.append(f"- ID: `{inc.get('id')}`")
        lines.append(f"- Categoria: {inc.get('category')}")
        lines.append(f"- Status: {inc.get('status')}")
        lines.append(f"- Detectado em: {inc.get('detected_at')}")
        lines.append(f"- Última vez visto: {inc.get('last_seen_at')}")
        lines.append(f"- Recomendação: {inc.get('recommendation')}")
        lines.append("")
        lines.append("Evidências:")
        lines.append("```json")
        lines.append(json.dumps(inc.get("evidence", {}), ensure_ascii=False, indent=2))
        lines.append("```")
        lines.append("")
    if not alert_result.get("open_incidents"):
        lines.append("Nenhum incidente aberto.")
        lines.append("")
    return "\n".join(lines) + "\n"


def render_daily_report(snapshot: dict, alert_result: dict, history: list[dict], ai_summary: dict | None, config: dict) -> str:
    lines = []
    lines.append("# Relatório Diário — VPS Guardian")
    lines.append("")
    lines.append(f"- Gerado em: {local_now_iso(config.get('timezone'))}")
    lines.append(f"- Host: {snapshot.get('host',{}).get('hostname')}")
    lines.append("")
    lines.append("## Estado atual")
    lines.append("")
    lines.append(f"- RAM: {snapshot.get('summary',{}).get('ram_percent')}% | Swap: {snapshot.get('summary',{}).get('swap_percent')}% | Disco pior: {snapshot.get('summary',{}).get('worst_disk_percent')}%")
    lines.append(f"- Serviços com problema: {', '.join(snapshot.get('summary',{}).get('services_down') or []) or 'nenhum'}")
    counts = alert_result.get("counts", {})
    lines.append(f"- Incidentes abertos: {counts.get('open',0)} (novos: {counts.get('new',0)}, resolvidos: {counts.get('resolved',0)})")
    lines.append("")

    # trend from history
    if history:
        lines.append("## Comparativo recente (últimas coletas)")
        lines.append("")
        rows = []
        for h in history[-12:]:
            hs = h.get("summary", {})
            ha = h.get("alerts", {})
            rows.append([str(h.get("ts_local") or h.get("ts",""))[:19], str(hs.get("ram_percent")), str(hs.get("worst_disk_percent")), str(ha.get("open",0)), ",".join(hs.get("services_down") or []) or "-"])
        lines.append(_md_table(["Horário", "RAM%", "Disco%", "Incidentes", "Serviços down"], rows))
        lines.append("")

    lines.append("## Incidentes abertos")
    lines.append("")
    if alert_result.get("open_incidents"):
        for inc in alert_result["open_incidents"]:
            lines.append(f"- **[{inc.get('severity')}]** {inc.get('title')} — {inc.get('recommendation')}")
    else:
        lines.append("- Nenhum incidente aberto.")
    lines.append("")

    lines.append("## Recomendações")
    lines.append("")
    recs = []
    if ai_summary and ai_summary.get("recommendations"):
        for r in ai_summary["recommendations"][:10]:
            recs.append(str(r))
    else:
        # basic recommendations
        if snapshot.get("summary",{}).get("backup_found") is False:
            recs.append("Configurar/validar rotina de backup (nenhum backup encontrado nos caminhos monitorados).")
        if snapshot.get("summary",{}).get("swap_percent") and snapshot["summary"]["swap_percent"] > 50:
            recs.append("Investigar pressão de memória (swap acima de 50%).")
        if not recs:
            recs.append("Nenhuma ação imediata recomendada pelo baseline automático.")
    for r in recs:
        lines.append(f"- {r}")
    lines.append("")

    if ai_summary:
        lines.append("## Análise IA (OpenCode)")
        lines.append("")
        lines.append(f"- Modelo/execução: {ai_summary.get('meta','n/a')}")
        lines.append(f"- Resumo: {ai_summary.get('summary','')}")
        if ai_summary.get("probable_causes"):
            lines.append("- Causas prováveis:")
            for c in ai_summary["probable_causes"]:
                lines.append(f"  - {c}")
        lines.append("")

    return "\n".join(lines) + "\n"


def write_report(content: str, kind: str, config: dict) -> Path:
    ts = local_now_iso(config.get("timezone")).replace(":", "-").replace("+", "_")
    if kind == "daily":
        path = BASE_DIR / "reports" / "daily" / f"daily-{ts[:19]}.md"
    elif kind == "incident":
        path = BASE_DIR / "reports" / "incidents" / f"incidents-{ts[:19]}.md"
    else:
        path = BASE_DIR / "reports" / f"{kind}-{ts[:19]}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    # also update latest pointer
    latest = BASE_DIR / "reports" / f"latest-{kind}.md"
    latest.write_text(content, encoding="utf-8")
    return path
