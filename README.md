# VPS Guardian

Sistema autônomo de monitoramento, diagnóstico e auditoria para VPS Linux (projeto local em `/home/antrax/vps-guardian`).

O VPS Guardian coleta métricas de infraestrutura e da aplicação Laravel, detecta anomalias, gera relatórios Markdown/JSON e (quando necessário) usa o **OpenCode CLI** para análise inteligente. Ele **não** executa ações corretivas automaticamente.

## Objetivo

- Monitorar saúde do servidor (CPU, RAM, swap, disco, serviços, rede).
- Monitorar Laravel/filas/Redis/Horizon.
- Auditar presença/idade de backups.
- Registrar incidentes com deduplicação.
- Gerar relatórios claros.
- Usar OpenCode apenas quando houver anomalia nova, incidente crítico, auditoria diária ou execução manual.

## Arquitetura

- **Python 3**: coleta, avaliação de thresholds, deduplicação, histórico, relatórios e CLI.
- **Bash/systemd tools**: `systemctl`, `ss`, `du`, `ps`, `curl`, `redis-cli`, `php artisan`.
- **systemd --user timers**: agendamento sem daemon residente.
- **OpenCode CLI**: análise inteligente sob demanda (`opencode run --server http://127.0.0.1:4096 --format json --auto --archived`).
- **JSON**: estado/histórico em `data/`.
- **Markdown**: relatórios em `reports/`.
- **Logs**: `logs/guardian.log`.

Fluxo:
1. `collect` coleta snapshot (`data/state/latest.json`).
2. `alerts` avalia thresholds e atualiza incidentes (`data/state/incidents.json`) com dedupe.
3. `history` registra resumo compacto em JSONL (`data/history/`).
4. `analyzer` chama OpenCode só quando necessário (cooldown + lock + dedupe).
5. `reporter` gera relatórios em Markdown (`reports/`).

## Estrutura

```text
vps-guardian/
├── config/
│   ├── guardian.json        # configuração principal
│   └── thresholds.json      # limites de alerta
├── scripts/
│   ├── collect.py           # coleta consolidada
│   ├── check_services.py    # systemd/process/horizon
│   ├── check_disk.py        # disco/inodes
│   ├── check_memory.py      # RAM/swap/load/processos
│   ├── check_laravel.py     # Laravel/logs/filas/HTTP
│   ├── check_redis.py       # Redis/filas (somente leitura)
│   └── check_backups.py     # auditoria de backups existentes
├── engine/
│   ├── common.py            # utilitários, redaction, subprocess seguro
│   ├── alerts.py            # avaliação e dedupe de incidentes
│   ├── history.py           # histórico compacto
│   ├── analyzer.py          # integração OpenCode (sob demanda)
│   └── reporter.py          # relatórios Markdown
├── prompts/
│   ├── infrastructure_audit.md
│   └── incident_analysis.md
├── reports/
│   ├── daily/
│   └── incidents/
├── data/
│   ├── history/
│   └── state/
├── logs/
├── systemd/                 # units/timers user-level
├── tests/
├── main.py
├── requirements.txt
└── README.md
```

## Requisitos

- Linux com systemd (testado em Debian 12).
- Python 3.11+ (stdlib).
- Acesso do usuário `antrax` aos comandos de leitura: `systemctl`, `ss`, `ps`, `df`, `du`, `curl`, `redis-cli`, `php`.
- OpenCode instalado e servidor local disponível (`http://127.0.0.1:4096`) para análise IA.
- Sem dependências Python externas obrigatórias (`psutil` opcional).

## Configuração

Edite `config/guardian.json`:
- `project_path`, `domain`, `domain_url`
- `services`: nomes systemd/processos monitorados (`required: false` para opcionais)
- `opencode.server` e timeout/cooldown
- caminhos de backup em `backups.search_paths`
- filas Redis em `redis.queues`

Edite `config/thresholds.json` para limites de CPU/RAM/swap/disco/logs/filas/backups.

## Comandos

Executar a partir de `/home/antrax/vps-guardian`:

```bash
python3 main.py doctor      # valida dependências e configuração
python3 main.py collect     # coleta + avaliação + análise automática (se necessário)
python3 main.py status      # resumo do estado atual
python3 main.py analyze     # força análise OpenCode (manual)
python3 main.py analyze --daily  # análise no modo diário (respeita cooldown)
python3 main.py report      # gera relatórios infra/incidentes/diário
python3 main.py report --daily --fresh  # coleta fresca + relatório diário
python3 main.py incidents   # lista incidentes
python3 main.py last daily  # mostra último relatório (daily|infra|incident)
python3 main.py test        # executa testes unitários
```

## Agendamento (systemd --user)

Timers instalados (usuário `antrax`):
- `vps-guardian-collect.timer`: a cada 10 min (`collect`) — cobre coleta básica, serviços, Laravel, Redis e backups.
- `vps-guardian-daily.timer`: 1x por dia (`report --daily`).

Arquivos em `systemd/` (também existem unidades para laravel/backups, opcionais; por padrão apenas collect+daily ficam habilitados para evitar redundância/carga).

Instalar/atualizar:

```bash
mkdir -p ~/.config/systemd/user
cd /home/antrax/vps-guardian
for f in systemd/vps-guardian-*.service systemd/vps-guardian-*.timer; do
  ln -sf "$(pwd)/$f" ~/.config/systemd/user/$(basename "$f")
done
export XDG_RUNTIME_DIR=/run/user/1000
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
systemctl --user daemon-reload
systemctl --user enable --now vps-guardian-collect.timer vps-guardian-daily.timer
systemctl --user list-timers --all | grep vps-guardian
```

> Observação: neste ambiente o bus do usuário existe em `/run/user/1000/bus`, mas sessões sem `XDG_RUNTIME_DIR` podem precisar exportar as variáveis acima para usar `systemctl --user`.

### Fallback cron (se systemd --user não estiver disponível)

```cron
*/10 * * * * cd /home/antrax/vps-guardian && /usr/bin/python3 main.py collect >> logs/cron.log 2>&1
0 7 * * * cd /home/antrax/vps-guardian && /usr/bin/python3 main.py report --daily >> logs/cron.log 2>&1
```

## Integração com OpenCode

- Usa o CLI já instalado (`opencode`).
- Conecta ao servidor local: `--server http://127.0.0.1:4096`.
- Modo não interativo: `opencode run --format json --auto --archived --title ...`.
- **Não** altera config/auth do OpenCode.
- **Não** instala modelos/provedores.
- Chamadas IA são limitadas por:
  - apenas em anomalia nova / incidente crítico / relatório diário / manual;
  - cooldown (`opencode.cooldown_minutes`);
  - lock para evitar concorrência;
  - dedupe por conjunto de incidentes.

## Segurança

- Não lê nem expõe valores do `.env`.
- Redação de padrões sensíveis (password/token/secret/api key/APP_KEY etc.) antes de salvar logs/relatórios/prompts.
- Somente comandos de leitura/diagnóstico.
- Sem reinício de serviços, sem deploy, sem alterações de firewall/Apache/banco.
- Sem migrations/alterações de banco.
- Sem `FLUSHDB`/`FLUSHALL`/limpeza Redis.
- Sem sudo.
- Ações corretivas são apenas recomendações.

## Solução de problemas

- `opencode run` falha com modelo/auth: usar `--server http://127.0.0.1:4096` (o projeto já usa).
- `systemctl --user` falha com "No medium found": exportar `XDG_RUNTIME_DIR` e `DBUS_SESSION_BUS_ADDRESS`.
- `supervisorctl` permission denied: esperado para usuário sem permissão; o Guardian usa `php artisan horizon:status` e checagem de processo.
- PostgreSQL ausente: se não houver serviço, é tratado como opcional (não falha).
- Sem backups encontrados: incidente CRITICAL; validar rotina real em `/home/antrax/apps_python/backup/` e destino.

## Desinstalação

```bash
export XDG_RUNTIME_DIR=/run/user/1000
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
systemctl --user disable --now vps-guardian-collect.timer vps-guardian-daily.timer vps-guardian-laravel.timer vps-guardian-backups.timer 2>/dev/null || true
rm -f ~/.config/systemd/user/vps-guardian-collect.* ~/.config/systemd/user/vps-guardian-laravel.* ~/.config/systemd/user/vps-guardian-backups.* ~/.config/systemd/user/vps-guardian-daily.*
systemctl --user daemon-reload
rm -rf /home/antrax/vps-guardian
```

Remova também entradas de cron se tiver usado o fallback.
