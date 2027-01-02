#!/usr/bin/env python3
"""php-guard webhook notifier — routing + dedup + rate-limit + drop logging + source label.

Modes:
  (no arguments)  run the daemon: tail the PHPGUARD_LOG file(s) and forward
                  events to the configured webhooks (what the systemd
                  service runs)
  --check         validate the configuration and print a report — no network,
                  no message sent; exit 0 = configured, 1 = not configured
  --test          send one test message to every configured webhook URL and
                  report per-URL results; exit 0 only when all sends succeed
  --env-file F    load the configuration from F (default: notifier.env next to
                  this script — /etc/php-guard/<ver>/notifier.env when
                  installed by install-notifier.sh)
  --lang LANG     message language for the notifier's own output and the
                  labels inside notices: en (default), zh, pl;
                  NOTIFIER_LANG in the config is the default, --lang wins

Webhook providers.  Each channel (BLOCK / ALLOW / LOG) can carry any
combination of provider URLs, and an event goes to EVERY configured
destination of its channel:
  WECOM_URL_<CH>    WeCom (WeChat Work) markdown webhook (the original
                    provider — existing configs keep working unchanged)
  SLACK_URL_<CH>    Slack incoming webhook ({"text": ...})
  DISCORD_URL_<CH>  Discord webhook ({"content": ...})
  WEBHOOK_URL_<CH>  generic JSON webhook ({"text": ...}) for anything that
                    accepts a JSON body (Mattermost, Rocket.Chat, self-built
                    collectors, ...).  <CH> is BLOCK, ALLOW or LOG.
Example:
  WECOM_URL_BLOCK=https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...
  SLACK_URL_BLOCK=https://hooks.slack.com/services/T000/B000/XXXX
  DISCORD_URL_LOG=https://discord.com/api/webhooks/123/abc
The notifier runs as a separate Python daemon and tails log files
asynchronously — adding webhook formatters adds zero overhead to PHP-FPM
or CLI workers.

The guard log may be written in the classic text format (default) or as
JSON lines (guard.log_format=json); the notifier parses both.

When run as a script, the configuration file is loaded into the environment
before any variable below is read; file values win over inherited variables,
so a manual run sees exactly what the systemd service (EnvironmentFile=)
would see.  Configuration errors exit with code 2 — the unit sets
RestartPreventExitStatus=2, so an unconfigured service reports the problem
once and stays stopped instead of restart-looping.

PHPGUARD_LOG may name several log files: a comma-separated list of paths,
each optionally containing shell wildcards (* ? [seq]) — e.g.
"/var/log/php8.6-guard.log,/home/*/guard-cli.log".  This covers CLI PHP
runs by normal users, whose guard log is not the global file the FPM pool
writes to.  Wildcard entries are re-scanned every 30 s, so log files
created after startup are picked up automatically.

Filtering (all optional): LOG_FUNC_FILTER / BLOCK_FUNC_FILTER restrict the
LOG/BLOCK channels to the given comma list of functions; LOG_HIT_FILTER
restricts LOG notices to hit types (whitelist / blacklist / none) — the
hit type is classified from the rule field guard writes on every line
('(whitelist)', the matched rule pattern, or empty).  Entries the
extension does not cover are ignored, and a filter with zero valid
entries degrades to "all": the filters narrow a channel but can never
silence it.

The notifier reports the php-guard version it ships with (templated from
guard.c's GUARD_VERSION at package build time) in every notice, in
--check / --test output and in the daemon's startup line.

The message language (the notifier's own output and the static labels
inside notices) is selected by --lang (highest priority) or the
NOTIFIER_LANG config value: "en" (default), "zh" 中文, "pl" polski.
Event data (function names, URLs, rules, actions) is never translated.
"""
import argparse, glob, os, sys, json, time, queue, signal, threading, subprocess
import urllib.request, urllib.error
import socket
from dataclasses import dataclass
import re
from urllib.parse import urlsplit

# ---------------------------------------------------------------------------
# Configuration file loading (see module docstring)
# ---------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SCRIPT_PATH = os.path.abspath(__file__)
DEFAULT_ENV_FILE = os.path.join(SCRIPT_DIR, "notifier.env")

def load_env_file(path: str) -> int:
    """Load KEY=VALUE pairs from a systemd EnvironmentFile-style config into
    os.environ.  Blank lines and '#' comments are skipped, simple matching
    single/double quotes around values are stripped.  Values from the file
    override inherited variables.  Returns the number of keys loaded (0 when
    the file is missing)."""
    if not path or not os.path.isfile(path):
        return 0
    loaded = 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if not line or line[0] in "#;":
                continue
            if "=" not in line:
                continue
            key, _, val = line.partition("=")
            key, val = key.strip(), val.strip()
            if not key:
                continue
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            os.environ[key] = val
            loaded += 1
    return loaded

def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="guard-notifier.py",
        description="php-guard webhook notifier — tails the guard log and "
                    "forwards BLOCK/ALLOW/LOG events to WeCom, Slack, "
                    "Discord and generic JSON webhooks.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--run", action="store_true",
                      help="run the notifier daemon (default)")
    mode.add_argument("--check", action="store_true",
                      help="validate the configuration and print a report "
                           "(no network); exit 0 = configured, 1 = not")
    mode.add_argument("--test", action="store_true",
                      help="send one test message to every configured "
                           "webhook URL; exit 0 only when all succeed")
    parser.add_argument("--env-file", metavar="FILE", default=None,
                        help="configuration file to load "
                             f"(default: {DEFAULT_ENV_FILE})")
    parser.add_argument("--lang", choices=("en", "zh", "pl"), default=None,
                        help="message language for output and notice labels: "
                             "en (default), zh (中文), pl (polski); the "
                             "default comes from NOTIFIER_LANG")
    args = parser.parse_args(argv)
    args.mode = "check" if args.check else ("test" if args.test else "run")
    return args

_ARGS = None
_ENV_FILE = DEFAULT_ENV_FILE
_ENV_KEYS_LOADED = 0
if __name__ == "__main__":
    _ARGS = parse_args(sys.argv[1:])
    if _ARGS.env_file:
        _ENV_FILE = _ARGS.env_file
    _ENV_KEYS_LOADED = load_env_file(_ENV_FILE)

# ---------------------------------------------------------------------------
# Version: the notifier reports the php-guard version it ships with, in
# every WeCom notice, in --check / --test output and in the daemon's
# startup line.  Package builds substitute the GUARD_VERSION #define from
# guard.c for @GUARD_VERSION@ (tools/package.sh), so the notifier and the
# extension always carry the same version string.  A copy run straight
# from a git checkout keeps the literal placeholder and reports "(dev)".
# ---------------------------------------------------------------------------
_RAW_VERSION = "@GUARD_VERSION@"
NOTIFIER_VERSION = "(dev)" if _RAW_VERSION.startswith("@") else _RAW_VERSION

# ---------------------------------------------------------------------------
# Message language: --lang > NOTIFIER_LANG (config file / process
# environment) > "en".  Resolved after the config file is loaded, so
# NOTIFIER_LANG from notifier.env is visible; unknown values fall back to
# English with a one-line warning (the --lang flag is validated by
# argparse).  Event data (function names, URLs, rules, actions) is never
# translated — only the notifier's own messages and the static labels
# inside WeCom notices.
# ---------------------------------------------------------------------------
LANGS = ("en", "zh", "pl")
LANG = (os.environ.get("NOTIFIER_LANG", "") or "en").strip().lower()
if LANG not in LANGS:
    if LANG:
        print(f"[notifier] unknown NOTIFIER_LANG '{LANG}' — falling back to 'en'",
              file=sys.stderr)
    LANG = "en"
if _ARGS is not None and getattr(_ARGS, "lang", None):
    LANG = _ARGS.lang   # explicit --lang wins (argparse validated the value)

# ---------------------------------------------------------------------------
# Message catalogue.  Keys are resolved through t(); a missing entry falls
# back to English, then to the key itself.  Placeholders use str.format.
# ---------------------------------------------------------------------------
_STRINGS = {
    "en": {
        "notice_header": "**phpguard {ver}** — {n} events — src: {src}",
        "src_label": "src",
        "version_label": "version",
        "args_label": "args:",
        "rule_label": "rule:",
        "bt_label": "bt:",
        "at_label": "@",
        "test_notice": "🔔 test notice",
        "sent_label": "sent:",
        "config_label": "config:",
        "test_ok_line": "If you can read this message, this webhook URL works.",
        "check_title": "php-guard webhook notifier — configuration check",
        "cfg_line_found": "  config file  : {file} ({n} variable(s) loaded)",
        "cfg_line_missing": "  config file  : {file} — not found (using the process environment)",
        "not_set": "not set",
        "required": "(required)",
        "optional": "(optional)",
        "placeholder_set": "sample placeholder — needs your own webhook URL",
        "configured_at": "configured → https://{host}/…",
        "log_missing": "— does not exist yet (tail -F waits for it)",
        "tailing": "tailing:",
        "no_match": "(no files match yet — wildcard entries are re-scanned every {n} s)",
        "not_ready": "✗ configuration is NOT ready:",
        "ok_next": "✓ configuration OK — next steps:",
        "edit_rerun": "Edit the config file, then re-run:",
        "no_loop_note": "The service stays stopped while unconfigured — the unit ({unit}) uses RestartPreventExitStatus=2, so it does not restart-loop.",
        "next_test": "test the webhooks  : {cmd}",
        "next_enable": "enable the service : {cmd}",
        "err_not_set": "no BLOCK webhook URL is set (required: WECOM_URL_BLOCK, SLACK_URL_BLOCK, DISCORD_URL_BLOCK or WEBHOOK_URL_BLOCK)",
        "err_placeholder": "{name} still contains the sample placeholder (…key=YOUR_…_KEY) — put your own webhook URL in the config",
        "err_scheme": "{name} must be an https URL without credentials",
        "err_host": "{name} host {host} is not in NOTIFIER_ALLOWED_WEBHOOK_HOSTS",
        "fatal_not_configured": "notifier is not configured — edit {file}, then check with 'python3 {path} --check' and test the webhooks with 'python3 {path} --test'",
        "test_sending": "[test] sending one test message to {n} configured webhook(s) (config: {file})",
        "test_cfg_problem": "[test] configuration problem: {e}",
        "test_fix_first": "[test] fix the configuration first — run 'python3 {path} --check'",
        "test_all_ok": "[test] every configured webhook accepted the test message — enable the service with:",
        "test_failed_some": "[test] at least one webhook failed — check the URL/key and NOTIFIER_ALLOWED_WEBHOOK_HOSTS, then re-run --test",
        "test_failed": "FAILED (details above)",
        "wecom_rate": "[wecom] rate limit hit — sleeping 60s",
        "queue_full": "[notifier] queue full — dropped {n} event(s) so far ({path})",
    },
    "zh": {
        "notice_header": "**phpguard {ver}** — {n} 个事件 — 来源：{src}",
        "src_label": "来源",
        "version_label": "版本",
        "args_label": "参数:",
        "rule_label": "规则:",
        "bt_label": "回溯:",
        "at_label": "位置",
        "test_notice": "🔔 测试通知",
        "sent_label": "发送时间:",
        "config_label": "配置文件:",
        "test_ok_line": "如果你能看到这条消息，说明此 webhook URL 工作正常。",
        "check_title": "php-guard webhook 通知器 — 配置检查",
        "cfg_line_found": "  配置文件    : {file}（加载了 {n} 个变量）",
        "cfg_line_missing": "  配置文件    : {file} — 未找到（使用进程环境变量）",
        "not_set": "未设置",
        "required": "（必填）",
        "optional": "（可选）",
        "placeholder_set": "示例占位符 — 需要填入你自己的 webhook URL",
        "configured_at": "已配置 → https://{host}/…",
        "log_missing": "— 尚不存在（tail -F 会等待它出现）",
        "tailing": "跟踪:",
        "no_match": "（暂无匹配文件 — 通配符条目每 {n} 秒重新扫描）",
        "not_ready": "✗ 配置尚未就绪：",
        "ok_next": "✓ 配置正确 — 下一步：",
        "edit_rerun": "编辑配置文件，然后重新运行：",
        "no_loop_note": "配置完成前服务保持停止 — 单元（{unit}）设置了 RestartPreventExitStatus=2，因此不会重启循环。",
        "next_test": "测试 webhook   ：{cmd}",
        "next_enable": "启用服务     ：{cmd}",
        "err_not_set": "未设置任何 BLOCK webhook URL（必填：WECOM_URL_BLOCK、SLACK_URL_BLOCK、DISCORD_URL_BLOCK 或 WEBHOOK_URL_BLOCK）",
        "err_placeholder": "{name} 仍是示例占位符（…key=YOUR_…_KEY）— 请在配置中填入你自己的 webhook URL",
        "err_scheme": "{name} 必须是不带凭据的 https URL",
        "err_host": "{name} 主机 {host} 不在 NOTIFIER_ALLOWED_WEBHOOK_HOSTS 白名单内",
        "fatal_not_configured": "通知器未配置 — 编辑 {file}，然后用 'python3 {path} --check' 检查配置，并用 'python3 {path} --test' 测试 webhook",
        "test_sending": "[test] 正在向 {n} 个已配置的 webhook 发送一条测试消息（配置：{file}）",
        "test_cfg_problem": "[test] 配置问题：{e}",
        "test_fix_first": "[test] 请先修复配置 — 运行 'python3 {path} --check'",
        "test_all_ok": "[test] 所有已配置的 webhook 都接受了测试消息 — 使用以下命令启用服务：",
        "test_failed_some": "[test] 至少一个 webhook 失败 — 检查 URL/密钥和 NOTIFIER_ALLOWED_WEBHOOK_HOSTS，然后重新运行 --test",
        "test_failed": "失败（详情见上方）",
        "wecom_rate": "[wecom] 触发限流 — 休眠 60 秒",
        "queue_full": "[notifier] 队列已满 — 已丢弃 {n} 个事件（{path}）",
    },
    "pl": {
        "notice_header": "**phpguard {ver}** — zdarzeń: {n} — źródło: {src}",
        "src_label": "źródło",
        "version_label": "wersja",
        "args_label": "argumenty:",
        "rule_label": "reguła:",
        "bt_label": "backtrace:",
        "at_label": "w",
        "test_notice": "🔔 wiadomość testowa",
        "sent_label": "wysłano:",
        "config_label": "konfiguracja:",
        "test_ok_line": "Jeśli widzisz tę wiadomość, ten URL webhooka działa.",
        "check_title": "php-guard webhook notifier — sprawdzenie konfiguracji",
        "cfg_line_found": "  plik konfiguracji: {file} (załadowano {n} zmiennych)",
        "cfg_line_missing": "  plik konfiguracji: {file} — nie znaleziono (używam zmiennych środowiskowych procesu)",
        "not_set": "nie ustawiona",
        "required": "(wymagane)",
        "optional": "(opcjonalne)",
        "placeholder_set": "przykładowy placeholder — wpisz własny URL webhooka",
        "configured_at": "skonfigurowane → https://{host}/…",
        "log_missing": "— jeszcze nie istnieje (tail -F poczeka na niego)",
        "tailing": "śledzę:",
        "no_match": "(brak pasujących plików — wpisy z wildcardami są ponownie skanowane co {n} s)",
        "not_ready": "✗ konfiguracja NIE jest gotowa:",
        "ok_next": "✓ konfiguracja OK — kolejne kroki:",
        "edit_rerun": "Popraw plik konfiguracji, a następnie uruchom ponownie:",
        "no_loop_note": "Usługa pozostaje zatrzymana do skonfigurowania — jednostka ({unit}) ustawia RestartPreventExitStatus=2, więc nie restartuje się w pętli.",
        "next_test": "test webhooków     : {cmd}",
        "next_enable": "włącz usługę       : {cmd}",
        "err_not_set": "brak URL-a webhooka BLOCK (wymagany: WECOM_URL_BLOCK, SLACK_URL_BLOCK, DISCORD_URL_BLOCK lub WEBHOOK_URL_BLOCK)",
        "err_placeholder": "{name} wciąż zawiera placeholder z przykładu (…key=YOUR_…_KEY) — wpisz własny URL webhooka w konfiguracji",
        "err_scheme": "{name} musi być URL-em https bez poświadczeń",
        "err_host": "host {host} dla {name} nie jest na liście NOTIFIER_ALLOWED_WEBHOOK_HOSTS",
        "fatal_not_configured": "notifier nie jest skonfigurowany — popraw {file}, sprawdź przez 'python3 {path} --check' i przetestuj webhooki przez 'python3 {path} --test'",
        "test_sending": "[test] wysyłam jedną wiadomość testową do {n} skonfigurowanych webhooków (konfiguracja: {file})",
        "test_cfg_problem": "[test] problem z konfiguracją: {e}",
        "test_fix_first": "[test] najpierw popraw konfigurację — uruchom 'python3 {path} --check'",
        "test_all_ok": "[test] wszystkie skonfigurowane webhooki przyjęły wiadomość testową — włącz usługę przez:",
        "test_failed_some": "[test] co najmniej jeden webhook zawiódł — sprawdź URL/klucz oraz NOTIFIER_ALLOWED_WEBHOOK_HOSTS, a następnie uruchom ponownie --test",
        "test_failed": "NIE POWIODŁO SIĘ (szczegóły powyżej)",
        "wecom_rate": "[wecom] limit zapytań osiągnięty — czekam 60 s",
        "queue_full": "[notifier] kolejka pełna — porzucone zdarzenia: {n} ({path})",
    },
}

def t(key: str, **kw) -> str:
    """Translate a message key into the selected language (LANG).
    Falls back to English, then to the key itself; {placeholders} are
    filled via str.format when keyword arguments are given."""
    tmpl = _STRINGS.get(LANG, {}).get(key) or _STRINGS["en"].get(key) or key
    return tmpl.format(**kw) if kw else tmpl

# Hardcoded origin label ("src: ...") shown in every notice.  When left
# empty the source is resolved automatically — see resolve_source() below.
SOURCE_LABEL     = os.environ.get("NOTIFIER_SOURCE_LABEL", "").strip()

# ---------------------------------------------------------------------------
# Webhook providers.  Every provider names its URLs through
# <PREFIX>_URL_<CHANNEL> environment variables (CHANNEL in BLOCK, ALLOW,
# LOG).  WECOM_* keeps its historic meaning; SLACK_*, DISCORD_* and
# WEBHOOK_* (generic JSON) are additive, so an existing WeCom-only config
# behaves exactly as before.  The notifier is a separate daemon that
# tails the guard log — adding formatters costs the PHP request nothing.
# ---------------------------------------------------------------------------
PROVIDERS = ("wecom", "slack", "discord", "webhook")
CHANNELS  = ("BLOCK", "ALLOW", "LOG")

def provider_urls() -> list:
    """All configured destinations as (provider, channel, env_name, url)
    tuples, in PROVIDERS order."""
    out = []
    for prov in PROVIDERS:
        for ch in CHANNELS:
            url = os.environ.get(f"{prov.upper()}_URL_{ch}", "").strip()
            if url:
                out.append((prov, ch, f"{prov.upper()}_URL_{ch}", url))
    return out

DESTINATIONS = provider_urls()

# Kept for backwards compatibility with older tooling/tests that read the
# module attributes directly.
WECOM_URL_BLOCK  = os.environ.get("WECOM_URL_BLOCK", "")
WECOM_URL_ALLOW  = os.environ.get("WECOM_URL_ALLOW", "")
WECOM_URL_LOG    = os.environ.get("WECOM_URL_LOG", "")

LOG_SPEC         = os.environ.get("PHPGUARD_LOG", "/var/log/php-guard.log")
MIN_ACTION       = os.environ.get("MIN_ACTION", "BLOCK").upper()
ALLOW_FUNCS      = set(f.strip() for f in
                       os.environ.get("ALLOW_FUNC_FILTER", "").split(",") if f.strip())

# Functions the extension actually hooks and logs (guard.c: the hooked
# internal functions plus the eval and include visibility hooks).  The
# LOG/BLOCK function filters accept only these names: an entry the
# extension does not cover would silently silence every notice for it, so
# unknown names are ignored — and when no entry is valid the filter is
# treated as empty.  That keeps the fail-safe direction: the filters can
# narrow the LOG/BLOCK channels but can never disable them.
GUARD_HOOKED_FUNCS = frozenset((
    "exec", "system", "shell_exec", "passthru", "proc_open", "popen",
    "pcntl_exec", "putenv", "dl", "assert", "mail", "mb_send_mail",
    "error_log", "eval", "include",
))

def parse_func_filter(raw: str) -> set:
    """Parse a comma-separated function filter against GUARD_HOOKED_FUNCS.
    Unknown entries are ignored; zero valid entries means "all functions"
    (unfiltered)."""
    valid = set()
    for name in (raw or "").split(","):
        name = name.strip().lower()
        if name in GUARD_HOOKED_FUNCS:
            valid.add(name)
    return valid

LOG_FUNCS       = parse_func_filter(os.environ.get("LOG_FUNC_FILTER", ""))
BLOCK_FUNCS     = parse_func_filter(os.environ.get("BLOCK_FUNC_FILTER", ""))

# LOG notice hit filter.  The hit type is classified from the rule field
# guard writes on every line (see hit_of() below): 'whitelist' — matched
# whitelist.conf; 'blacklist' — matched a rules.conf rule or a blocking
# policy; 'none' — nothing matched.  Same fail-safe parsing as the
# function filters: invalid entries are ignored and zero valid entries
# means "all hits" (LOG notices cannot be switched off here either).
LOG_HIT_VALUES = frozenset(("whitelist", "blacklist", "none"))

def parse_hit_filter(raw: str) -> set:
    """Parse a comma-separated hit-type filter against LOG_HIT_VALUES."""
    valid = set()
    for name in (raw or "").split(","):
        name = name.strip().lower()
        if name in LOG_HIT_VALUES:
            valid.add(name)
    return valid

LOG_HITS = parse_hit_filter(os.environ.get("LOG_HIT_FILTER", ""))

def ignored_filter_entries(raw: str, allowed: frozenset) -> list:
    """Entries of a comma-separated filter that are not valid names.  They
    are ignored at runtime (fail-safe, see parse_func_filter); --check
    reports them so operator typos surface instead of silently degrading
    the filter to 'all'."""
    ignored = []
    for e in (raw or "").split(","):
        e = e.strip().lower()
        if e and e not in allowed:
            ignored.append(e)
    return ignored

DEDUP_WINDOW     = float(os.environ.get("DEDUP_WINDOW", "300"))
BATCH_WINDOW     = float(os.environ.get("BATCH_WINDOW", "15"))
BATCH_MAX        = int(os.environ.get("BATCH_MAX", "30"))
RATE_LIMIT       = int(os.environ.get("RATE_LIMIT_PER_MIN", "18"))
MAX_CONTENT      = int(os.environ.get("MAX_CONTENT", "3800"))

EXFIL_GUARD = os.environ.get("NOTIFIER_EXFIL_GUARD", "1") != "0"
INCLUDE_ARGS = os.environ.get("NOTIFIER_INCLUDE_ARGS", "0") == "1"
INCLUDE_BACKTRACE = os.environ.get("NOTIFIER_INCLUDE_BACKTRACE", "0") == "1"
INCLUDE_URI_QUERY = os.environ.get("NOTIFIER_INCLUDE_URI_QUERY", "0") == "1"

ARG_MAX = int(os.environ.get("NOTIFIER_ARG_MAX", "80"))
BT_MAX = int(os.environ.get("NOTIFIER_BT_MAX", "160"))

# Webhook host allow-list.  The default covers the built-in providers;
# an operator-supplied NOTIFIER_ALLOWED_WEBHOOK_HOSTS replaces it (same
# behaviour as before — a custom list has always been exhaustive).
DEFAULT_ALLOWED_WEBHOOK_HOSTS = (
    "qyapi.weixin.qq.com",   # WeCom
    "hooks.slack.com",       # Slack incoming webhooks
    "discord.com",           # Discord webhooks (current host)
    "discordapp.com",        # Discord webhooks (legacy host)
)
ALLOWED_WEBHOOK_HOSTS = {
    h.strip().lower()
    for h in os.environ.get(
        "NOTIFIER_ALLOWED_WEBHOOK_HOSTS",
        ",".join(DEFAULT_ALLOWED_WEBHOOK_HOSTS)
    ).split(",")
    if h.strip()
}

_SECRET_RE = re.compile(
    r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|"
    r"authorization|bearer|session|cookie)\s*[:=]\s*)([^\s&;,'\"<>]+)"
)

def redact_secrets(s: str) -> str:
    # Values that already carry an ERE shape descriptor from the
    # extension ([0-9a-f]{32}, [A-Za-z0-9_-]+.iri..., (redacted:empty))
    # are left as-is: re-masking them to *** would destroy the
    # rule-authoring hint.  Shapes start with [ or ( — a raw secret
    # value effectively never does.
    def _keep_shape(m: "re.Match[str]") -> str:
        val = m.group(2)
        if val.startswith("[") or val.startswith("("):
            return m.group(0)
        return m.group(1) + "***"

    return _SECRET_RE.sub(_keep_shape, s)

def safe_uri(uri: str) -> str:
    if not EXFIL_GUARD:
        return uri
    p = urlsplit(uri)
    if not INCLUDE_URI_QUERY or not p.query:
        return p.path or "/"
    return (p.path or "/") + "?" + redact_secrets(p.query)

# The shipped sample config uses webhook URLs like
#   https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=YOUR_BLOCK_KEY
# Any "YOUR_" marker means the placeholder was never replaced: the notifier
# treats that URL as NOT configured and refuses to run against it.
PLACEHOLDER_MARK = "YOUR_"

def validate_webhook_url(name: str, url: str):
    """Return an error message for an invalid webhook URL, None when OK."""
    if not url:
        return None
    p = urlsplit(url)
    if p.scheme != "https" or p.username or p.password:
        return t("err_scheme", name=name)
    if p.hostname not in ALLOWED_WEBHOOK_HOSTS:
        return t("err_host", name=name, host=p.hostname)
    return None

def config_errors() -> list:
    """All configuration problems as human-readable messages (empty = OK).
    Used by the daemon (fatal), --check (report) and --test (refuse to send).
    At least one BLOCK-channel URL of any provider is required — the same
    contract the WeCom-only notifier enforced on WECOM_URL_BLOCK."""
    errs = []
    if not any(ch == "BLOCK" for _, ch, _, _ in DESTINATIONS):
        errs.append(t("err_not_set"))
    for _, _, name, url in DESTINATIONS:
        if PLACEHOLDER_MARK in url:
            errs.append(t("err_placeholder", name=name))
        verr = validate_webhook_url(name, url)
        if verr:
            errs.append(verr)
    return errs

def fatal_config(errs) -> None:
    """Print configuration errors and exit.  Exit code 2 is special for the
    systemd unit: RestartPreventExitStatus=2 stops the Restart=always loop,
    so an unconfigured service reports the problem to the journal once and
    stays stopped until an operator fixes the configuration."""
    for e in errs:
        print(f"FATAL: {e}", file=sys.stderr)
    print(f"FATAL: {t('fatal_not_configured', file=_ENV_FILE, path=SCRIPT_PATH)}",
          file=sys.stderr)
    sys.exit(2)

# The PHP version directory this installed copy lives in (/etc/php-guard/
# <ver>/ when installed by install-notifier.sh), used for the service-name
# hints printed by --check / --test; "<version>" for a non-installed copy.
_DIR_VER = os.path.basename(SCRIPT_DIR)
PHP_MM = _DIR_VER if re.fullmatch(r"\d+\.\d+", _DIR_VER) else "<version>"
SERVICE_NAME = f"php{PHP_MM}-guard-webhook-notifier"

@dataclass
class Event:
    ts: str; pid: str; rid: str; ip: str; host: str; uri: str
    method: str; ua: str; func: str; args: str; file: str; line: str
    action: str; rule: str = ""; backtrace: str = ""
    referer: str = ""; request_vars: str = ""   # trailing tab fields (optional)

def _or_dash(v) -> str:
    """JSON lines carry null for absent request fields; the text format
    uses '-'.  Normalise both to '-'."""
    return "-" if v is None else str(v)

def _or_empty(v) -> str:
    return "" if v is None else str(v)

def parse_json_line(obj: dict):
    """Build an Event from a guard.log_format=json line (same fields as
    the text format, typed; null for absent request fields)."""
    try:
        return Event(
            ts=_or_empty(obj.get("ts")),
            pid=_or_empty(obj.get("pid")),
            rid=_or_empty(obj.get("request_id")),
            ip=_or_dash(obj.get("ip")),
            host=_or_dash(obj.get("host")),
            uri=_or_dash(obj.get("uri")),
            method=_or_dash(obj.get("method")),
            ua=_or_dash(obj.get("user_agent")),
            func=_or_empty(obj.get("func")),
            args=_or_empty(obj.get("args")),
            file=_or_empty(obj.get("file")),
            line=_or_empty(obj.get("line")),
            action=_or_empty(obj.get("action")),
            rule=_or_empty(obj.get("rule")),
            backtrace=_or_empty(obj.get("backtrace")),
            referer=_or_empty(obj.get("referer")),
            request_vars=_or_empty(obj.get("request_vars")),
        )
    except Exception:
        return None

def parse_line(line: str):
    line = line.rstrip("\r\n")
    if not line:
        return None
    # guard.log_format=json writes one JSON object per line ("{...}").
    if line.startswith("{"):
        try:
            obj = json.loads(line)
        except Exception:
            return None
        return parse_json_line(obj) if isinstance(obj, dict) else None
    if not line.startswith("["):
        return None
    parts = line.split(" | ")
    if len(parts) != 12:
        return None
    try:
        ts = parts[0][1:-1]
        pid, rid = parts[1], parts[2]
        ip, host, uri, meth, ua, func, args = parts[3:10]
        fl = parts[10]
        f, ln = fl.rsplit(":", 1) if ":" in fl else (fl, "?")
        ar = parts[11].split("\t")
        action = ar[0] if len(ar) > 0 else ""
        rule   = ar[1] if len(ar) > 1 else ""
        bt     = ar[2] if len(ar) > 2 else ""
        # Trailing tab fields added by later guard versions: the
        # request-variable capture (BLOCK lines), then the referer.
        # Older log lines (3 fields) parse unchanged.
        rvars   = ar[3] if len(ar) > 3 and ar[3] else ""
        referer = ar[4] if len(ar) > 4 and ar[4] else ""
        return Event(ts, pid, rid, ip, host, uri, meth, ua,
                     func, args, f, ln, action, rule, bt,
                     referer, rvars)
    except Exception:
        return None

_ORDER = {"LOG": 0, "ALLOW": 1, "BLOCK": 2}
def passes_min(e: Event) -> bool:
    return _ORDER.get(e.action, 0) >= _ORDER.get(MIN_ACTION, 2)

def hit_of(e: Event) -> str:
    """Why did this call pass or get blocked?  Classified from the rule
    field guard writes on every log line: '(whitelist)' — matched
    whitelist.conf; any other non-empty rule text — matched a rules.conf
    rule or a blocking policy ('(block_all)', '(no_rules)',
    '(include_indicator:…)'); empty — nothing matched.  In mode=log the
    extension classifies log-only calls the same way, so LOG lines carry
    the same information as BLOCK/ALLOW lines."""
    if e.action == "BLOCK":
        return "blacklist"
    if e.rule == "(whitelist)":
        return "whitelist"
    if e.rule:
        return "blacklist"
    return "none"

def route(e: Event):
    """Destinations for one event as a list of (provider, url) tuples, or
    None when nothing is configured for its channel.  An event goes to
    EVERY configured destination of its channel; the per-channel function
    and hit filters narrow the channel as a whole (never silence it)."""
    dests = []
    for prov, ch, _name, url in DESTINATIONS:
        if ch != e.action:
            continue
        if e.action == "BLOCK":
            if BLOCK_FUNCS and e.func.lower() not in BLOCK_FUNCS:
                continue
        elif e.action == "ALLOW":
            if ALLOW_FUNCS and e.func not in ALLOW_FUNCS:
                continue
        elif e.action == "LOG":
            if LOG_FUNCS and e.func.lower() not in LOG_FUNCS:
                continue
            if LOG_HITS and hit_of(e) not in LOG_HITS:
                continue
        dests.append((prov, url))
    return dests or None

def truncate(s: str, n: int) -> str:
    if len(s.encode("utf-8")) <= n:
        return s
    return s.encode("utf-8")[:n].decode("utf-8", errors="ignore") + "\n…(truncated)"

_MD_SPECIALS = str.maketrans({
    "`": "'", "*": "\\*", "_": "\\_", "[": "\\[",
    "]": "\\]", "(": "\\(", ")": "\\)",
})

def md_escape(s: str) -> str:
    return s.translate(_MD_SPECIALS) if s else ""

# ---------------------------------------------------------------------------
# Source identification — where did the events in this notice come from?
#
# guard.c logs REMOTE_ADDR / HTTP_HOST from $_SERVER; when PHP runs from the
# command line both are absent and the log line carries "-", so a
# CLI-originated event used to carry no origin information at all.  The
# source label is resolved by checking candidates in this order (first
# non-empty wins):
#
#   1. NOTIFIER_SOURCE_LABEL  hardcoded override in the notifier config;
#                             when defined it wins over every probe below
#   2. source server name     socket.gethostname() of the machine running
#                             the notifier (the log tailer runs on the
#                             source server, so this names the origin box)
#   3. main server DNS        socket.getfqdn() when the machine has a FQDN
#   4. server defined host    HTTP_HOST as logged for the event
#   5. server defined ip      REMOTE_ADDR as logged for the event
#   6. literal "unknown"      never expected; keeps messages well-formed
#
# Whatever reaches the markdown message is md_escape()d by the caller:
# HTTP_HOST is client-controlled, and the label itself may contain
# markdown metacharacters.
# ---------------------------------------------------------------------------
def _machine_names():
    name = fqdn = ""
    try:
        name = (socket.gethostname() or "").strip()
    except Exception:
        pass
    try:
        fqdn = (socket.getfqdn() or "").strip()
    except Exception:
        pass
    return name, fqdn

_HOSTNAME, _FQDN = _machine_names()

def resolve_source(e=None) -> str:
    if SOURCE_LABEL:
        return SOURCE_LABEL
    if _HOSTNAME:
        return _HOSTNAME
    if _FQDN:
        return _FQDN
    if e is not None:
        if e.host and e.host != "-":
            return e.host
        if e.ip and e.ip != "-":
            return e.ip
    return "unknown"

def format_batch(events):
    src = md_escape(resolve_source(events[0][0] if events else None)) or "unknown"
    lines = [t("notice_header", n=sum(c for _, c in events), src=src,
               ver=md_escape(NOTIFIER_VERSION))]
    for e, cnt in events:
        icon = {"BLOCK": "🛑", "ALLOW": "✅", "LOG": "📝"}.get(e.action, "•")
        # every field interpolated into the message must be
        # md_escape()d.  func/ip/method/file/line come from the log and
        # REMOTE_ADDR/REQUEST_METHOD/headers are client-influenced; a raw
        # backtick or bracket lets an attacker close the code span and
        # inject markdown into the admin's chat client.
        lines.append(f"\n{icon} **{e.action}** `{md_escape(e.func)}` from `{md_escape(e.ip)}` × {cnt}")
        lines.append(f"> `{md_escape(e.method)} {md_escape(safe_uri(e.uri))}`")

        if (not EXFIL_GUARD) or INCLUDE_ARGS:
            arg = redact_secrets(e.args) if EXFIL_GUARD else e.args
            lines.append(f"> {t('args_label')} `{md_escape(truncate(arg, ARG_MAX))}`")

        if md_escape(e.rule):
            lines.append(f"> {t('rule_label')} `{md_escape(e.rule)[:140]}`")

        if (not EXFIL_GUARD) or INCLUDE_BACKTRACE:
            bt = redact_secrets(e.backtrace) if EXFIL_GUARD else e.backtrace
            lines.append(f"> {t('bt_label')} `{md_escape(truncate(bt, BT_MAX))}`")
        lines.append(f"> {t('at_label')} `{md_escape(e.file)}:{md_escape(e.line)}` | pid={md_escape(e.pid)} rid={md_escape(e.rid)}")
    return "\n".join(lines)

# ---------------------------------------------------------------------------
# Provider payloads.  One builder + one per-provider content limit
# (characters/bytes the API accepts) + one success predicate per
# provider; adding a webhook provider means adding an entry here — the
# daemon, the routing, the filters, --check and --test are generic.
# ---------------------------------------------------------------------------
PROVIDER_SPECS = {
    # name:      payload builder,                  content limit (bytes)
    "wecom":    (lambda c: {"msgtype": "markdown",
                            "markdown": {"content": c}}, MAX_CONTENT),
    "slack":    (lambda c: {"text": c}, 3000),
    "discord":  (lambda c: {"content": c}, 2000),
    "webhook":  (lambda c: {"text": c}, MAX_CONTENT),
}

def provider_content_limit(prov: str) -> int:
    """Per-provider message size cap (the tighter of the provider API
    limit and the operator's MAX_CONTENT)."""
    return min(PROVIDER_SPECS[prov][1], MAX_CONTENT)

def build_payload(prov: str, content: str) -> bytes:
    payload = PROVIDER_SPECS[prov][0](content)
    return json.dumps(payload).encode()

def send_webhook(prov: str, url: str, content: str) -> bool:
    """Send one formatted message to one provider webhook.  WeCom reports
    errors in a 200-response body (errcode/errmsg, 45009 = rate limit);
    Slack/Discord/generic webhooks use HTTP status codes (429 = rate
    limit, with a Retry-After header)."""
    payload = build_payload(prov, content)
    req = urllib.request.Request(
        url, data=payload,
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read().decode("utf-8", errors="replace")
            r.close()
        if prov == "wecom":
            try:
                data = json.loads(body)
            except Exception:
                data = {}
            errcode = data.get("errcode")
            if errcode != 0:
                print(f"[{prov}] errcode={errcode} "
                      f"errmsg={data.get('errmsg')}", file=sys.stderr)
                if errcode == 45009:
                    print(t("wecom_rate"), file=sys.stderr)
                    time.sleep(60)
                return False
            return True
        # Slack/Discord/generic: 2xx means accepted.
        return True
    except urllib.error.HTTPError as ex:
        detail = ex.read()[:200]
        print(f"[{prov}] HTTP {ex.code}: {detail!r}", file=sys.stderr)
        if ex.code == 429:
            # Rate limited.  Slack sends Retry-After in seconds, Discord
            # in milliseconds; values above 1000 are treated as
            # milliseconds.  The wait is capped at 60 s so a hostile or
            # broken header cannot stall the daemon.
            try:
                val = float(re.sub(r"[^0-9.]", "",
                                   ex.headers.get("Retry-After") or "60"))
                if val > 1000:
                    val /= 1000.0
                wait = min(max(val, 1.0), 60.0)
            except Exception:
                wait = 60.0
            print(f"[{prov}] rate limited — sleeping {wait:.0f}s",
                  file=sys.stderr)
            time.sleep(wait)
        return False
    except Exception as ex:
        print(f"[{prov}] {ex}", file=sys.stderr)
        return False

# Backwards-compatible alias (the WeCom send was the only sender before
# providers existed).
def send_wecom(url: str, content: str) -> bool:
    return send_webhook("wecom", url, content)

# ---------------------------------------------------------------------------
# Log file expansion — PHPGUARD_LOG is a comma-separated list of paths; each
# entry may contain shell wildcards (* ? [seq]).  Literal entries are kept
# even when the file does not exist yet (tail -F waits for it to appear);
# wildcard entries expand to the files that exist right now.  The reader
# below re-expands the spec periodically, so logs created later — e.g. a CLI
# user's guard log — are picked up without a restart.
# ---------------------------------------------------------------------------
_GLOB_CHARS = ("*", "?", "[")

def expand_log_spec(spec: str = None) -> list:
    """Expand the PHPGUARD_LOG spec into a sorted, de-duplicated list of
    concrete log paths (possibly empty when a wildcard matches nothing)."""
    spec = LOG_SPEC if spec is None else spec
    found = set()
    for entry in (e.strip() for e in (spec or "").split(",") if e.strip()):
        if any(c in entry for c in _GLOB_CHARS):
            found.update(glob.glob(entry))
        else:
            found.add(entry)
    return sorted(found)

def tail_file(path: str, q: queue.Queue, stop: threading.Event,
              remove: threading.Event, procbox: dict):
    """Follow one log file (tail -F) and feed its lines into the shared
    queue.  Exits when stop or remove is set; restarts tail with a 1 s
    backoff after a failure (tail -F itself waits for missing files).
    procbox holds the current tail process so the supervisor can kill it
    promptly when this file is no longer wanted."""
    drop_count = 0
    last_drop_log = 0.0
    while not stop.is_set() and not remove.is_set():
        proc = subprocess.Popen(
            ["tail", "-F", "-n", "0", path],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, bufsize=1)
        procbox["proc"] = proc
        try:
            for line in proc.stdout:
                if stop.is_set() or remove.is_set(): break
                try:
                    q.put_nowait(line)
                except queue.Full:
                    drop_count += 1
                    now = time.time()
                    if now - last_drop_log >= 10.0:  # rate-limit the warning
                        print(t("queue_full", n=drop_count, path=path),
                              file=sys.stderr)
                        last_drop_log = now
        finally:
            proc.terminate()
            try: proc.wait(timeout=2)
            except Exception: proc.kill()
        if not stop.is_set() and not remove.is_set():
            time.sleep(1)

# How often the reader re-expands the PHPGUARD_LOG spec (picks up new files
# matched by wildcard entries; also prunes files that stopped matching).
# SIGUSR1 triggers the same re-scan immediately — logrotate can send it
# (systemctl reload / kill -USR1) instead of waiting up to LOG_RESCAN_SECONDS
# for a newly created file to be picked up.  Healthy tails are never
# restarted: `tail -F` already follows rename/create rotation by name, so a
# re-scan loses no events.
LOG_RESCAN_SECONDS = 30.0

rescan = threading.Event()   # set by SIGUSR1 / --rescan: re-expand now

def request_rescan(*_):
    rescan.set()

def reader(q: queue.Queue, stop: threading.Event):
    """Supervisor: keeps one tail thread per log file in the expanded
    PHPGUARD_LOG spec and re-expands it every LOG_RESCAN_SECONDS (or
    immediately on SIGUSR1)."""
    active: dict = {}  # path -> (thread, remove-event, procbox)
    while not stop.is_set():
        wanted = set(expand_log_spec())
        for path in sorted(wanted):
            if path not in active:
                remove = threading.Event()
                procbox: dict = {}
                t_thread = threading.Thread(target=tail_file,
                                            args=(path, q, stop, remove, procbox),
                                            daemon=True)
                t_thread.start()
                active[path] = (t_thread, remove, procbox)
        # Prune files that stopped matching (wildcard entries only; literal
        # paths always stay in the expansion).
        for path in [p for p in active if p not in wanted]:
            t_thread, remove, procbox = active.pop(path)
            remove.set()
            proc = procbox.get("proc")
            if proc is not None:
                proc.terminate()   # unblock readline; the thread exits
        # Sleep until the periodic tick or a SIGUSR1-triggered re-scan.
        rescan.wait(LOG_RESCAN_SECONDS)
        rescan.clear()

def dedup_key(e: Event):
    return (e.func, e.ip, md_escape(e.rule), e.action)

def main():
    errs = config_errors()
    if errs:
        fatal_config(errs)

    # One line the journal keeps forever: which php-guard build produced
    # the notices this daemon forwards.
    print(f"[notifier] php-guard {NOTIFIER_VERSION}", file=sys.stderr)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT,  lambda *_: stop.set())
    # Log-rotation signal: re-expand the PHPGUARD_LOG spec right away
    # (picks up newly created wildcard files, prunes removed ones).
    # Tails themselves keep running — `tail -F` follows rotation by name.
    signal.signal(signal.SIGUSR1, request_rescan)

    q: queue.Queue = queue.Queue(maxsize=10000)
    threading.Thread(target=reader, args=(q, stop), daemon=True).start()

    batch = {}
    last_sent = {}
    last_flush = time.time()
    min_interval = 60.0 / max(RATE_LIMIT, 1)

    while not stop.is_set():
        now = time.time()
        if batch and (len(batch) >= BATCH_MAX or
                      now - last_flush >= BATCH_WINDOW):
            items = list(batch.values())
            batch.clear()
            by_dest = {}
            for e, cnt in items:
                for prov, url in (route(e) or []):
                    by_dest.setdefault((prov, url), []).append((e, cnt))
            # Prune stale dedup entries so the map cannot grow without bound.
            now = time.time()
            stale = [k for k, ts in last_sent.items() if now - ts >= DEDUP_WINDOW]
            for k in stale:
                del last_sent[k]
            for (prov, url), group in by_dest.items():
                content = truncate(format_batch(group),
                                   provider_content_limit(prov))
                if send_webhook(prov, url, content):
                    for e, _ in group:
                        last_sent[dedup_key(e)] = time.time()
                    time.sleep(min_interval)
            last_flush = time.time()
            continue

        try:
            line = q.get(timeout=0.5)
        except queue.Empty:
            continue
        e = parse_line(line)
        if not e or not passes_min(e) or not route(e):
            continue
        key = dedup_key(e)
        if key in last_sent and now - last_sent[key] < DEDUP_WINDOW:
            if key in batch:
                batch[key][1] += 1
            continue
        if key in batch:
            batch[key][1] += 1
        else:
            batch[key] = [e, 1]

def run_check() -> int:
    """--check: offline configuration report (no network, nothing sent).
    Exit 0 = ready to run, 1 = not configured / invalid.  This is also the
    pre-enable check for the operator: run it after editing notifier.env."""
    print(t("check_title"))
    print(f"  version       : {NOTIFIER_VERSION} (php-guard)")
    if os.path.isfile(_ENV_FILE):
        print(t("cfg_line_found", file=_ENV_FILE, n=_ENV_KEYS_LOADED))
    else:
        print(t("cfg_line_missing", file=_ENV_FILE))
    for prov, ch, name, url in DESTINATIONS:
        if PLACEHOLDER_MARK in url:
            print(f"  {name}: {t('placeholder_set')}")
        else:
            host = urlsplit(url).hostname or "?"
            print(f"  {name}: {t('configured_at', host=host)}")
    if not any(ch == "BLOCK" for _, ch, _, _ in DESTINATIONS):
        print(f"  (BLOCK channel): {t('not_set')} {t('required')} — "
              "WECOM_URL_BLOCK / SLACK_URL_BLOCK / DISCORD_URL_BLOCK / "
              "WEBHOOK_URL_BLOCK")
    print(f"  PHPGUARD_LOG  : {LOG_SPEC}")
    log_paths = expand_log_spec()
    if log_paths:
        for p in log_paths:
            note = ("" if os.path.isfile(p) else f" {t('log_missing')}")
            print(f"    {t('tailing')} {p}{note}")
    else:
        print(f"    {t('no_match', n=int(LOG_RESCAN_SECONDS))}")
    for name, raw, allowed, eff in (
        ("LOG_FUNC_FILTER",   os.environ.get("LOG_FUNC_FILTER", ""),  GUARD_HOOKED_FUNCS, LOG_FUNCS),
        ("BLOCK_FUNC_FILTER", os.environ.get("BLOCK_FUNC_FILTER", ""), GUARD_HOOKED_FUNCS, BLOCK_FUNCS),
        ("LOG_HIT_FILTER",    os.environ.get("LOG_HIT_FILTER", ""),    LOG_HIT_VALUES,     LOG_HITS),
    ):
        ignored = ignored_filter_entries(raw, allowed)
        eff_s = ", ".join(sorted(eff)) if eff else "(all — unfiltered)"
        line = f"  {name:<17}: {eff_s}"
        if ignored:
            line += f"   [ignored: {', '.join(ignored)}]"
        print(line)
    errs = config_errors()
    if errs:
        print(f"\n{t('not_ready')}")
        for e in errs:
            print(f"    {e}")
        print(f"\n{t('edit_rerun')}")
        print(f"  python3 {SCRIPT_PATH} --check")
        print(t("no_loop_note", unit=SERVICE_NAME))
        return 1
    print(f"\n{t('ok_next')}")
    print(f"  {t('next_test', cmd=f'python3 {SCRIPT_PATH} --test')}")
    print(f"  {t('next_enable', cmd=f'systemctl enable --now {SERVICE_NAME}')}")
    return 0

def run_test() -> int:
    """--test: send one test message to every configured webhook URL (all
    providers) so the operator can verify the configured URLs work before
    enabling the service.  Exit 0 only when every configured URL accepted
    the message.  Refuses to send (exit 1, no traffic) while the
    configuration is invalid."""
    errs = config_errors()
    if errs:
        for e in errs:
            print(t("test_cfg_problem", e=e), file=sys.stderr)
        print(t("test_fix_first", path=SCRIPT_PATH), file=sys.stderr)
        return 1
    targets = DESTINATIONS      # (provider, channel, env_name, url)
    src = md_escape(resolve_source())
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    print(t("test_sending", n=len(targets), file=_ENV_FILE))
    all_ok = True
    for prov, ch, name, url in targets:
        host = urlsplit(url).hostname or "?"
        content = "\n".join([
            f"**phpguard {md_escape(NOTIFIER_VERSION)}** — {t('test_notice')} — {name}",
            f"> {t('version_label')}: `{md_escape(NOTIFIER_VERSION)}`",
            f"> {t('src_label')}: `{src}`",
            f"> {t('sent_label')}: `{stamp}`",
            f"> {t('config_label')}: `{md_escape(_ENV_FILE)}`",
            t("test_ok_line"),
        ])
        print(f"[test] {name} → https://{host}/… : ", end="", flush=True)
        ok = send_webhook(prov, url,
                          truncate(content, provider_content_limit(prov)))
        print("OK" if ok else t("test_failed"))
        all_ok = all_ok and ok
    if all_ok:
        print(t("test_all_ok"))
        print(f"  systemctl enable --now {SERVICE_NAME}")
        return 0
    print(t("test_failed_some"))
    return 1

if __name__ == "__main__":
    if _ARGS.mode == "check":
        sys.exit(run_check())
    if _ARGS.mode == "test":
        sys.exit(run_test())
    main()
