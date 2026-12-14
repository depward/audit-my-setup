#!/usr/bin/env python3
"""Read-only audit of AI coding-tool MCP configs.

Prints only tool names, server names, check ids and a score. Never prints a config value.
Python 3 standard library only.
"""
import argparse
import json
import os
import re
import sys

URL = "https://depward.com"

# The same token prefixes the Depward app uses.
TOKEN_PREFIXES = (
    "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-", "xoxa-", "xoxs-",
    "AKIA", "ASIA", "glpat-", "AIza", "npm_", "pypi-", "hf_", "shpat_", "sk_live_", "rk_live_", "SG.",
    "dop_v1_", "lin_api_", "pplx-", "gsk_", "xai-",
)
# A prefix counts after any non-alphanumeric boundary (so "svc_ghp_..." matches), then 8+ token chars.
TOKEN_RE = re.compile(r"(?:^|[^A-Za-z0-9])(?:" + "|".join(map(re.escape, TOKEN_PREFIXES)) + r")[^\s=:,;\"'&?/@]{8,}")
SECRET_WORDS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTHORIZATION", "BEARER", "CREDENTIAL")
NOT_SECRET_VALUES = {"", "true", "false", "yes", "no", "on", "off", "null", "none"}
PLACEHOLDER = re.compile(r"\$\{[^}]+\}|\{env:[^}]+\}|^\$[A-Za-z_]\w*$")
CURL_SH = re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b")

CHECKS = {  # id: (score penalty, what it means)
    "plaintext-secret": (25, "a secret is stored in plain text in the config"),
    "curl-pipe-shell": (25, "a hook downloads a script and pipes it into a shell"),
    "permission-bypass": (20, "permission prompts are turned off"),
    "unpinned-launcher": (10, "npx/uvx runs a package without a pinned version"),
    "remote-server": (5, "the server is remote: your prompts and data go over the network"),
}

# (tool, path relative to home or project, format, where servers live)
HOME_FILES = [
    ("Claude Code", ".claude.json", "json", "claude"),
    ("Claude Code", ".claude/settings.json", "json", "settings"),
    ("Cursor", ".cursor/mcp.json", "json", "mcpServers"),
    ("VS Code", "Library/Application Support/Code/User/mcp.json", "jsonc", "servers"),
    ("Codex", ".codex/config.toml", "toml", "codex"),
    ("Antigravity", ".gemini/config/mcp_config.json", "json", "mcpServers"),
]
PROJECT_FILES = [
    ("Claude Code", ".mcp.json", "json", "mcpServers"),
    ("Claude Code", ".claude/settings.json", "json", "settings"),
    ("Claude Code", ".claude/settings.local.json", "json", "settings"),
    ("Cursor", ".cursor/mcp.json", "json", "mcpServers"),
    ("VS Code", ".vscode/mcp.json", "jsonc", "servers"),
    ("Codex", ".codex/config.toml", "toml", "codex"),
    ("Antigravity", ".agents/mcp_config.json", "json", "mcpServers"),
]


# ---------- parsing ----------

def strip_jsonc(text):
    """Removes // and /* */ comments and trailing commas outside strings."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1]); i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True; out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        elif c in "}]":
            j = len(out) - 1
            while j >= 0 and out[j].isspace():
                j -= 1
            if j >= 0 and out[j] == ",":
                del out[j]
            out.append(c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


def toml_value(raw):
    raw = raw.strip()
    if raw.startswith("'") and raw.endswith("'"):
        return raw[1:-1]
    if raw.startswith("{"):
        return {k: toml_value(v) for k, v in re.findall(r"([\w.\"-]+)\s*=\s*(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^,}]+)", raw)}
    if raw.startswith("["):
        return [toml_value(v) for v in re.findall(r"\"(?:[^\"\\]|\\.)*\"|'[^']*'", raw)]
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def parse_toml(text):
    try:
        import tomllib  # Python 3.11+
        return tomllib.loads(text)
    except ImportError:
        pass
    # ponytail: fallback for Python < 3.11 handles tables, strings, arrays on one line and inline tables;
    # multi-line arrays and strings are skipped. Fine for MCP server blocks.
    data = {}
    table = data
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^\[([^\[\]]+)\]$", line)
        if m:
            table = data
            for part in re.findall(r"\"[^\"]*\"|'[^']*'|[^.\s]+", m.group(1)):
                table = table.setdefault(part.strip("\"'"), {})
            continue
        m = re.match(r"^([\w\"'.-]+)\s*=\s*(.+)$", line)
        if m:
            table[m.group(1).strip("\"'")] = toml_value(m.group(2))
    return data


MAX_BYTES = 5_000_000  # real configs are kilobytes; skip anything huge


def load(path, fmt):
    if os.path.getsize(path) > MAX_BYTES:
        raise ValueError("too large")
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        text = f.read()
    if fmt == "toml":
        return parse_toml(text)
    return json.loads(strip_jsonc(text) if fmt == "jsonc" else text)


# ---------- checks ----------

def safe_name(name):
    """Server names are printed, so a name that looks like a token is redacted. Names come from files anyone
    can commit, so only a plain character set is kept: the output can't carry instructions in disguise."""
    name = str(name)
    if has_token(name):  # before truncating, so a cut can't leave a short tail of a token
        return "<redacted>"
    name = re.sub(r"[^A-Za-z0-9_.@/ -]", "?", name)[:40]
    return name if name.strip() else "<redacted>"


def has_token(text):
    return bool(TOKEN_RE.search(text))


def secret_name(name):
    upper = re.sub(r"[^A-Z0-9_]", "_", str(name).upper())
    if upper.endswith(("FILE", "PATH", "DIR")):
        return False
    return any(w in upper for w in SECRET_WORDS)


def literal_secret(value):
    value = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(), flags=re.I)
    if value.lower() in NOT_SECRET_VALUES or value.isdigit() or value.startswith("-") or "://" in value:
        return False
    return not PLACEHOLDER.search(value)


def strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from strings(v)


def plaintext_secret(server):
    for key in ("env", "headers", "http_headers", "env_http_headers"):
        block = server.get(key)
        if isinstance(block, dict):
            for k, v in block.items():
                if isinstance(v, str) and secret_name(k) and literal_secret(v):
                    return True
    args = [a for a in server.get("args", []) if isinstance(a, str)] if isinstance(server.get("args"), list) else []
    for prev, arg in zip([""] + args, args):
        if prev.startswith("-") and secret_name(prev) and literal_secret(arg):
            return True
        m = re.match(r"^-{0,2}([A-Za-z_][\w.-]*)=(.+)$", arg)
        if m and secret_name(m.group(1)) and literal_secret(m.group(2)):
            return True
    return any(has_token(s) for s in strings(server))


def unpinned_launcher(server):
    command = server.get("command")
    if not isinstance(command, str):
        return False
    args = server.get("args") if isinstance(server.get("args"), list) else []
    parts = command.split() + [a for a in args if isinstance(a, str)]
    if not parts:
        return False
    tool = os.path.basename(parts[0])
    rest = parts[1:]
    if tool == "npx":
        pkgs = [a for a in rest if not a.startswith("-")]
        for flag, val in zip(rest, rest[1:]):  # npx -p <pkg> / --package <pkg>
            if flag in ("-p", "--package"):
                pkgs.insert(0, val)
        return bool(pkgs) and "@" not in pkgs[0][1:]
    if tool in ("uvx", "uv"):
        if tool == "uv":
            if rest[:2] != ["tool", "run"]:
                return False
            rest = rest[2:]
        for flag, val in zip(rest, rest[1:]):
            if flag == "--from":
                return not re.search(r"==|@", val)
        pkgs = [a for a in rest if not a.startswith("-")]
        return bool(pkgs) and not re.search(r"==|@", pkgs[0])
    return False


def remote_server(server):
    kind = str(server.get("type", server.get("transport", ""))).lower()
    if kind in ("http", "sse", "streamable-http", "streamablehttp"):
        return True
    return any(isinstance(server.get(k), str) and re.match(r"^https?://", server[k], re.I)
               for k in ("url", "serverUrl", "httpUrl"))


def server_checks(server):
    if not isinstance(server, dict):
        return []
    return [cid for cid, fn in (("plaintext-secret", plaintext_secret),
                                ("unpinned-launcher", unpinned_launcher),
                                ("remote-server", remote_server)) if fn(server)]


def claude_settings_checks(data):
    found = []
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    if perms.get("defaultMode") == "bypassPermissions" or data.get("skipDangerousModePermissionPrompt") is True:
        found.append(("settings", "permission-bypass"))
    hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
    for event, entries in hooks.items():
        if any(CURL_SH.search(s) for s in strings(entries)):
            found.append(("hook " + safe_name(event), "curl-pipe-shell"))
    return found


def servers_in(data, where):
    """Yields (name, server dict) pairs for a parsed file."""
    if not isinstance(data, dict):
        return
    if where == "claude":
        blocks = [data.get("mcpServers")]
        projects = data.get("projects")
        if isinstance(projects, dict):
            blocks += [p.get("mcpServers") for p in projects.values() if isinstance(p, dict)]
    elif where == "codex":
        blocks = [data.get("mcp_servers")]
    elif where == "settings":
        blocks = []
    else:
        blocks = [data.get(where)]
    for block in blocks:
        if isinstance(block, dict):
            yield from block.items()


def file_findings(data, where):
    found = []
    for name, server in servers_in(data, where):
        found += [(safe_name(name), cid) for cid in server_checks(server)]
    if where == "settings" and isinstance(data, dict):
        found += claude_settings_checks(data)
    if where == "codex" and isinstance(data, dict):
        if data.get("approval_policy") == "never" or data.get("sandbox_mode") == "danger-full-access":
            found.append(("settings", "permission-bypass"))
    return found


def audit(home, project=None):
    """Returns (files read, servers seen, findings as (tool, name, check id), unreadable files)."""
    targets = [(t, os.path.join(home, p), f, w) for t, p, f, w in HOME_FILES]
    if project:
        targets += [(t, os.path.join(project, p), f, w) for t, p, f, w in PROJECT_FILES]
    files, servers, findings, unreadable, seen = 0, 0, [], 0, set()
    for tool, path, fmt, where in targets:
        real = os.path.realpath(path)
        if real in seen or not os.path.isfile(real):
            continue
        seen.add(real)
        try:
            data = load(real, fmt)
        except Exception:  # never echo the exception: parser messages can quote file contents
            unreadable += 1
            continue
        files += 1
        servers += sum(1 for _ in servers_in(data, where))
        findings += [(tool, name, cid) for name, cid in file_findings(data, where)]
    return files, servers, sorted(set(findings)), unreadable


def score(findings):
    return max(0, 100 - sum(CHECKS[cid][0] for _, _, cid in findings))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only audit of MCP configs. Prints names and check ids only.")
    ap.add_argument("--home", default=os.path.expanduser("~"), help=argparse.SUPPRESS)
    ap.add_argument("--project", default=os.getcwd(), help="project folder to include (default: current folder)")
    args = ap.parse_args(argv)

    files, servers, findings, unreadable = audit(args.home, args.project)
    print("audit-my-setup: read %d config file(s), %d MCP server(s)." % (files, servers))
    if unreadable:
        print("%d file(s) could not be parsed and were skipped." % unreadable)
    if findings:
        print("\nFindings (tool | server or setting | check):")
        for tool, name, cid in findings:
            print("  %s | %s | %s" % (tool, name, cid))
        print("\nChecks:")
        for cid in sorted({c for _, _, c in findings}):
            print("  %s: %s" % (cid, CHECKS[cid][1]))
    else:
        print("\nNo findings from the 5 public checks.")
    print("\nScore: %d/100" % score(findings))
    print("\nThis checks 5 known risky patterns; it does not prove a setup is secure.")
    print("Full audit of skills, hooks, plugins and Homebrew, with a fix for each finding: " + URL)
    return 0


if __name__ == "__main__":
    sys.exit(main())
