# audit-my-setup

A free Claude Code skill that checks your MCP server configs for 5 known risky patterns and gives a score. Made by the people behind [Depward](https://depward.com).

It reads, read-only:

| Tool | Files |
|---|---|
| Claude Code | `~/.claude.json` (including per-project servers), `~/.claude/settings.json`, and in the current project `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json` |
| Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json` |
| VS Code | `~/Library/Application Support/Code/User/mcp.json`, `.vscode/mcp.json` |
| Codex | `~/.codex/config.toml`, `.codex/config.toml` |
| Antigravity | `~/.gemini/config/mcp_config.json`, `.agents/mcp_config.json` |

## The 5 checks

| Id | Finds | Score penalty |
|---|---|---|
| `plaintext-secret` | A literal value under a secret-looking key (`*_KEY`, `*TOKEN*`, `Authorization`...) in `env`, `headers` or args, or a known token prefix (`sk-`, `ghp_`, `xoxb-`, `AKIA`...) anywhere in a server | 25 |
| `curl-pipe-shell` | A Claude Code hook that pipes `curl`/`wget` into a shell | 25 |
| `permission-bypass` | Claude Code `defaultMode: bypassPermissions`; Codex `approval_policy = "never"` or `sandbox_mode = "danger-full-access"` | 20 |
| `unpinned-launcher` | `npx`/`uvx` running a package with no version | 10 |
| `remote-server` | An HTTP/SSE server: prompts and data go over the network | 5 |

The score starts at 100 and loses the penalty for each finding.

## What it never does

- Prints only tool names, server names, check ids and the score. **Never a config value.** A server name that looks like a token is printed as `<redacted>`, and names are cut to plain characters.
- Never writes a file, uses the network, or runs or connects to an MCP server.
- Uses only the Python 3 standard library. On Python older than 3.11 it uses a small built-in TOML reader for Codex.

## Install

```
git clone https://github.com/depward/audit-my-setup ~/.claude/skills/audit-my-setup
```

Then ask Claude Code: "audit my setup". Or run it yourself, without Claude Code:

```
python3 ~/.claude/skills/audit-my-setup/audit.py
```

To update: `git -C ~/.claude/skills/audit-my-setup pull`. To remove: delete that folder.

It's one short Python file (`audit.py`): read it before you run it.

## Test

```
python3 -m unittest -v test_audit
```

The tests build temp home folders full of fake secrets (each contains `FAKE`) and fail if any of them appear in the output.

## License

© Relyweb Technologies Private Limited. Free to use, change for yourself, and share unchanged; see [LICENSE](LICENSE).

Found a false positive or a pattern it should catch? Open an issue.
