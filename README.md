# agent-no-leak

A small skill and zero-dependency scanner for coding agents (Claude Code, Cursor, Antigravity, Codex, etc.) to catch API keys, `.env` credentials, private keys, and optional PII before they end up in prompts, tool outputs, or commits.

I kept almost pasting `.env` snippets and curl headers into agent sessions, and prompt-only rules aren't reliable on their own. This pairs a short `SKILL.md` with a plain Python 3 scanner so both the agent and your git/agent hooks can check text deterministically.

## What It Catches

- **Provider tokens**: OpenAI, Anthropic, AWS (`AKIA...` + secret key assignments), GitHub (`ghp_`, `github_pat_`), Google/Firebase (`AIza...`), Stripe live keys, Slack tokens & webhooks, Hugging Face, Groq, SendGrid.
- **Generic credentials**: Private key blocks (`BEGIN ... PRIVATE KEY`), database URLs with passwords, JWTs, `Bearer` headers, and hardcoded secret variable assignments.
- **High-entropy fallback**: Flags unassigned-prefix high-entropy values assigned to secret-like keys (skips UUIDs, SHA hashes, URLs, and common placeholders).
- **Optional PII (`--pii`)**: Email addresses, credit card numbers (Luhn-checked), US SSNs, Turkish National IDs (checksum-validated), and international phone numbers.

## Install as an Agent Skill

Clone the repo into your agent's skills directory (or symlink it):

```bash
# Example: Claude Code / Codex / Antigravity user skills directory
git clone https://github.com/sayborok/agent-no-leak.git ~/.claude/skills/agent-no-leak
```

For workspace-local use, drop the folder under `.cursor/skills/agent-no-leak` or `.agents/skills/agent-no-leak` depending on your tool.

## CLI Usage

Requires Python 3.9+ (stdlib only, no `pip install`).

```bash
# Scan a directory or file
python3 scripts/scan.py .

# Scan staged git changes
python3 scripts/scan.py --staged

# Scan a prompt or command from stdin
echo "curl -H 'Authorization: Bearer <token>' https://api.example.com" | python3 scripts/scan.py --stdin

# Include PII detection
python3 scripts/scan.py --pii logs/debug.txt

# Redact secrets in-place to stdout
python3 scripts/scan.py --redact --pii logs/debug.txt > logs/debug.clean.txt

# Partial redaction (keeps first 4 and last 2 chars)
python3 scripts/scan.py --redact --redact-style partial .env

# JSON output for scripts or hooks
python3 scripts/scan.py --staged --json
```

Exit codes: `0` = clean, `1` = findings detected, `2` = error (or findings in `--hook` mode).

## Hook Setup

### Git `pre-commit`

```bash
cp hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

If the scanner lives outside the repo, export `AGENT_NO_LEAK_SCANNER=/path/to/agent-no-leak/scripts/scan.py`.

### Agent Hooks (Claude Code / compatible)

See `hooks/claude-hook.json` for a minimal `UserPromptSubmit` / `PreToolUse` configuration that pipes input through `scan.py --stdin --hook` (writes findings to `stderr` and exits `2` to block).

## Customization & Ignoring False Positives

- Edit `rules/patterns.json` (or pass `--rules /path/to/custom.json`) to add internal token prefixes or extra allowlist substrings.
- Add `# no-leak:ignore` (or `// no-leak:ignore`) to any line you want the scanner to skip.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Limitations

- Prompt rules (`SKILL.md`) are best-effort; if you want hard enforcement, wire `scripts/scan.py` into a `pre-commit` or agent hook.
- Short or low-entropy passwords (e.g. `password = "admin123"`) are intentionally not flagged by the entropy check to keep noise low.
- Does not inspect binary files, PDFs, or screenshots/images.
- If a live key is already sent to a remote API or pushed to git, rotate it immediately—redacting locally does not undo exposure.

## License

MIT
