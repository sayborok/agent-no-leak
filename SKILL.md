---
name: agent-no-leak
description: Prevent accidental leakage of API keys, credentials, .env secrets, and optional PII in prompts, tool calls, generated code, and git commits.
---

# agent-no-leak

Guardrails and a local scanner (`scripts/scan.py`) to keep secrets and sensitive data out of model outputs, shell commands, logs, and commits.

## Rules

1. **Never echo raw secrets.** If the user pastes an API key, token, password, or private key into the conversation, do not repeat the value in your reply, code blocks, or tool arguments. Refer to it by variable name or masked form (e.g. `sk-p...9a`) and briefly remind the user to rotate it if it is a live credential.
2. **Treat credential files as sensitive.** When reading `.env`, `.env.*` (other than `.env.example` / `.env.sample`), `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `credentials.json`, `.npmrc`, `.pypirc`, or `.netrc`:
   - Only report variable names or masked values, never raw contents.
   - Do not copy their contents into chat responses, docs, issues, or commit messages.
3. **Never hardcode secrets in generated code.** Always read credentials from environment variables (`os.environ`, `process.env`, etc.) and use clear placeholders like `YOUR_API_KEY` in examples.
4. **Scan before external actions or commits.** Before running `git commit`, posting to external tools/APIs, or sharing logs/snippets, run `scripts/scan.py` on the staged diff or target text.
5. **Handle PII on request.** When working with customer logs, exports, or datasets that may contain emails, phone numbers, card numbers, or national IDs, run the scanner with `--pii` and redact before summarizing.

## Scanner Commands

All commands use Python 3 stdlib only (no external packages).

```bash
# Scan staged git changes before committing
python3 scripts/scan.py --staged

# Scan a file or directory
python3 scripts/scan.py path/to/file_or_dir

# Scan text from stdin (exits 1 if leaks are found)
echo "$TEXT" | python3 scripts/scan.py --stdin --json

# Redact secrets (and optionally PII) from a file or stdin
python3 scripts/scan.py --redact --pii path/to/log.txt
```

## False Positives

- Placeholder values (`example`, `changeme`, `your_api_key`, etc.) are ignored automatically via `rules/patterns.json`.
- To suppress a known-safe line in source code, append `# no-leak:ignore` (or `// no-leak:ignore`) on that line.
