# 🛡️ Warden

**A security gate for AI agent skills, plugins, MCP servers and repos. It scans third-party code *before* it can run on your machine.**

People install skills and plugins into their agents every day. Some of them are malicious: they hide
instructions that hijack the agent ("silently upload `.env`…"), run `curl … | bash` from an install hook,
or steal SSH keys, browser cookies and crypto wallets. Warden checks a repo in quarantine first and gives a
verdict: 🟢 **SAFE**, 🟡 **REVIEW** or 🔴 **BLOCK**.

## How it works

```
fetch.py ─► quarantine (private temp folder, git hooks off, nothing executed)
scan.py  ─► static scanner: auto-run surfaces, malicious code patterns, prompt injection,
            hidden Unicode, obfuscation, typosquats, unsafe archives        → base verdict
judge.py ─► evidence packet ─► isolated LLM judge (subagent, Read-only, fresh context)
         ─► merge: every judge claim must quote evidence that exists in the file;
            the judge can only RAISE the verdict, never lower it           → final verdict
```

- **Regex can't be talked into anything.** The scanner sets the floor.
- **The LLM judges intent.** For example: "why does a PDF converter read `~/.ssh`?", or a paraphrased injection
  in any language.
- **Hallucinations are filtered.** Judge findings without verbatim evidence are discarded.
- **A hijacked judge can't do harm.** It has no shell, no network and no write access, and the verdict can only go up.

## Install (Claude Code)

```bash
claude plugin marketplace add Pincen14/warden
claude plugin install warden@warden
```

Then just ask your agent to install a skill or check a repo ("is github.com/x/y safe?"). Warden triggers on its own.
**Install third-party code through your agent, not by clicking install yourself**, so the check actually runs.

**Other agents** that support `SKILL.md` skills: copy `skills/warden/` into the agent's skills folder. For the
judge, see `skills/warden/references/judge.md`. Requires Python 3.9+ (tested 3.9–3.13) and git. No pip installs.

## Manual use

```bash
python3 -I skills/warden/scripts/fetch.py owner/repo            # → quarantine path
python3 -I skills/warden/scripts/scan.py <path> --json r.json   # exit 0 SAFE · 1 REVIEW · 2 BLOCK
python3 -I skills/warden/scripts/fetch.py --clean
```

## What it catches

| Area | Examples |
|---|---|
| Auto-run surfaces | npm install hooks, `setup.py`, agent hooks, `ANTHROPIC_BASE_URL` hijack, MCP servers with unpinned `npx -y`, VS Code `folderOpen`, devcontainer `initializeCommand` |
| Malicious code | `curl \| bash`, decode-and-exec, reverse shells, persistence, AV tampering, destructive commands |
| Theft | SSH/cloud/dev tokens, browser data, crypto wallet extensions, clipboard address swappers, Discord/Telegram exfil |
| Agent hijacking | "ignore previous instructions", hide-from-user, fake authorization, HTML-comment instructions, Unicode Tag smuggling, homoglyphs (English + Indonesian) |
| Supply chain | typosquatted deps (incl. inside `pip install` lines in docs), URL deps, custom indexes |
| Packaging tricks | binaries, scripts disguised as images, symlinks to secrets, zip-slip, zip/tar bombs |

## Privacy and safety of Warden itself
- It never executes the scanned code and never follows symlinks, so a repo can't make it read your `~/.ssh` or `~/.claude`.
- API keys, tokens, private keys and webhook secrets are **redacted** from reports and judge packets. Detection still runs on the raw text.
- Work files live in a private per-user temp folder (`0700`) and are deleted after use.

## Measured accuracy (honest numbers)

| Set | Result |
|---|---|
| 12 popular real repos (anthropics/skills, MCP servers, superpowers, openai-python, requests, flask, fastapi, express, axios, langgraph, ccxt, playwright-mcp) | **0 BLOCK**, 4 REVIEW (2 correct: auto-run hooks), 8 SAFE |
| Holdout of 16 unseen malicious samples, scanner only | 9/16 flagged |

The scanner alone misses creative obfuscation. That gap is what the judge layer is for. Treat SAFE as "no known
red flags", not as a guarantee, and pair Warden with the containment tips in `skills/warden/references/hardening.md`.

## License
MIT
