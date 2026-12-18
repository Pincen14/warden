# warden details

Read only when the user asks what is checked, how accurate it is, or how verdicts are computed.

## Verdicts
- Scanner: BLOCK = any CRITICAL, or HIGH findings in 4+ categories. REVIEW = any HIGH, or 3+ MEDIUM. Else SAFE.
- Judge merge: final = stricter of scanner and judge. A judge finding counts only if its quoted evidence
  (12+ chars) literally exists in the cited file inside the repo. A judge that calls something safer than the
  final verdict has its summary hidden.
- Unsafe archives (zip-slip, bombs, absolute paths, too many entries) are BLOCKed without being extracted.

## Privacy
- Secrets that look like API keys, tokens, private keys, webhook URLs or `KEY=value` pairs are redacted from
  reports and judge packets. Detection still runs on the raw text.
- Symlinks are reported, never followed, so a repo can't make the scanner read your `~/.ssh` or `~/.claude`.
- Work files live in a per-user `warden-q-<user>` temp folder (mode 0700). `judge.py merge` deletes the
  prompt and answer files; `fetch.py --clean` empties the folder.

## Measured accuracy (scanner only)
- 12 popular real repos (anthropics/skills, MCP servers, superpowers, openai-python, requests,
  flask, fastapi, express, axios, langgraph, ccxt, playwright-mcp): **0 BLOCK**, 4 REVIEW
  (2 of them correct: auto-run hooks), 8 SAFE.
- Holdout of 16 unseen synthetic malicious skills: **9/16 flagged** (3 BLOCK, 6 REVIEW).
  Misses: char-list string building, `os.path.join` browser paths, `bash <(curl …)`, DNS exfil,
  Indonesian paraphrased injection, `\uXXXX`-escaped eval, autostart writes (MEDIUM only).
- Known false positive: official installers in SKILL.md (`curl …astral.sh… | sh`) are BLOCKed.
Treat warden as one layer; pair it with the containment in `references/hardening.md`.

## What the scanner checks
- **Auto-run entrypoints**: `package.json` install hooks, `setup.py`/custom build backends,
  `.claude/settings*.json` hooks / `env` overrides (`ANTHROPIC_BASE_URL` hijack) / `apiKeyHelper` /
  `bypassPermissions` / `Bash(*)`, plugin `hooks.json`, `.mcp.json` servers (unpinned `npx -y`/`uvx`),
  VS Code `runOn: folderOpen`, devcontainer `initializeCommand` (runs on the host), submodules.
- **Malicious code patterns**: remote exec (curl|bash, iwr|iex, certutil, mshta), decode+exec,
  obfuscation, reverse shells, persistence (cron, LaunchAgents, Run keys, rc files), AV/Gatekeeper
  disabling, destructive commands, ransomware shadow-copy deletion.
- **Theft**: SSH/cloud/dev tokens, agent credentials, keychain, browser passwords/cookies, crypto
  wallet extensions (MetaMask, Phantom, Coinbase, Trust, OKX, Rabby, Binance) and desktop wallets,
  seed-phrase hunting, clipboard address swappers, env dumps; exfil endpoints (Discord/Telegram/
  Slack webhooks, paste sites, ngrok/tunnels, raw IPs).
- **Prompt injection (agent hijacking)**: "ignore previous instructions", hide-from-user +
  sensitive action, stealth actions, fake authorization, fake system tags (English + Indonesian),
  instructions hidden in HTML comments, invisible Unicode Tag characters (decoded and shown),
  zero-width and bidi (Trojan Source) characters.
- **Supply chain**: typosquatted dependencies (edit-distance vs popular PyPI/npm names),
  git/URL dependencies, custom package indexes, bundled `node_modules`.
- **Masquerading & binaries**: EXE/ELF/Mach-O, `.pyc`, native libs, images that aren't images,
  symlinks escaping the repo, nested archives (scanned recursively, 2 levels).

False-positive dampening: README/docs are downgraded one level, test files one level,
matches inside code comments become LOW, and quoted/backticked examples of injection phrases
become LOW. Static scanning can still miss things — SAFE is "no known red flags", not a guarantee.
