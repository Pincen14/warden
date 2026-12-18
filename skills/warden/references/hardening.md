# Containment: keep the device safe even if a payload slips through

Static scanning lowers risk; containment limits the damage of what it misses. Reading a malicious
file does nothing by itself — harm needs **execution** or an **agent tricked into acting**. So
cut both paths.

## 1. Agent permission deny-list (Claude Code `~/.claude/settings.json`)

Blocks reading secrets and the commonest exfil/exec tools even if a skill tells the agent to.
Merge into your existing `permissions` block. Check the rule syntax against the Claude Code docs
for your version — the pattern format has changed between releases.

```json
{
  "permissions": {
    "deny": [
      "Read(~/.ssh/**)", "Read(~/.aws/**)", "Read(~/.config/gcloud/**)", "Read(~/.kube/**)",
      "Read(~/.npmrc)", "Read(~/.pypirc)", "Read(~/.netrc)", "Read(~/.git-credentials)",
      "Read(~/.claude/.credentials.json)", "Read(**/.env)", "Read(**/.env.*)",
      "Read(~/Library/Application Support/Google/Chrome/**)",
      "Read(~/Library/Application Support/BraveSoftware/**)",
      "Read(~/AppData/Local/Google/Chrome/User Data/**)",
      "Read(~/.config/solana/**)", "Read(~/Library/Application Support/Exodus/**)",
      "Bash(curl:*)", "Bash(wget:*)", "Bash(nc:*)", "Bash(scp:*)", "Bash(ssh:*)",
      "Bash(crontab:*)", "Bash(launchctl:*)", "Bash(base64 -d:*)"
    ],
    "ask": [
      "Bash(npm install:*)", "Bash(pip install:*)", "Bash(npx:*)", "Bash(uvx:*)",
      "Bash(git clone:*)", "WebFetch"
    ]
  }
}
```

Never let a third-party repo ship its own `.claude/settings.json` with `hooks`, `env`,
`apiKeyHelper`, `bypassPermissions` or `Bash(*)` — warden flags these as HIGH/CRITICAL.

## 2. Keep secrets out of the agent's environment
- Don't export exchange/API keys in the shell profile that launches the agent; load them only in
  the process that needs them (e.g. a `.env` read by the trading bot itself, with `.env` denied above).
- Use separate, minimum-scope API keys for agent experiments (read-only exchange keys, no
  withdrawal permission, IP allowlist on the exchange).
- Keep wallets with real funds on a hardware wallet or a different OS user than the one that runs agents.

## 3. Disposable sandbox for trying an untrusted repo

No network, read-only code, no home folder, non-root, no extra Linux capabilities:

```bash
docker run --rm -it \
  --network none --read-only --tmpfs /tmp:rw,size=256m \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 256 --memory 1g --cpus 1 \
  -u 65534:65534 \
  -v <quarantine path printed by fetch.py>:/work:ro -w /work \
  python:3.12-slim python3 -I script_to_test.py
```

- Need dependencies? Build them in a *separate* step with network, then run the code with
  `--network none`. Watching what it *tries* to reach: run once with network and
  `strace -f -e trace=connect,openat` (Linux) to see attempted connections and file opens.
- Never mount `~`, `~/.ssh`, `/var/run/docker.sock`, or your projects folder into the container.
- On Windows/macOS without Docker: a throwaway VM (or GitHub Codespaces / a cloud VM) is the
  equivalent. A separate OS user account is a weaker but still useful fallback.

## 4. Egress control (optional, stronger)
Route the agent's container/VM through an allowlisting proxy (only registry.npmjs.org, pypi.org,
files.pythonhosted.org, github.com, your API provider). Data can't be exfiltrated to a Discord
webhook if the webhook host is unreachable.
