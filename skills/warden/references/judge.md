# Judge modes

The judge reads untrusted repo text, so it must not be able to act: fresh context, no tools beyond reading one
file, and its answer goes through `judge.py merge`, which verifies evidence and can only raise the verdict.

## A. Claude Code with the warden plugin
Use the bundled subagent `warden:judge` (SKILL.md step 3). It has only `Read`, `omitClaudeMd: true` and
`maxTurns: 2`. A subagent can't have zero tools, and an omitted `tools` field inherits every tool, so `Read` is
the minimum.

## B. Claude Code, skill only (no plugin)
Copy `references/judge-agent.md` to `~/.claude/agents/warden-judge.md`, set `name: warden-judge`,
and delegate to `warden-judge` instead.

## C. Other agents
Create a subagent whose system prompt is the body of `references/judge-agent.md` and whose only tool reads
files. If the agent can't restrict a subagent's tools, use a plain LLM call with no tools:
`judge.py api <path> --report <report>` (needs `ANTHROPIC_API_KEY`; experimental), or your own n8n / LangGraph
node that sends the prompt file and saves the reply to the answer path. Otherwise skip the judge.

Never let the main agent read `judge_prompt.txt`: it holds the untrusted packet.
