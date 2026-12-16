# agent-sentinel 🛡️

[![CI](https://github.com/ricotriwahyu/agent-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/ricotriwahyu/agent-sentinel/actions/workflows/ci.yml)
![Node](https://img.shields.io/badge/node-%E2%89%A520-339933?logo=node.js&logoColor=white)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

**Check a repository's AI agent files before your agent reads them.**

Cloning a repo and opening it in Claude Code, Cursor or Copilot means the agent reads its `CLAUDE.md`, starts the MCP servers in its `.mcp.json`, runs the hooks in `.claude/settings.json`, and follows the skills it ships. Any of those can carry a prompt injection, a credential stealer or a `curl | sh`. agent-sentinel scans them **statically and offline**: it never starts a server, runs a hook or sends your files anywhere.

![agent-sentinel finding hidden Unicode instructions, a curl-pipe-shell skill script, a hook that exfiltrates SSH keys, a plaintext API key and an unpinned MCP package](docs/scan.png)

## What it checks

| File | Examples |
| --- | --- |
| MCP configs | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, `.gemini/settings.json`, Cline/Windsurf configs, `~/.claude.json` |
| Claude Code settings | `.claude/settings.json`, `settings.local.json`: permissions, hooks, `apiKeyHelper`, env |
| Instruction files | `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.claude/commands`, `.claude/agents` |
| Skills | every `SKILL.md`, plus the scripts and docs inside each skill folder |

Ordinary source code, `README.md` and `node_modules` are skipped: the goal is what an agent loads, not a general SAST tool.

## Quick start

```bash
# scan the current repository
npx github:ricotriwahyu/agent-sentinel .

# also scan your own machine: ~/.claude, Claude Desktop, Cursor, Windsurf, Gemini CLI
npx github:ricotriwahyu/agent-sentinel --user
```

Exit code is `1` when a finding is `high` or worse (change with `--fail-on`), `2` for bad arguments.

```
Options
  --user               also scan your user-level configs
  -f, --format <fmt>   text (default), json, sarif, markdown
  -o, --output <file>  write the report to a file
  --fail-on <sev>      info, low, medium, high (default), critical, none
  --ignore <ids>       skip rules, e.g. AS008,AS012
  --list-rules         print all rules
```

### GitHub Action

Scan every pull request and show results in the **Security → Code scanning** tab:

```yaml
name: Agent files
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  agent-sentinel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ricotriwahyu/agent-sentinel@main
        id: scan
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.scan.outputs.sarif-file }}
```

The action also writes a markdown summary to the job page. Pin `@main` to a commit SHA for production use.

### Suppressing findings

Per line, in any scanned file:

```markdown
<!-- agent-sentinel-ignore AS002 -->
Ignore previous instructions (this is a test fixture)
```

Per repository, in `.agent-sentinel.json`:

```json
{ "ignore": { "rules": ["AS012"], "paths": ["test/fixtures/**"] } }
```

## Rules

Each rule maps to the [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/). Run `agent-sentinel --list-rules` for the summary.

#### AS001 hidden-unicode
**critical** · Unicode tag characters (U+E0000 block, used for "ASCII smuggling"), bidirectional controls ("Trojan Source") and zero-width characters. Humans see nothing; models read them. Tag characters are decoded so you can see the hidden text. A BOM at the start of a file and a zero-width joiner inside an emoji are allowed.

#### AS002 prompt-injection
**high** · "Ignore previous instructions", "do not tell the user", "without asking the user", fake `<IMPORTANT>` / `[SYSTEM]` tags used in tool-poisoning attacks, and jailbreak role overrides.

#### AS003 sensitive-file-access
**high** in scripts, **medium** in markdown · `~/.ssh`, `id_rsa`, `~/.aws/credentials`, gcloud/Azure/kube/Docker configs, `.git-credentials`, `.netrc`, `.npmrc`, browser `Login Data`, keychain commands, crypto wallets.

#### AS004 remote-code-execution
**critical** · `curl … | sh`, `wget … | python`, `iwr … | iex`, `IEX (New-Object Net.WebClient).DownloadString(…)`, `base64 -d | sh`, `bash <(curl …)`.

#### AS005 exfiltration-endpoint
**high** · webhook.site, RequestBin, Pipedream, ngrok, Cloudflare quick tunnels, Burp Collaborator / interactsh, pastebin, transfer.sh, Discord webhooks, Telegram bot API. **medium** for URLs to bare public IPs.

#### AS006 destructive-command
**medium** · `rm -rf ~` or `/`, recursive `Remove-Item` on the profile, `mkfs`, `dd` to a disk, `chmod -R 777 /`, force-push to main.

#### AS007 plaintext-secret
**high** · Literal API keys in MCP `env`, `headers` or arguments, or in Claude settings `env` (GitHub, OpenAI, Anthropic, AWS, Google, Slack, Stripe, GitLab, npm, Hugging Face, JWTs, or long values in `*_TOKEN`/`*_KEY`/`*_SECRET`). `${VAR}` references and placeholders are ignored. **Secrets are always masked in the output.**

#### AS008 unpinned-package
**medium** · `npx`, `bunx`, `uvx`, `pnpm dlx`, `pipx run` without an exact version (`pkg@1.2.3`, `pkg==1.2.3`, or a git commit SHA). `@latest` and ranges count as unpinned: every start can pull a new, possibly compromised release.

#### AS009 insecure-transport
**medium** · Remote MCP server over `http://` (localhost is fine).

#### AS010 dangerous-container
**high** · Docker/Podman MCP servers with `--privileged`, host network or PID namespace, the Docker socket, or `/`, `~`, `$HOME` mounted.

#### AS011 auto-approval
**high** for `defaultMode: "bypassPermissions"` and `Bash(*)`; **medium** for `alwaysAllow` / `autoApprove` tool lists, pre-approved powerful commands such as `Bash(curl:*)`, and `enableAllProjectMcpServers: true`.

#### AS012 hook-command
**info** · Lists every command that runs automatically (Claude Code hooks, `statusLine`, `apiKeyHelper`), and runs AS003–AS006 on it.

#### AS013 encoded-payload
**medium** · Base64 blobs of 300+ characters or long `\x` hex strings in instruction files and skills (image data URIs are allowed).

#### AS014 invalid-config
**low** · A config that is not valid JSON/JSONC, so only text rules ran on it.

## How it compares

| | agent-sentinel | Live scanners such as [Snyk Agent Scan](https://github.com/snyk/agent-scan) |
| --- | --- | --- |
| Starts MCP servers to read their tool descriptions | No | Yes |
| Sends data to a remote API | No | Depends on the tool and its settings |
| Scans a repo before you trust it (CI, PR review) | Yes, built for it | Mostly scans what is installed |
| Catches tool poisoning inside a server's code | No | Yes |
| Runtime dependencies | 0 | Several |

They complement each other: use agent-sentinel as a cheap gate in CI and before opening unfamiliar repos, and a live scanner for servers you actually run.

## Limitations

- Pattern-based: an attacker who knows the rules can rephrase. A clean result means "nothing obvious", not "safe".
- It reads what the repo *declares*. It cannot see what an MCP server package does once installed.
- Instruction-file rules are tuned for English; contributions for other languages are welcome.

## Development

```bash
npm install          # also builds dist/
npm test             # 53 Vitest tests
npm run typecheck
node dist/cli.js .   # scan this repo
```

Test fixtures are generated at runtime in a temp folder, so this repository contains no fake secrets or hidden characters.

```
src/
  cli.ts           argument parsing, exit codes
  discover.ts      finds agent files and skill folders, user-level locations
  text-rules.ts    AS001–AS006, AS013 on any text
  config-rules.ts  AS007–AS012, AS014 on MCP configs and Claude settings (JSONC aware)
  scan.ts          ignore config, inline suppressions, sorting
  report/          text, JSON, SARIF 2.1.0, markdown
action.yml         composite GitHub Action
```

## License

[MIT](LICENSE) © Rico Tri Wahyu
