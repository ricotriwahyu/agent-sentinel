export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

/** What a file is to an AI agent. Decides which rules run on it. */
export type FileKind =
  | 'npm-metadata' // opt-in root package.json and package-lock.json
  | 'mcp-config' // .mcp.json, claude_desktop_config.json, .cursor/mcp.json, ...
  | 'claude-settings' // .claude/settings.json (permissions, hooks, env)
  | 'instructions' // CLAUDE.md, AGENTS.md, .cursorrules, slash commands, subagents
  | 'skill' // SKILL.md and markdown next to it
  | 'skill-script' // scripts shipped inside a skill or plugin folder
  | 'hooks-config' // Claude Code plugin hooks/hooks.json, .cursor/hooks.json
  | 'plugin-manifest' // .claude-plugin/plugin.json and marketplace.json
  | 'codex-config' // .codex/config.toml
  | 'vscode-settings' // .vscode/settings.json, VS Code user settings
  | 'vscode-tasks'; // .vscode/tasks.json

/** Kinds parsed as structured config (JSON or TOML) instead of plain text. */
export const CONFIG_KINDS: ReadonlySet<FileKind> = new Set([
  'mcp-config',
  'claude-settings',
  'hooks-config',
  'plugin-manifest',
  'codex-config',
  'vscode-settings',
  'vscode-tasks',
]);

export interface AgentFile {
  /** Absolute path. */
  path: string;
  /** Path shown in reports: relative to the scan root, forward slashes. */
  display: string;
  kind: FileKind;
  text: string;
  /** Why the content could not be (fully) checked; reported as AS018. */
  problem?: string;
  /** Raw bytes, hashed during discovery only for integrity checks. */
  sha256?: string;
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  message: string;
  file: string;
  line: number;
  column: number;
  /** The offending text, trimmed for display. */
  snippet?: string;
}

export interface RuleInfo {
  id: string;
  name: string;
  severity: Severity;
  summary: string;
  /** OWASP Top 10 for LLM Applications (2025) category. */
  owasp: string;
}

export const severityRank = (s: Severity): number => SEVERITIES.indexOf(s);
