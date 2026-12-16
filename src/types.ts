export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

/** What a file is to an AI agent. Decides which rules run on it. */
export type FileKind =
  | 'mcp-config' // .mcp.json, claude_desktop_config.json, .cursor/mcp.json, ...
  | 'claude-settings' // .claude/settings.json (permissions, hooks, env)
  | 'instructions' // CLAUDE.md, AGENTS.md, .cursorrules, slash commands, subagents
  | 'skill' // SKILL.md and markdown next to it
  | 'skill-script'; // scripts shipped inside a skill folder

export interface AgentFile {
  /** Absolute path. */
  path: string;
  /** Path shown in reports: relative to the scan root, forward slashes. */
  display: string;
  kind: FileKind;
  text: string;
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
