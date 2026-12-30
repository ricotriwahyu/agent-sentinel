export declare const SEVERITIES: readonly ["info", "low", "medium", "high", "critical"];
export type Severity = (typeof SEVERITIES)[number];
/** What a file is to an AI agent. Decides which rules run on it. */
export type FileKind = 'npm-metadata' | 'mcp-config' | 'claude-settings' | 'instructions' | 'skill' | 'skill-script' | 'hooks-config' | 'plugin-manifest' | 'codex-config' | 'vscode-settings' | 'vscode-tasks';
/** Kinds parsed as structured config (JSON or TOML) instead of plain text. */
export declare const CONFIG_KINDS: ReadonlySet<FileKind>;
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
export declare const severityRank: (s: Severity) => number;
