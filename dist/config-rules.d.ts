import type { AgentFile, Finding } from './types.js';
/** Parses JSON that may contain comments and trailing commas (VS Code style). */
export declare function parseJsonc(text: string): unknown;
interface ServerEntry {
    name: string;
    command?: string;
    args?: unknown[];
    env?: Record<string, unknown>;
    headers?: Record<string, unknown>;
    http_headers?: Record<string, unknown>;
    url?: string;
    alwaysAllow?: unknown;
    autoApprove?: unknown;
    trust?: unknown;
}
export declare const isObject: (v: unknown) => v is Record<string, unknown>;
/** Finds MCP server definitions in the config shapes used by Claude, Cursor, VS Code, Cline, Windsurf, Gemini CLI, Codex and plugins. */
export declare function collectServers(json: unknown): ServerEntry[];
/** Returns the package spec an npx/uvx/bunx/pnpm dlx/pipx run command will fetch, if any. */
export declare function packageSpec(command: string, args: string[]): {
    runner: string;
    spec: string;
} | null;
export declare function isPinned(spec: string): boolean;
/** Well-known MCP server packages (npm and PyPI) that look-alikes imitate. */
export declare const KNOWN_PACKAGES: string[];
/** Optimal string alignment distance (Levenshtein plus adjacent swaps). */
export declare function editDistance(a: string, b: string): number;
/** Package name without version or extras: "@scope/pkg@1.2.3" → "@scope/pkg", "pkg[cli]==1.0" → "pkg". */
export declare function packageName(spec: string): string;
/** Returns the well-known package this name imitates, or null. */
export declare function typosquatOf(spec: string): string | null;
interface AutoCommand {
    where: string;
    command?: string;
    url?: string;
    /** Where to report it when the text does not appear verbatim in the file (e.g. a TOML array). */
    at?: number;
}
/**
 * Extracts hook commands from Claude Code ({Event: [{matcher, hooks: [{type, command|url}]}]})
 * and Cursor ({version, hooks: {event: [{command}]}}) shapes.
 */
export declare function hookCommands(hooks: unknown, prefix?: string): AutoCommand[];
export declare const HELPER_COMMANDS: string[];
/** Parses an agent config file as JSONC, TOML or YAML depending on its kind and extension. Throws on syntax errors. */
export declare function parseConfig(file: AgentFile): unknown;
/** Structural rules for agent config files, plus text rules on the raw file. */
export declare function scanConfig(file: AgentFile): Finding[];
export {};
