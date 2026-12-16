export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
/** Kinds parsed as structured config (JSON or TOML) instead of plain text. */
export const CONFIG_KINDS = new Set([
    'mcp-config',
    'claude-settings',
    'hooks-config',
    'plugin-manifest',
    'codex-config',
    'vscode-settings',
    'vscode-tasks',
]);
export const severityRank = (s) => SEVERITIES.indexOf(s);
