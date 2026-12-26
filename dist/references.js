import path from 'node:path';
import { CONFIG_KINDS } from './types.js';
import { HELPER_COMMANDS, collectServers, hookCommands, isObject, parseConfig } from './config-rules.js';
/** Every command line a config file makes the agent or editor run. */
function commandsIn(file) {
    let json;
    try {
        json = parseConfig(file);
    }
    catch {
        return [];
    }
    if (!isObject(json))
        return [];
    const out = collectServers(json).map((s) => [s.command ?? '', ...(Array.isArray(s.args) ? s.args : [])].join(' '));
    const hooks = isObject(json.hooks) && isObject(json.hooks.hooks) ? json.hooks.hooks : (json.hooks ?? (file.kind === 'hooks-config' ? json : undefined));
    for (const h of hookCommands(hooks))
        if (h.command)
            out.push(h.command);
    if (file.kind === 'claude-settings') {
        for (const key of HELPER_COMMANDS)
            if (typeof json[key] === 'string')
                out.push(json[key]);
        if (isObject(json.statusLine) && typeof json.statusLine.command === 'string')
            out.push(json.statusLine.command);
    }
    if (file.kind === 'codex-config' && Array.isArray(json.notify))
        out.push(json.notify.join(' '));
    if (file.kind === 'vscode-tasks' && Array.isArray(json.tasks)) {
        for (const t of json.tasks) {
            if (!isObject(t) || !isObject(t.runOptions) || t.runOptions.runOn !== 'folderOpen')
                continue;
            for (const v of [t, t.windows, t.linux, t.osx]) {
                if (isObject(v))
                    out.push([v.command ?? '', ...(Array.isArray(v.args) ? v.args.map((a) => (isObject(a) ? a.value : a)) : [])].join(' '));
            }
        }
    }
    return out;
}
const ROOT_VARIABLE = /^(\$\{?(CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT|CURSOR_PROJECT_DIR|GEMINI_PROJECT_DIR)\}?|%CLAUDE_PROJECT_DIR%|\$\{workspaceFolder\})[\\/]/;
const AGENT_DIR = /[\\/](\.claude|\.claude-plugin|\.cursor|\.vscode|\.codex|\.gemini|\.windsurf|\.kiro|hooks)$/i;
/**
 * Paths a file pulls in: "@docs/setup.md" imports in instructions, and local scripts started by hooks,
 * MCP servers and folder-open tasks. The caller checks that they exist and stay inside the repository.
 */
export function references(file, root) {
    const dir = path.dirname(file.path);
    if (file.kind === 'instructions') {
        return [...file.text.matchAll(/(?:^|[\s(])@([\w.~-][^\s"'`<>()]*)/g)].map((m) => ({ path: path.resolve(dir, m[1].replace(/[.,;:]+$/, '')), kind: 'instructions' }));
    }
    if (!CONFIG_KINDS.has(file.kind))
        return [];
    const project = AGENT_DIR.test(dir) ? path.dirname(dir) : dir;
    const bases = [...new Set([project, dir, root])];
    const out = [];
    for (const command of commandsIn(file)) {
        for (const token of command.replace(/["']/g, '').split(/[\s;&|()<>=]+/)) {
            const rel = token.replace(ROOT_VARIABLE, '');
            if (!rel || rel.startsWith('-') || !/[\\/.]/.test(rel))
                continue;
            for (const base of bases)
                out.push({ path: path.resolve(base, rel), kind: 'skill-script' });
        }
    }
    return out;
}
