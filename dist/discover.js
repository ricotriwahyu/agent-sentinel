import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'out', 'vendor', '.venv', 'venv', '__pycache__', '.next', 'coverage', 'target']);
const SCRIPT_EXT = new Set(['.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.ps1', '.psm1', '.rb', '.pl', '.bat', '.cmd', '.php']);
const TEXT_EXT = new Set(['.md', '.mdc', '.txt', '.json', '.yaml', '.yml', '.toml']);
const MAX_BYTES = 1_000_000;
const MCP_CONFIG_NAMES = new Set(['.mcp.json', 'mcp.json', 'claude_desktop_config.json', 'mcp_settings.json', 'cline_mcp_settings.json', 'mcp_config.json']);
const INSTRUCTION_NAMES = new Set(['claude.md', 'claude.local.md', 'agents.md', 'gemini.md', '.cursorrules', '.windsurfrules', '.clinerules', 'copilot-instructions.md']);
/** Classifies a path (relative, forward slashes) or returns null when agents do not read it. */
export function classify(rel) {
    const lower = rel.toLowerCase();
    const name = lower.split('/').pop();
    if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(lower))
        return 'claude-settings';
    if (/(^|\/)\.claude-plugin\/(plugin|marketplace)\.json$/.test(lower))
        return 'plugin-manifest';
    if (/(^|\/)(\.cursor|\.windsurf|\.codeium\/windsurf)\/hooks\.json$/.test(lower) || /(^|\/)hooks\/hooks\.json$/.test(lower))
        return 'hooks-config';
    if (/(^|\/)\.codex\/config\.toml$/.test(lower))
        return 'codex-config';
    if (/(^|\/)\.vscode\/settings\.json$/.test(lower) || /(^|\/)(code|code - insiders|cursor|windsurf)\/user\/settings\.json$/.test(lower))
        return 'vscode-settings';
    if (/(^|\/)\.vscode\/tasks\.json$/.test(lower))
        return 'vscode-tasks';
    if (MCP_CONFIG_NAMES.has(name))
        return 'mcp-config';
    if (/(^|\/)\.gemini\/settings\.json$/.test(lower) || /(^|\/)\.claude\.json$/.test(lower))
        return 'mcp-config';
    // Zed keeps MCP servers in settings.json under context_servers.
    if (/(^|\/)(\.zed|\.config\/zed|zed)\/settings\.json$/.test(lower))
        return 'mcp-config';
    // Continue: config.yaml/json and one file per server in .continue/mcpServers.
    if (/(^|\/)\.continue\/(config\.(ya?ml|json)|mcpservers\/[^/]+\.(ya?ml|json))$/.test(lower))
        return 'mcp-config';
    if (name === 'skill.md')
        return 'skill';
    if (INSTRUCTION_NAMES.has(name))
        return 'instructions';
    if (/(^|\/)\.cursor\/rules\/.+\.mdc?$/.test(lower))
        return 'instructions';
    if (/(^|\/)\.claude\/(commands|agents)\/.+\.md$/.test(lower))
        return 'instructions';
    if (/(^|\/)\.github\/(prompts|instructions|chatmodes)\/.+\.md$/.test(lower))
        return 'instructions';
    if (/(^|\/)\.(clinerules|windsurf\/rules)\/.+\.md$/.test(lower))
        return 'instructions';
    // Kiro steering and hooks, Amazon Q rules, Continue rules and prompts, Junie guidelines.
    if (/(^|\/)\.kiro\/steering\/.+\.md$/.test(lower) || /(^|\/)\.kiro\/hooks\/.+\.kiro\.hook$/.test(lower))
        return 'instructions';
    if (/(^|\/)\.amazonq\/rules\/.+\.md$/.test(lower))
        return 'instructions';
    if (/(^|\/)\.continue\/(rules|prompts)\/.+\.(md|prompt)$/.test(lower))
        return 'instructions';
    if (/(^|\/)\.junie\/guidelines\.md$/.test(lower))
        return 'instructions';
    return null;
}
function read(file) {
    try {
        const stat = fs.statSync(file);
        if (!stat.isFile() || stat.size > MAX_BYTES)
            return null;
        const buf = fs.readFileSync(file);
        if (buf.includes(0))
            return null; // binary
        return buf.toString('utf8');
    }
    catch {
        return null;
    }
}
function walk(dir, onFile, depth = 0) {
    if (depth > 25)
        return;
    let entries;
    try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
    }
    catch {
        return;
    }
    for (const e of entries) {
        const abs = path.join(dir, e.name);
        if (e.isDirectory()) {
            if (!SKIP_DIRS.has(e.name))
                walk(abs, onFile, depth + 1);
        }
        else if (e.isFile())
            onFile(abs);
    }
}
const toDisplay = (root, abs) => path.relative(root, abs).split(path.sep).join('/') || path.basename(abs);
/** Finds every file an AI agent would read under `root`, including scripts inside skill folders. */
export function discover(root) {
    const absRoot = path.resolve(root);
    const stat = fs.statSync(absRoot);
    if (stat.isFile()) {
        const text = read(absRoot);
        const kind = classify(absRoot.split(path.sep).join('/')) ?? guessKind(absRoot);
        return text === null ? [] : [{ path: absRoot, display: path.basename(absRoot), kind, text }];
    }
    const all = [];
    walk(absRoot, (f) => all.push(f));
    const files = [];
    const skillRoots = all.filter((f) => path.basename(f).toLowerCase() === 'skill.md').map((f) => path.dirname(f));
    const inSkill = (f) => skillRoots.some((r) => f.startsWith(r + path.sep));
    // A Claude Code plugin is a folder with .claude-plugin/plugin.json; its commands, agents and hook scripts run in the agent.
    const pluginRoots = all
        .filter((f) => /[\\/]\.claude-plugin[\\/]plugin\.json$/i.test(f))
        .map((f) => path.dirname(path.dirname(f)));
    const pluginOf = (f) => pluginRoots.find((r) => f.startsWith(r + path.sep));
    for (const abs of all) {
        const rel = toDisplay(absRoot, abs);
        let kind = classify(rel);
        const ext = path.extname(abs).toLowerCase();
        if (!kind && inSkill(abs)) {
            if (SCRIPT_EXT.has(ext) || path.basename(abs).indexOf('.') === -1)
                kind = 'skill-script';
            else if (TEXT_EXT.has(ext))
                kind = 'skill';
        }
        const plugin = kind ? undefined : pluginOf(abs);
        if (plugin) {
            const inner = path.relative(plugin, abs).split(path.sep).join('/').toLowerCase();
            if (/^(commands|agents)\/.+\.md$/.test(inner))
                kind = 'instructions';
            else if (/^(hooks|scripts|bin)\//.test(inner) && (SCRIPT_EXT.has(ext) || path.basename(abs).indexOf('.') === -1))
                kind = 'skill-script';
        }
        if (!kind)
            continue;
        const text = read(abs);
        if (text !== null)
            files.push({ path: abs, display: rel, kind, text });
    }
    return files.sort((a, b) => a.display.localeCompare(b.display));
}
function guessKind(file) {
    const ext = path.extname(file).toLowerCase();
    if (ext === '.json')
        return 'mcp-config';
    if (ext === '.toml')
        return 'codex-config';
    if (SCRIPT_EXT.has(ext))
        return 'skill-script';
    return 'instructions';
}
/** User-level agent config locations on this machine (only the ones that exist). */
export function userLocations(home = os.homedir(), env = process.env, platform = process.platform) {
    const appData = env.APPDATA ?? path.join(home, 'AppData', 'Roaming');
    const appDir = (name) => platform === 'win32'
        ? path.join(appData, name)
        : platform === 'darwin'
            ? path.join(home, 'Library', 'Application Support', name)
            : path.join(home, '.config', name);
    const candidates = [
        path.join(home, '.claude', 'settings.json'),
        path.join(home, '.claude', 'CLAUDE.md'),
        path.join(home, '.claude', 'skills'),
        path.join(home, '.claude', 'commands'),
        path.join(home, '.claude', 'agents'),
        path.join(home, '.claude', 'plugins'), // installed plugins and marketplaces
        path.join(home, '.claude.json'),
        path.join(home, '.cursor', 'mcp.json'),
        path.join(home, '.cursor', 'hooks.json'),
        path.join(home, '.codeium', 'windsurf', 'mcp_config.json'),
        path.join(home, '.codeium', 'windsurf', 'hooks.json'),
        path.join(home, '.kiro', 'settings', 'mcp.json'),
        path.join(home, '.kiro', 'steering'),
        path.join(home, '.aws', 'amazonq', 'mcp.json'),
        path.join(home, '.junie', 'mcp', 'mcp.json'),
        path.join(home, '.continue', 'config.yaml'),
        path.join(home, '.continue', 'config.json'),
        path.join(home, '.continue', 'mcpServers'),
        platform === 'win32' ? path.join(appData, 'Zed', 'settings.json') : path.join(home, '.config', 'zed', 'settings.json'),
        path.join(home, '.gemini', 'settings.json'),
        path.join(home, '.gemini', 'GEMINI.md'),
        path.join(home, '.codex', 'config.toml'),
        path.join(home, '.codex', 'AGENTS.md'),
        path.join(appDir('Claude'), 'claude_desktop_config.json'),
        path.join(appDir('Code'), 'User', 'settings.json'),
        path.join(appDir('Code'), 'User', 'mcp.json'),
        path.join(appDir('Cursor'), 'User', 'settings.json'),
    ];
    return candidates.filter((p) => fs.existsSync(p));
}
/** Like discover(), but for a user-level path: display paths start with ~ and the kind comes from the full path. */
export function discoverUserPath(p, home = os.homedir()) {
    const tilde = (abs) => (abs.startsWith(home) ? '~' + abs.slice(home.length) : abs).split(path.sep).join('/');
    if (fs.statSync(p).isFile()) {
        const text = read(p);
        if (text === null)
            return [];
        const kind = classify(tilde(p)) ?? guessKind(p);
        return [{ path: p, display: tilde(p), kind, text }];
    }
    return discover(p).map((f) => {
        const display = tilde(f.path);
        // Files directly in ~/.claude/commands or ~/.claude/agents are instructions even without the folder prefix.
        return { ...f, display, kind: classify(display) ?? f.kind };
    });
}
