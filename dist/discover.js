import fs from 'node:fs';
import { createHash } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { references } from './references.js';
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'out', 'vendor', '.venv', 'venv', '__pycache__', '.next', 'coverage', 'target']);
const SCRIPT_EXT = new Set(['.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.ps1', '.psm1', '.rb', '.pl', '.bat', '.cmd', '.php']);
const TEXT_EXT = new Set(['.md', '.mdc', '.txt', '.json', '.yaml', '.yml', '.toml']);
const MAX_BYTES = 5_000_000;
const MAX_REFERENCES = 2000;
const MCP_CONFIG_NAMES = new Set(['.mcp.json', 'mcp.json', 'claude_desktop_config.json', 'mcp_settings.json', 'cline_mcp_settings.json', 'mcp_config.json']);
const INSTRUCTION_NAMES = new Set(['claude.md', 'claude.local.md', 'agents.md', 'agents.override.md', 'gemini.md', '.cursorrules', '.windsurfrules', '.clinerules', 'copilot-instructions.md']);
/** Classifies a path (relative, forward slashes) or returns null when agents do not read it. */
export function classify(rel) {
    const lower = rel.toLowerCase();
    const name = lower.split('/').pop();
    if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(lower))
        return 'claude-settings';
    if (/(^|\/)\.claude-plugin\/(plugin|marketplace)\.json$/.test(lower))
        return 'plugin-manifest';
    if (/(^|\/)(\.cursor|\.windsurf|\.codex|\.codeium\/windsurf)\/hooks\.json$/.test(lower) || /(^|\/)hooks\/hooks\.json$/.test(lower))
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
    if (/(^|\/)\.cursor\/(rules|commands|agents)\/.+\.mdc?$/.test(lower))
        return 'instructions';
    if (/(^|\/)\.claude\/(commands|agents|rules|output-styles)\/.+\.md$/.test(lower))
        return 'instructions';
    if (/(^|\/)\.gemini\/commands\/.+\.toml$/.test(lower))
        return 'instructions';
    if (/(^|\/)\.github\/(prompts|instructions|chatmodes|agents)\/.+\.md$/.test(lower))
        return 'instructions';
    if (/(^|\/)\.(clinerules|windsurf\/(rules|workflows))\/.+\.md$/.test(lower))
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
/** Reads a file as text. Content that cannot be fully checked is returned with a problem instead of being skipped. */
function read(file, hash = false) {
    try {
        const stat = fs.statSync(file);
        if (!stat.isFile())
            return null;
        let buf;
        let problem;
        if (stat.size > MAX_BYTES) {
            buf = Buffer.alloc(MAX_BYTES);
            const fd = fs.openSync(file, 'r');
            try {
                buf = buf.subarray(0, fs.readSync(fd, buf, 0, MAX_BYTES, 0));
            }
            finally {
                fs.closeSync(fd);
            }
            problem = `is ${(stat.size / 1e6).toFixed(1)} MB; only the first ${MAX_BYTES / 1e6} MB were checked`;
        }
        else
            buf = fs.readFileSync(file);
        const digest = hash && !problem ? { sha256: createHash('sha256').update(buf).digest('hex') } : {};
        if (buf[0] === 0xff && buf[1] === 0xfe)
            return { text: buf.toString('utf16le'), problem, ...digest };
        if (buf[0] === 0xfe && buf[1] === 0xff)
            return { text: buf.subarray(0, buf.length & ~1).swap16().toString('utf16le'), problem, ...digest };
        if (buf.includes(0))
            return { text: buf.toString('utf8').replaceAll('\0', ' '), problem: 'contains binary data; it was only checked as text' };
        return { text: buf.toString('utf8'), problem, ...digest };
    }
    catch {
        return null;
    }
}
const inside = (root, p) => p === root || p.startsWith(root.endsWith(path.sep) ? root : root + path.sep);
function realpath(p) {
    try {
        return fs.realpathSync(p);
    }
    catch {
        return null; // dangling link
    }
}
/** Folders whose content is loaded by agents, where a name such as "build" does not mean build output. */
const AGENT_FOLDER = /(^|[\\/])\.(claude|cursor|agents|codex|gemini|github|windsurf|kiro|amazonq|continue|clinerules|junie)([\\/]|$)/i;
function skipDir(w, dir, name) {
    if (name === '.git')
        return true;
    if (path.basename(dir) === 'skills')
        return false; // skills/build/SKILL.md is a skill called "build"
    if (AGENT_FOLDER.test(path.relative(w.root, dir)))
        return ['node_modules', '.venv', 'venv', '__pycache__'].includes(name);
    return SKIP_DIRS.has(name);
}
function walk(w, dir, depth = 0, viaLink = false) {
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
            if (!skipDir(w, dir, e.name))
                walk(w, abs, depth + 1, viaLink);
        }
        else if (e.isFile())
            w.onFile(abs);
        else if (e.isSymbolicLink()) {
            const target = realpath(abs);
            if (!target)
                continue;
            if (!w.followOutside && !inside(w.realRoot, target))
                w.onOutsideLink(abs);
            else if (fs.statSync(target).isFile())
                w.onFile(abs);
            // Links inside a linked folder are not followed again, so link cycles end.
            else if (!viaLink && !skipDir(w, dir, e.name))
                walk(w, abs, depth + 1, true);
        }
    }
}
const toDisplay = (root, abs) => path.relative(root, abs).split(path.sep).join('/') || path.basename(abs);
/** Finds every file an AI agent would read under `root`, including scripts inside skill folders. */
export function discover(root, { followOutside = false, hashFiles = false, dependencies = false } = {}) {
    const absRoot = path.resolve(root);
    const stat = fs.statSync(absRoot);
    if (stat.isFile()) {
        const content = read(absRoot);
        const kind = classify(absRoot.split(path.sep).join('/')) ?? guessKind(absRoot);
        return content ? [{ path: absRoot, display: path.basename(absRoot), kind, ...content }] : [];
    }
    const realRoot = fs.realpathSync(absRoot);
    const all = [];
    const files = [];
    const npmFiles = new Set(dependencies ? ['package.json', 'package-lock.json'] : []);
    for (const display of npmFiles) {
        const file = path.join(absRoot, display);
        const stat = fs.lstatSync(file, { throwIfNoEntry: false });
        if (!stat)
            continue;
        const content = stat.isFile() ? read(file, hashFiles) : null;
        files.push({ path: file, display, kind: 'npm-metadata', ...(content ?? { text: '', problem: 'is not a readable regular file' }) });
    }
    const onOutsideLink = (abs) => {
        const display = toDisplay(absRoot, abs);
        // A linked folder has no kind of its own: ask what a file in it would be.
        const kind = classify(display) ?? classify(`${display}/x.md`) ?? classify(`${display}/settings.json`) ?? (/(^|\/)skills(\/[^/]+)?$/i.test(display) ? 'skill' : null);
        if (kind)
            files.push({ path: abs, display, kind, text: '', problem: 'is a symlink to a location outside the repository; its target was not read' });
    };
    walk({ root: absRoot, realRoot, followOutside, onFile: (f) => all.push(f), onOutsideLink }, absRoot);
    const skillRoots = all.filter((f) => path.basename(f).toLowerCase() === 'skill.md').map((f) => path.dirname(f));
    const inSkill = (f) => skillRoots.some((r) => f.startsWith(r + path.sep));
    // A Claude Code plugin is a folder with .claude-plugin/plugin.json; its commands, agents and hook scripts run in the agent.
    const pluginRoots = all
        .filter((f) => /[\\/]\.claude-plugin[\\/]plugin\.json$/i.test(f))
        .map((f) => path.dirname(path.dirname(f)));
    const pluginOf = (f) => pluginRoots.find((r) => f.startsWith(r + path.sep));
    for (const abs of all) {
        const rel = toDisplay(absRoot, abs);
        if (npmFiles.has(rel))
            continue;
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
        const content = read(abs, hashFiles);
        if (content)
            files.push({ path: abs, display: rel, kind, ...content });
        else if (hashFiles)
            files.push({ path: abs, display: rel, kind, text: '', problem: 'could not be read' });
    }
    // Imported instructions and scripts started by configs are loaded too, wherever they are in the repository.
    const known = new Set(files.map((f) => f.path));
    let budget = MAX_REFERENCES;
    for (let i = 0; i < files.length; i++) {
        if (files[i].kind === 'npm-metadata')
            continue;
        for (const ref of references(files[i], absRoot)) {
            if (known.has(ref.path) || !inside(absRoot, ref.path))
                continue;
            known.add(ref.path);
            const ext = path.extname(ref.path).toLowerCase();
            if (ref.kind === 'skill-script' && ext && !SCRIPT_EXT.has(ext))
                continue;
            const target = realpath(ref.path);
            if (!target || (!followOutside && !inside(realRoot, target)))
                continue;
            const content = read(ref.path, hashFiles);
            if (!content || (!hashFiles && ref.kind === 'instructions' && content.problem))
                continue;
            if (budget-- <= 0)
                break;
            files.push({ path: ref.path, display: toDisplay(absRoot, ref.path), kind: ref.kind, ...content });
        }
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
        const content = read(p);
        if (!content)
            return [];
        const kind = classify(tilde(p)) ?? guessKind(p);
        return [{ path: p, display: tilde(p), kind, ...content }];
    }
    return discover(p, { followOutside: true }).map((f) => {
        const display = tilde(f.path);
        // Files directly in ~/.claude/commands or ~/.claude/agents are instructions even without the folder prefix.
        return { ...f, display, kind: classify(display) ?? f.kind };
    });
}
