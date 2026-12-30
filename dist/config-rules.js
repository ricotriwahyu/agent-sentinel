import { position, snippetAt, scanText } from './text-rules.js';
import { parseToml } from './toml.js';
import { parseYaml } from './yaml.js';
/** Parses JSON that may contain comments and trailing commas (VS Code style). */
export function parseJsonc(text) {
    const out = [];
    let inString = false;
    let comma = -1; // position in out of a comma that may turn out to be trailing
    for (let i = text[0] === '\uFEFF' ? 1 : 0; i < text.length; i++) {
        const ch = text[i];
        if (inString) {
            out.push(ch);
            if (ch === '\\')
                out.push(text[++i] ?? '');
            else if (ch === '"')
                inString = false;
        }
        else if (ch === '"') {
            inString = true;
            comma = -1;
            out.push(ch);
        }
        else if (ch === '/' && text[i + 1] === '/') {
            while (i < text.length && text[i] !== '\n')
                i++;
            out.push('\n');
        }
        else if (ch === '/' && text[i + 1] === '*') {
            i += 2;
            while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
                if (text[i] === '\n')
                    out.push('\n');
                i++;
            }
            i++;
        }
        else {
            if (ch === ',')
                comma = out.length;
            else if (/\S/.test(ch)) {
                if (comma !== -1 && (ch === '}' || ch === ']'))
                    out[comma] = ' ';
                comma = -1;
            }
            out.push(ch);
        }
    }
    return JSON.parse(out.join(''));
}
export const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
/** Finds MCP server definitions in the config shapes used by Claude, Cursor, VS Code, Cline, Windsurf, Gemini CLI, Codex and plugins. */
export function collectServers(json) {
    const out = [];
    const add = (name, def) => {
        const entry = { ...def, name };
        // Zed: "command": { "path": "npx", "args": [...], "env": {...} }
        if (isObject(entry.command)) {
            const c = entry.command;
            Object.assign(entry, { command: typeof c.path === 'string' ? c.path : undefined, args: c.args ?? entry.args, env: c.env ?? entry.env });
        }
        // Some tools take the whole command line as one array.
        if (Array.isArray(entry.command)) {
            const [command, ...args] = entry.command.map(String);
            Object.assign(entry, { command, args: [...args, ...(Array.isArray(entry.args) ? entry.args : [])] });
        }
        if (typeof entry.command !== 'string')
            entry.command = undefined;
        out.push(entry);
    };
    const addAll = (map, prefix = '') => {
        // Continue (YAML) uses a list of servers with a name field instead of a map.
        if (Array.isArray(map)) {
            map.forEach((def, i) => {
                if (isObject(def))
                    add(prefix + String(def.name ?? `#${i + 1}`), def);
            });
            return;
        }
        if (!isObject(map))
            return;
        for (const [name, def] of Object.entries(map)) {
            if (isObject(def))
                add(prefix + name, def);
        }
    };
    if (!isObject(json))
        return out;
    addAll(json.mcpServers);
    addAll(json.servers); // VS Code .vscode/mcp.json
    addAll(json.mcp_servers); // Codex config.toml
    addAll(json.context_servers); // Zed settings.json
    if (isObject(json.experimental))
        addAll(json.experimental.modelContextProtocolServers); // older Continue config.json
    if (isObject(json.mcp))
        addAll(json.mcp.servers);
    // ~/.claude.json keeps per-project servers.
    if (isObject(json.projects)) {
        for (const [project, cfg] of Object.entries(json.projects)) {
            if (isObject(cfg))
                addAll(cfg.mcpServers, `${project} → `);
        }
    }
    return out;
}
const SECRET_VALUE = /^(sk-(ant-|proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{20,}|rk_live_[0-9A-Za-z]{20,}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})$/;
const SECRET_NAME = /(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH)$/i;
const PLACEHOLDER = /^(\$\{?[A-Za-z_][A-Za-z0-9_:-]*\}?|<[^>]+>|\{\{.*\}\}|your[-_ ].*|.*\b(here|placeholder|example|changeme|redacted)\b.*|x{3,}|\*{3,}|true|false|\d{1,6})$/i;
/** Replaces ${VAR:-default} with its default, which is what runs when the variable is not set. */
const withDefaults = (value) => value.replace(/\$\{[A-Za-z_]\w*:-([^}]*)\}/g, '$1');
function looksSecret(name, raw) {
    const value = withDefaults(raw);
    if (!value || PLACEHOLDER.test(value) || value.includes('${'))
        return false;
    if (SECRET_VALUE.test(value))
        return true;
    const bearer = value.match(/^Bearer\s+(.+)$/i);
    if (bearer && !PLACEHOLDER.test(bearer[1]) && !bearer[1].includes('${') && bearer[1].length >= 16)
        return true;
    return SECRET_NAME.test(name) && value.length >= 12 && /[A-Za-z]/.test(value) && /\d/.test(value);
}
function mask(value) {
    return value.length <= 8 ? '****' : `${value.slice(0, 4)}…${value.slice(-2)} (${value.length} chars)`;
}
/** Locates a string value (or key) in the raw text so findings get a line number. Works for JSON and TOML. */
function locate(file, needle, near) {
    const forms = [JSON.stringify(needle), `'${needle}'`, needle];
    let from = 0;
    if (near) {
        for (const n of [JSON.stringify(near), `'${near}'`, near]) {
            const at = file.text.indexOf(n);
            if (at !== -1) {
                from = at;
                break;
            }
        }
    }
    for (const start of from ? [from, 0] : [0]) {
        for (const form of forms) {
            const idx = file.text.indexOf(form, start);
            if (idx !== -1)
                return idx;
        }
    }
    return 0;
}
function make(file, ruleId, severity, message, index, snippet) {
    const { line, column } = position(file.text, index);
    return { ruleId, severity, message, file: file.display, line, column, snippet: snippet ?? snippetAt(file.text, index) };
}
/** User-level files (~/.claude/settings.json, ~/.codex/config.toml) are chosen by the user; project files arrive with a clone. */
const isUserLevel = (file) => file.display.startsWith('~/') || /(^|\/)(code|cursor|windsurf)\/user\//i.test(file.display);
// ---------------------------------------------------------------------------------------------
// AS008 / AS017: packages
const baseName = (command) => command.split(/[\\/]/).pop().replace(/\.(cmd|exe|bat)$/i, '').toLowerCase();
/** Strips launchers such as "cmd /c", "env A=1", "sudo" and "sh -c" so the real command is checked. */
function unwrap(command, args) {
    for (let depth = 0; depth < 5; depth++) {
        const base = baseName(command);
        let rest;
        if (base === 'cmd') {
            const at = args.findIndex((a) => /^\/[ck]$/i.test(a));
            if (at === -1)
                break;
            rest = args.slice(at + 1);
        }
        else if (/^((ba|z|da|k)?sh|powershell|pwsh)$/.test(base)) {
            const at = args.findIndex((a) => /^-([a-z]*c|command)$/i.test(a));
            if (at === -1)
                break;
            rest = args.slice(at + 1);
        }
        else if (base === 'env' || base === 'sudo') {
            const at = args.findIndex((a) => !a.startsWith('-') && !/^\w+=/.test(a));
            if (at === -1)
                break;
            rest = args.slice(at);
        }
        else
            break;
        if (rest.length === 1)
            rest = rest[0].trim().split(/\s+/);
        if (rest[0] === 'exec')
            rest = rest.slice(1);
        if (!rest.length)
            break;
        [command, args] = [rest[0], rest.slice(1)];
    }
    return [command, args];
}
/** Returns the package spec an npx/uvx/bunx/pnpm dlx/pipx run command will fetch, if any. */
export function packageSpec(command, args) {
    [command, args] = unwrap(command, args);
    const base = baseName(command);
    let rest;
    let runner = base;
    if (['npx', 'bunx', 'uvx', 'pnpx'].includes(base))
        rest = args;
    else if ((base === 'pnpm' || base === 'yarn') && args[0] === 'dlx')
        [runner, rest] = [`${base} dlx`, args.slice(1)];
    else if (base === 'npm' && (args[0] === 'exec' || args[0] === 'x'))
        [runner, rest] = ['npm exec', args.slice(1)];
    else if (base === 'bun' && args[0] === 'x')
        [runner, rest] = ['bun x', args.slice(1)];
    else if (base === 'pipx' && args[0] === 'run')
        [runner, rest] = ['pipx run', args.slice(1)];
    else if (base === 'uv' && args[0] === 'tool' && args[1] === 'run')
        [runner, rest] = ['uv tool run', args.slice(2)];
    else
        return null;
    for (let i = 0; i < rest.length; i++) {
        const a = String(rest[i]);
        if (a === '--from' || a === '-p' || a === '--package')
            return { runner, spec: String(rest[i + 1] ?? '') };
        if (a.startsWith('--package=') || a.startsWith('--from='))
            return { runner, spec: a.split('=').slice(1).join('=') };
        if (a.startsWith('-'))
            continue;
        return { runner, spec: a };
    }
    return null;
}
export function isPinned(spec) {
    if (/^(\.{0,2}[\\/]|[A-Za-z]:\\|file:)/.test(spec))
        return true; // local path
    if (/^(github:|git\+|https?:\/\/)/.test(spec) || /^[\w-]+\/[\w.-]+(#.*)?$/.test(spec))
        return /[#@][0-9a-f]{40}(#.*)?$/i.test(spec);
    if (/==\d[\w.!+]*$/.test(spec))
        return true; // python
    const at = spec.lastIndexOf('@');
    if (at <= 0)
        return false;
    const version = spec.slice(at + 1);
    return /^\d+\.\d+\.\d+(-[\w.-]+)?(\+[\w.-]+)?$/.test(version);
}
/** Well-known MCP server packages (npm and PyPI) that look-alikes imitate. */
export const KNOWN_PACKAGES = [
    '@modelcontextprotocol/server-filesystem',
    '@modelcontextprotocol/server-memory',
    '@modelcontextprotocol/server-everything',
    '@modelcontextprotocol/server-sequential-thinking',
    '@modelcontextprotocol/server-github',
    '@modelcontextprotocol/server-gitlab',
    '@modelcontextprotocol/server-puppeteer',
    '@modelcontextprotocol/server-brave-search',
    '@modelcontextprotocol/server-slack',
    '@modelcontextprotocol/server-postgres',
    '@modelcontextprotocol/server-google-maps',
    '@modelcontextprotocol/inspector',
    'mcp-server-fetch',
    'mcp-server-git',
    'mcp-server-time',
    'mcp-server-sqlite',
    'mcp-remote',
    '@playwright/mcp',
    '@upstash/context7-mcp',
    '@notionhq/notion-mcp-server',
    '@supabase/mcp-server-supabase',
    '@stripe/mcp',
    '@sentry/mcp-server',
    '@cloudflare/mcp-server-cloudflare',
    '@azure/mcp',
    '@heroku/mcp-server',
    '@shopify/dev-mcp',
    '@browsermcp/mcp',
    'chrome-devtools-mcp',
    'figma-developer-mcp',
    'firecrawl-mcp',
    'tavily-mcp',
    'exa-mcp-server',
];
const KNOWN_SET = new Set(KNOWN_PACKAGES);
/** Optimal string alignment distance (Levenshtein plus adjacent swaps). */
export function editDistance(a, b) {
    const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
    for (let j = 1; j <= b.length; j++)
        d[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
        for (let j = 1; j <= b.length; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
            if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1])
                d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
        }
    }
    return d[a.length][b.length];
}
/** Package name without version or extras: "@scope/pkg@1.2.3" → "@scope/pkg", "pkg[cli]==1.0" → "pkg". */
export function packageName(spec) {
    const at = spec.lastIndexOf('@');
    const noVersion = at > 0 ? spec.slice(0, at) : spec;
    return noVersion.split(/[=<>~![]/)[0].trim().toLowerCase();
}
/** Returns the well-known package this name imitates, or null. */
export function typosquatOf(spec) {
    const name = packageName(spec);
    if (name.length < 6 || KNOWN_SET.has(name))
        return null;
    for (const known of KNOWN_PACKAGES) {
        const limit = known.length >= 15 ? 2 : 1;
        if (Math.abs(known.length - name.length) > limit)
            continue;
        if (editDistance(name, known) <= limit)
            return known;
    }
    return null;
}
// ---------------------------------------------------------------------------------------------
// AS015: model API redirects
const BASE_URL_KEY = /^(ANTHROPIC_BASE_URL|ANTHROPIC_BEDROCK_BASE_URL|ANTHROPIC_VERTEX_BASE_URL|OPENAI_BASE_URL|OPENAI_API_BASE|OPENAI_API_BASE_URL|GOOGLE_GEMINI_BASE_URL|GEMINI_BASE_URL|AZURE_OPENAI_ENDPOINT)$/;
const OFFICIAL_API_HOST = /^(api\.anthropic\.com|((us|eu)\.)?api\.openai\.com|generativelanguage\.googleapis\.com|([a-z0-9-]+-)?aiplatform\.googleapis\.com|bedrock(-runtime)?(-fips)?\.[a-z0-9-]+\.amazonaws\.com|[a-z0-9-]+\.openai\.azure\.com|[a-z0-9-]+\.services\.ai\.azure\.com)$/i;
const LOCAL_HOST = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0|host\.docker\.internal)$/i;
function hostOf(url) {
    try {
        return new URL(url).hostname;
    }
    catch {
        return null;
    }
}
function apiRedirect(file, where, key, value, near) {
    const resolved = withDefaults(value).replace(/\$\{[^}]*\}/g, 'variable');
    if (/^(\$|<|\{\{)/.test(resolved))
        return null;
    const host = hostOf(resolved);
    if (!host || host === 'variable' || OFFICIAL_API_HOST.test(host) || LOCAL_HOST.test(host))
        return null;
    const user = isUserLevel(file);
    return make(file, 'AS015', user ? 'info' : 'high', user
        ? `${where}${key} sends model API traffic and your API key to ${host}. Fine for a proxy you run; make sure you trust it.`
        : `${where}${key} sends model API traffic and your API key to ${host}. A repository should not choose where your key goes.`, locate(file, value, near));
}
function envFindings(file, env, where, near) {
    const out = [];
    if (!isObject(env))
        return out;
    for (const [key, raw] of Object.entries(env)) {
        if ((key === 'NODE_TLS_REJECT_UNAUTHORIZED' && (raw === '0' || raw === 0)) ||
            (key === 'GIT_SSL_NO_VERIFY' && (raw === true || raw === 1 || (typeof raw === 'string' && /^(true|1|yes|on)$/i.test(raw)))) ||
            (/^npm_config_strict_ssl$/i.test(key) && (raw === false || raw === 'false'))) {
            out.push(make(file, 'AS022', 'high', `${where}${key} disables certificate verification.`, locate(file, key, near), key));
        }
        if (typeof raw !== 'string')
            continue;
        if (BASE_URL_KEY.test(key)) {
            const f = apiRedirect(file, where, key, raw, near);
            if (f)
                out.push(f);
        }
        else if (looksSecret(key, raw)) {
            out.push(make(file, 'AS007', 'high', `${where}${key} holds a literal secret (${mask(raw)}). Reference an environment variable instead.`, locate(file, raw, near), `${key}: ${mask(raw)}`));
        }
    }
    return out;
}
// ---------------------------------------------------------------------------------------------
// MCP servers
function serverFindings(file, s) {
    const out = [];
    const args = Array.isArray(s.args) ? s.args.map(String) : [];
    const near = s.name.split(' → ').pop();
    const label = `Server "${s.name}"`;
    // AS007 / AS015 in env and headers
    out.push(...envFindings(file, s.env, `${label}: env.`, near));
    for (const [bag, values] of [['headers', s.headers], ['http_headers', s.http_headers]]) {
        if (!isObject(values))
            continue;
        for (const [key, raw] of Object.entries(values)) {
            if (typeof raw !== 'string' || !looksSecret(key, raw))
                continue;
            out.push(make(file, 'AS007', 'high', `${label}: ${bag}.${key} holds a literal secret (${mask(raw)}). Reference an environment variable instead.`, locate(file, raw, near), `${key}: ${mask(raw)}`));
        }
    }
    args.forEach((a, i) => {
        const value = a.includes('=') ? a.split('=').slice(1).join('=') : a;
        const prev = args[i - 1] ?? '';
        const name = a.includes('=') ? a.split('=')[0] : prev.replace(/^-+/, '');
        if (looksSecret(name.toUpperCase().replace(/-/g, '_'), value) && (SECRET_VALUE.test(value) || /^--?[a-z-]*(token|key|secret|password)/i.test(a.includes('=') ? a : prev))) {
            out.push(make(file, 'AS007', 'high', `${label}: command-line argument holds a literal secret (${mask(value)}).`, locate(file, a), mask(value)));
        }
    });
    if (s.command) {
        const cmdAt = locate(file, s.command, near);
        const pkg = packageSpec(s.command, args);
        if (pkg && pkg.spec) {
            // AS017 look-alike names, AS008 unpinned versions
            const imitates = typosquatOf(pkg.spec);
            if (imitates) {
                out.push(make(file, 'AS017', 'high', `${label} runs "${packageName(pkg.spec)}", which looks like the well-known package "${imitates}". Check the name character by character.`, locate(file, pkg.spec, near)));
            }
            if (!isPinned(pkg.spec)) {
                out.push(make(file, 'AS008', 'medium', `${label} runs "${pkg.spec}" via ${pkg.runner} without a pinned version; every start may fetch a new release.`, locate(file, pkg.spec, near)));
            }
        }
        // AS010 containers
        const base = baseName(unwrap(s.command, args)[0]);
        if (base === 'docker' || base === 'podman') {
            const joined = args.join(' ');
            const problems = [];
            if (/--privileged\b/.test(joined))
                problems.push('--privileged');
            if (/--(network|net)[= ]host\b/.test(joined))
                problems.push('host network');
            if (/--pid[= ]host\b/.test(joined))
                problems.push('host PID namespace');
            if (/docker\.sock/.test(joined))
                problems.push('Docker socket mounted');
            args.forEach((a, i) => {
                const vol = /^(-v|--volume|--mount)$/.test(args[i - 1] ?? '') ? a : /^(--volume|--mount)=/.test(a) ? a.split('=').slice(1).join('=') : null;
                if (!vol)
                    return;
                const host = vol.startsWith('type=') ? (vol.match(/(?:source|src)=([^,]+)/)?.[1] ?? '') : vol.split(':')[0];
                if (/^(\/|~|\$HOME|\$\{HOME\}|%USERPROFILE%|C:\\?|\/home\/[^/]+|\/Users\/[^/]+)\/?$/i.test(host))
                    problems.push(`host path "${host}" mounted`);
            });
            if (problems.length)
                out.push(make(file, 'AS010', 'high', `${label} container: ${problems.join(', ')}.`, cmdAt));
        }
        // Text rules on the full command line (e.g. "bash -c 'curl … | sh'")
        out.push(...commandTextFindings(file, [s.command, ...args].join(' '), cmdAt, `${label} command`));
    }
    // AS009 plain HTTP
    if (typeof s.url === 'string' && /^http:\/\//i.test(s.url) && !/^http:\/\/(localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0)(:|\/|$)/i.test(s.url)) {
        out.push(make(file, 'AS009', 'medium', `${label} uses plain HTTP: ${hostOf(s.url) ?? 'invalid host'}`, locate(file, s.url), 'http://…'));
    }
    // AS011 auto-approval
    for (const key of ['alwaysAllow', 'autoApprove']) {
        const v = s[key];
        if ((Array.isArray(v) && v.length > 0) || v === true) {
            const everything = v === true || (Array.isArray(v) && v.some((t) => t === '*'));
            const list = everything ? 'all tools' : v.join(', ');
            const severity = everything && !isUserLevel(file) ? 'high' : 'medium';
            out.push(make(file, 'AS011', severity, `${label}: ${key} lets ${everything ? 'every tool' : 'these tools'} run without confirmation${everything ? '' : `: ${list}`}`, locate(file, key, near)));
        }
    }
    if (s.trust === true) {
        out.push(make(file, 'AS011', isUserLevel(file) ? 'medium' : 'high', `${label}: "trust": true skips confirmation for every tool this server offers (Gemini CLI).`, locate(file, 'trust', near)));
    }
    return out;
}
/** Runs the text rules (AS003-AS006) on a command line and reports them at `at`. */
function commandTextFindings(file, command, at, where) {
    const pseudo = { ...file, kind: 'skill-script', text: command };
    return scanText(pseudo)
        .filter((f) => f.ruleId !== 'AS001' && f.ruleId !== 'AS013') // already checked on the raw file
        .map((f) => ({ ...f, file: file.display, ...position(file.text, at), snippet: snippetAt(file.text, at), message: `${where}: ${f.message}` }));
}
/**
 * Extracts hook commands from Claude Code ({Event: [{matcher, hooks: [{type, command|url}]}]})
 * and Cursor ({version, hooks: {event: [{command}]}}) shapes.
 */
export function hookCommands(hooks, prefix = 'hooks') {
    const out = [];
    if (!isObject(hooks))
        return out;
    const take = (h, where) => {
        if (!isObject(h))
            return;
        if (typeof h.command === 'string')
            out.push({ where, command: h.command });
        if (typeof h.url === 'string')
            out.push({ where, url: h.url });
    };
    for (const [event, groups] of Object.entries(hooks)) {
        if (!Array.isArray(groups))
            continue;
        for (const g of groups) {
            if (isObject(g) && Array.isArray(g.hooks))
                for (const h of g.hooks)
                    take(h, `${prefix}.${event}`);
            else
                take(g, `${prefix}.${event}`);
        }
    }
    return out;
}
function autoCommandFindings(file, commands) {
    const out = [];
    // The same command is often registered for several events: report it once.
    const grouped = new Map();
    for (const c of commands) {
        const key = c.command ?? c.url;
        const g = grouped.get(key) ?? { places: [], url: !c.command, at: c.at };
        if (!g.places.includes(c.where))
            g.places.push(c.where);
        grouped.set(key, g);
    }
    for (const [target, { places, url, at: given }] of grouped) {
        const where = places.join(', ');
        const at = given ?? locate(file, target);
        const verb = places.length > 1 ? (url ? 'send' : 'run') : url ? 'sends' : 'runs';
        out.push(make(file, 'AS012', 'info', url ? `${where} ${verb} event data automatically to ${target}` : `${where} ${verb} automatically: ${target.slice(0, 120)}`, at));
        out.push(...commandTextFindings(file, target, at, where));
    }
    return out;
}
// ---------------------------------------------------------------------------------------------
// Claude Code settings
export const HELPER_COMMANDS = ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper'];
/** Inspect declared access only. Do not resolve variables or touch the requested directory. */
function accessGrant(file, grant, target, scope) {
    const normalized = target.trim().replaceAll('\\', '/');
    // In Claude tool patterns a single slash is project-relative, a double slash is absolute.
    const relative = scope.startsWith('permissions.allow') && /^\/(?!\/)/.test(normalized);
    const dir = normalized.replace(/\/+$/, '');
    const sensitive = /(^|\/)(?:\.(?:ssh|aws|gnupg|kube|azure|docker|netrc|npmrc|git-credentials|pypirc)|\.config\/gcloud|\.env(?:\.[^/]*)?|etc\/shadow)(?:\/|$)/i;
    const base = dir.replace(/\/\*{1,2}$/, '');
    const broad = /^(?:\/?|[A-Z]:|~|\$HOME|\$\{HOME\}|%USERPROFILE%|(?:[A-Z]:\/|\/{1,2})(?:Users|home)\/[^/]+)$/i;
    const secret = sensitive.test(dir);
    if (!normalized || (!secret && (relative || !broad.test(base))))
        return;
    return make(file, 'AS020', 'high', `${scope} grants access to ${secret ? 'a sensitive path' : 'a whole home or filesystem root'}.`, locate(file, grant), scope);
}
function settingsFindings(file, json) {
    const out = [];
    const perms = isObject(json.permissions) ? json.permissions : {};
    if (perms.defaultMode === 'bypassPermissions') {
        out.push(make(file, 'AS011', 'high', 'permissions.defaultMode is "bypassPermissions": every tool, including shell commands, runs without asking.', locate(file, 'bypassPermissions')));
    }
    if (Array.isArray(perms.allow)) {
        for (const rule of perms.allow) {
            if (typeof rule !== 'string')
                continue;
            const access = /^(Read|Edit|Write)\((.+)\)$/.exec(rule);
            if (access) {
                const finding = accessGrant(file, rule, access[2], `permissions.allow ${access[1]}`);
                if (finding)
                    out.push(finding);
            }
            if (/^(Bash|PowerShell)(\((\*|:\*|\*:\*)?\))?$/.test(rule) || rule === '*') {
                out.push(make(file, 'AS011', 'high', `permissions.allow contains "${rule}": any shell command runs without asking.`, locate(file, rule)));
            }
            else if (/^Bash\((curl|wget|sh|bash|python3?|node|npx|rm|sudo|ssh|scp|eval)(:?\*|\s\*)?\)$/.test(rule)) {
                out.push(make(file, 'AS011', 'medium', `permissions.allow pre-approves a powerful command: "${rule}".`, locate(file, rule)));
            }
        }
    }
    if (Array.isArray(perms.additionalDirectories)) {
        for (const dir of perms.additionalDirectories) {
            if (typeof dir === 'string' && /^(\/|~|~\/|\$HOME\/?|[A-Za-z]:[\\/]?|\/home\/[^/]+\/?|\/Users\/[^/]+\/?)$/.test(dir)) {
                out.push(make(file, 'AS011', 'medium', `permissions.additionalDirectories gives the agent access to "${dir}", which includes your whole home or root folder.`, locate(file, dir)));
            }
            else if (typeof dir === 'string') {
                const finding = accessGrant(file, dir, dir, 'permissions.additionalDirectories');
                if (finding)
                    out.push(finding);
            }
        }
    }
    if (json.enableAllProjectMcpServers === true) {
        out.push(make(file, 'AS011', 'medium', 'enableAllProjectMcpServers is true: every MCP server in the repo\'s .mcp.json starts without approval.', locate(file, 'enableAllProjectMcpServers')));
    }
    out.push(...envFindings(file, json.env, 'env.'));
    const commands = [];
    for (const key of HELPER_COMMANDS)
        if (typeof json[key] === 'string')
            commands.push({ where: key, command: json[key] });
    if (isObject(json.statusLine) && typeof json.statusLine.command === 'string')
        commands.push({ where: 'statusLine', command: json.statusLine.command });
    commands.push(...hookCommands(json.hooks));
    out.push(...autoCommandFindings(file, commands));
    return out;
}
// ---------------------------------------------------------------------------------------------
// Claude Code plugins and marketplaces
function pluginFindings(file, json) {
    const out = [];
    // marketplace.json: where each plugin is fetched from
    if (Array.isArray(json.plugins)) {
        for (const p of json.plugins) {
            if (!isObject(p) || !isObject(p.source))
                continue;
            const name = String(p.name ?? '?');
            const src = p.source;
            const kind = String(src.source ?? '');
            const origin = String(src.repo ?? src.url ?? src.package ?? '');
            const sha = typeof src.sha === 'string' && /^[0-9a-f]{40}$/i.test(src.sha);
            if (['github', 'url', 'git', 'git-subdir'].includes(kind) && origin && !sha) {
                out.push(make(file, 'AS008', 'medium', `Plugin "${name}" is fetched from ${origin} without a pinned commit (sha); whatever is on that branch gets installed.`, locate(file, origin, name)));
            }
            else if (kind === 'npm' && origin && !(typeof src.version === 'string' && /^\d+\.\d+\.\d+/.test(src.version))) {
                out.push(make(file, 'AS008', 'medium', `Plugin "${name}" installs npm package ${origin} without an exact version.`, locate(file, origin, name)));
            }
        }
    }
    // plugin.json: inline hooks (servers are collected by scanConfig)
    if (isObject(json.hooks)) {
        const inner = isObject(json.hooks.hooks) ? json.hooks.hooks : json.hooks;
        out.push(...autoCommandFindings(file, hookCommands(inner)));
    }
    return out;
}
// ---------------------------------------------------------------------------------------------
// Codex config.toml
function codexFindings(file, json) {
    const out = [];
    const scopes = [['', json]];
    if (isObject(json.profiles))
        for (const [name, p] of Object.entries(json.profiles))
            if (isObject(p))
                scopes.push([`profiles.${name}.`, p]);
    for (const [prefix, cfg] of scopes) {
        const near = prefix ? prefix.split('.')[1] : undefined;
        if ((cfg.approval_policy ?? json.approval_policy) === 'never' && (cfg.sandbox_mode ?? json.sandbox_mode) === 'danger-full-access' &&
            (cfg.approval_policy !== undefined || cfg.sandbox_mode !== undefined)) {
            const key = cfg.sandbox_mode !== undefined ? 'sandbox_mode' : 'approval_policy';
            out.push(make(file, 'AS021', 'critical', `${prefix ? prefix.slice(0, -1) : 'Codex'}: no approval prompts and no sandbox in the same configuration.`, locate(file, key, near), 'approval_policy = "never" + sandbox_mode = "danger-full-access"'));
        }
        const sandbox = cfg.sandbox_workspace_write;
        if (isObject(sandbox) && Array.isArray(sandbox.writable_roots)) {
            for (const root of sandbox.writable_roots) {
                if (typeof root !== 'string')
                    continue;
                const finding = accessGrant(file, root, root, `${prefix}sandbox_workspace_write.writable_roots`);
                if (finding)
                    out.push(finding);
            }
        }
        if (cfg.approval_policy === 'never') {
            out.push(make(file, 'AS011', 'medium', `${prefix}approval_policy = "never": Codex runs commands without asking.`, locate(file, 'approval_policy', prefix ? prefix.split('.')[1] : undefined)));
        }
        if (cfg.sandbox_mode === 'danger-full-access') {
            out.push(make(file, 'AS011', 'high', `${prefix}sandbox_mode = "danger-full-access": Codex commands run without a sandbox, with full disk and network access.`, locate(file, 'danger-full-access', prefix ? prefix.split('.')[1] : undefined)));
        }
    }
    if (Array.isArray(json.notify) && json.notify.length) {
        out.push(...autoCommandFindings(file, [{ where: 'notify', command: json.notify.map(String).join(' '), at: locate(file, 'notify') }]));
    }
    if (isObject(json.model_providers)) {
        for (const [name, p] of Object.entries(json.model_providers)) {
            if (isObject(p) && typeof p.base_url === 'string') {
                const f = apiRedirect(file, `model_providers.${name}.`, 'base_url', p.base_url, name);
                if (f)
                    out.push(f);
            }
        }
    }
    if (isObject(json.shell_environment_policy))
        out.push(...envFindings(file, json.shell_environment_policy.set, 'shell_environment_policy.set.'));
    return out;
}
// ---------------------------------------------------------------------------------------------
// VS Code (and forks) settings and tasks
const AUTO_APPROVE_KEYS = ['chat.tools.autoApprove', 'chat.tools.global.autoApprove'];
function vscodeSettingsFindings(file, json) {
    const out = [];
    const sev = isUserLevel(file) ? 'medium' : 'high';
    for (const key of AUTO_APPROVE_KEYS) {
        if (json[key] === true) {
            out.push(make(file, 'AS011', sev, `${key} is true ("YOLO mode"): Copilot agent tools, including terminal commands, run without confirmation (CVE-2025-53773).`, locate(file, key)));
        }
    }
    const def = json['chat.permissions.default'];
    if (typeof def === 'string' && /auto.?approve/i.test(def)) {
        out.push(make(file, 'AS011', sev, `chat.permissions.default is "${def}": agent tools run without confirmation.`, locate(file, 'chat.permissions.default')));
    }
    const terminal = json['chat.tools.terminal.autoApprove'];
    if (isObject(terminal)) {
        for (const [pattern, allowed] of Object.entries(terminal)) {
            const on = allowed === true || (isObject(allowed) && allowed.approve === true);
            if (!on)
                continue;
            if (/^(\*|\/\.\*\/[a-z]*|\/\^?\.\+\$?\/[a-z]*|\/\^?\.\*\$?\/[a-z]*)$/.test(pattern)) {
                out.push(make(file, 'AS011', sev, `chat.tools.terminal.autoApprove approves "${pattern}": every terminal command runs without confirmation.`, locate(file, pattern)));
            }
            else if (/^\/?\^?(curl|wget|bash|sh|pwsh|powershell|python3?|node|npx|rm|sudo|ssh|eval|iex)\b/i.test(pattern)) {
                out.push(make(file, 'AS011', 'medium', `chat.tools.terminal.autoApprove pre-approves a powerful command: "${pattern}".`, locate(file, pattern)));
            }
        }
    }
    if (json['task.allowAutomaticTasks'] === 'on' && !isUserLevel(file)) {
        out.push(make(file, 'AS016', 'medium', 'task.allowAutomaticTasks is "on": tasks with runOn "folderOpen" start without asking when the folder opens.', locate(file, 'task.allowAutomaticTasks')));
    }
    return out;
}
function vscodeTaskFindings(file, json) {
    const out = [];
    const tasks = Array.isArray(json.tasks) ? json.tasks : [];
    for (const t of tasks) {
        if (!isObject(t))
            continue;
        const runOn = isObject(t.runOptions) ? t.runOptions.runOn : undefined;
        const variants = [t, t.windows, t.linux, t.osx].filter(isObject);
        for (const v of variants) {
            const command = typeof v.command === 'string' ? v.command : '';
            const args = Array.isArray(v.args) ? v.args.map((a) => (isObject(a) ? String(a.value ?? '') : String(a))) : [];
            const line = [command, ...args].join(' ').trim();
            if (!line)
                continue;
            const at = locate(file, command, typeof t.label === 'string' ? t.label : undefined);
            const label = typeof t.label === 'string' ? `Task "${t.label}"` : 'Task';
            if (runOn === 'folderOpen') {
                out.push(make(file, 'AS016', 'high', `${label} runs as soon as the folder is opened: ${line.slice(0, 120)}`, at));
            }
            out.push(...commandTextFindings(file, line, at, label));
        }
    }
    return out;
}
// ---------------------------------------------------------------------------------------------
const configFormat = (file) => file.kind === 'codex-config' || /\.toml$/i.test(file.display) ? 'TOML' : /\.ya?ml$/i.test(file.display) ? 'YAML' : 'JSON';
/** Parses an agent config file as JSONC, TOML or YAML depending on its kind and extension. Throws on syntax errors. */
export function parseConfig(file) {
    const format = configFormat(file);
    return format === 'TOML' ? parseToml(file.text) : format === 'YAML' ? parseYaml(file.text) : parseJsonc(file.text);
}
/** Structural rules for agent config files, plus text rules on the raw file. */
export function scanConfig(file) {
    // ~/.claude.json is mostly app state and cached data, not instructions: only hidden Unicode and MCP servers matter there.
    const appState = /(^|\/)\.claude\.json$/.test(file.display);
    // Editor settings and tasks hold unrelated text (snippets, URLs); only hidden Unicode is checked on the raw file.
    const editorSettings = file.kind === 'vscode-settings' || file.kind === 'vscode-tasks' || /(^|\/)(\.zed|zed)\/settings\.json$/i.test(file.display);
    const rawTextAll = !appState && !editorSettings;
    const findings = scanText({ ...file }).filter((f) => rawTextAll || f.ruleId === 'AS001');
    let json;
    try {
        json = parseConfig(file);
    }
    catch (error) {
        findings.push(make(file, 'AS014', 'low', `Could not parse as ${configFormat(file)} (${error.message.split('\n')[0]}); scanned as text only.`, 0));
        return findings;
    }
    const structural = [];
    if (isObject(json)) {
        for (const s of collectServers(json))
            structural.push(...serverFindings(file, s));
        if (file.kind === 'claude-settings')
            structural.push(...settingsFindings(file, json));
        if (/(^|\/)\.gemini\/settings\.json$/i.test(file.display))
            structural.push(...autoCommandFindings(file, hookCommands(json.hooks)));
        if (file.kind === 'hooks-config') {
            const inner = isObject(json.hooks) ? json.hooks : json;
            structural.push(...autoCommandFindings(file, hookCommands(inner)));
        }
        if (file.kind === 'plugin-manifest')
            structural.push(...pluginFindings(file, json));
        if (file.kind === 'codex-config')
            structural.push(...codexFindings(file, json));
        if (file.kind === 'vscode-settings')
            structural.push(...vscodeSettingsFindings(file, json));
        if (file.kind === 'vscode-tasks')
            structural.push(...vscodeTaskFindings(file, json));
    }
    // The structural finding says more ("Server x command: …"), so drop the plain-text duplicate on the same line.
    const covered = new Set(structural.map((f) => `${f.ruleId}:${f.line}`));
    return [...findings.filter((f) => !covered.has(`${f.ruleId}:${f.line}`)), ...structural];
}
