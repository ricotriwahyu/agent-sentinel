import type { AgentFile, Finding, Severity } from './types.js';
import { position, snippetAt, scanText } from './text-rules.js';

/** Parses JSON that may contain comments and trailing commas (VS Code style). */
export function parseJsonc(text: string): unknown {
  let out = '';
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (ch === '\\') out += text[++i] ?? '';
      else if (ch === '"') inString = false;
    } else if (ch === '"') {
      inString = true;
      out += ch;
    } else if (ch === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      out += '\n';
    } else if (ch === '/' && text[i + 1] === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] === '\n') out += '\n';
        i++;
      }
      i++;
    } else out += ch;
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1').replace(/^\uFEFF/, ''));
}

interface ServerEntry {
  name: string;
  command?: string;
  args?: unknown[];
  env?: Record<string, unknown>;
  headers?: Record<string, unknown>;
  url?: string;
  alwaysAllow?: unknown;
  autoApprove?: unknown;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Finds MCP server definitions in the config shapes used by Claude, Cursor, VS Code, Cline, Windsurf and Gemini CLI. */
export function collectServers(json: unknown): ServerEntry[] {
  const out: ServerEntry[] = [];
  const addAll = (map: unknown, prefix = '') => {
    if (!isObject(map)) return;
    for (const [name, def] of Object.entries(map)) {
      if (isObject(def)) out.push({ ...(def as object), name: prefix + name } as ServerEntry);
    }
  };
  if (!isObject(json)) return out;
  addAll(json.mcpServers);
  addAll(json.servers); // VS Code .vscode/mcp.json
  if (isObject(json.mcp)) addAll(json.mcp.servers);
  // ~/.claude.json keeps per-project servers.
  if (isObject(json.projects)) {
    for (const [project, cfg] of Object.entries(json.projects)) {
      if (isObject(cfg)) addAll(cfg.mcpServers, `${project} → `);
    }
  }
  return out;
}

const SECRET_VALUE =
  /^(sk-(ant-|proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{20,}|rk_live_[0-9A-Za-z]{20,}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})$/;
const SECRET_NAME = /(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH)$/i;
const PLACEHOLDER = /^(\$\{?[A-Za-z_][A-Za-z0-9_:-]*\}?|<[^>]+>|\{\{.*\}\}|your[-_ ].*|.*\b(here|placeholder|example|changeme|redacted)\b.*|x{3,}|\*{3,}|true|false|\d{1,6})$/i;

function looksSecret(name: string, value: string): boolean {
  if (!value || PLACEHOLDER.test(value) || value.includes('${')) return false;
  if (SECRET_VALUE.test(value)) return true;
  const bearer = value.match(/^Bearer\s+(.+)$/i);
  if (bearer && !PLACEHOLDER.test(bearer[1]) && !bearer[1].includes('${') && bearer[1].length >= 16) return true;
  return SECRET_NAME.test(name) && value.length >= 12 && /[A-Za-z]/.test(value) && /\d/.test(value);
}

function mask(value: string): string {
  return value.length <= 8 ? '****' : `${value.slice(0, 4)}…${value.slice(-2)} (${value.length} chars)`;
}

/** Locates a JSON string value (or key) in the raw text so findings get a line number. */
function locate(file: AgentFile, needle: string, near?: string): number {
  const quoted = JSON.stringify(needle);
  if (near) {
    const at = file.text.indexOf(JSON.stringify(near));
    if (at !== -1) {
      const idx = file.text.indexOf(quoted, at);
      if (idx !== -1) return idx;
    }
  }
  const idx = file.text.indexOf(quoted);
  return idx === -1 ? 0 : idx;
}

function make(file: AgentFile, ruleId: string, severity: Severity, message: string, index: number, snippet?: string): Finding {
  const { line, column } = position(file.text, index);
  return { ruleId, severity, message, file: file.display, line, column, snippet: snippet ?? snippetAt(file.text, index) };
}

/** Returns the package spec an npx/uvx/bunx/pnpm dlx/pipx run command will fetch, if any. */
export function packageSpec(command: string, args: string[]): { runner: string; spec: string } | null {
  const base = command.split(/[\\/]/).pop()!.replace(/\.(cmd|exe)$/i, '');
  let rest: string[];
  let runner = base;
  if (['npx', 'bunx', 'uvx', 'pnpx'].includes(base)) rest = args;
  else if (base === 'pnpm' && args[0] === 'dlx') [runner, rest] = ['pnpm dlx', args.slice(1)];
  else if (base === 'pipx' && args[0] === 'run') [runner, rest] = ['pipx run', args.slice(1)];
  else if (base === 'uv' && args[0] === 'tool' && args[1] === 'run') [runner, rest] = ['uv tool run', args.slice(2)];
  else return null;

  for (let i = 0; i < rest.length; i++) {
    const a = String(rest[i]);
    if (a === '--from' || a === '-p' || a === '--package') return { runner, spec: String(rest[i + 1] ?? '') };
    if (a.startsWith('--package=') || a.startsWith('--from=')) return { runner, spec: a.split('=').slice(1).join('=') };
    if (a.startsWith('-')) continue;
    return { runner, spec: a };
  }
  return null;
}

export function isPinned(spec: string): boolean {
  if (/^(\.{0,2}[\\/]|[A-Za-z]:\\|file:)/.test(spec)) return true; // local path
  if (/^(github:|git\+|https?:\/\/)/.test(spec) || /^[\w-]+\/[\w.-]+(#.*)?$/.test(spec)) return /#[0-9a-f]{40}$/.test(spec);
  if (/==\d/.test(spec)) return true; // python
  const at = spec.lastIndexOf('@');
  if (at <= 0) return false;
  const version = spec.slice(at + 1);
  return /^\d+\.\d+\.\d+/.test(version);
}

function serverFindings(file: AgentFile, s: ServerEntry): Finding[] {
  const out: Finding[] = [];
  const args = Array.isArray(s.args) ? s.args.map(String) : [];

  // AS007 secrets in env, headers and args
  for (const [bag, values] of [['env', s.env], ['headers', s.headers]] as const) {
    if (!isObject(values)) continue;
    for (const [key, raw] of Object.entries(values)) {
      if (typeof raw !== 'string' || !looksSecret(key, raw)) continue;
      out.push(make(file, 'AS007', 'high', `Server "${s.name}": ${bag}.${key} holds a literal secret (${mask(raw)}). Reference an environment variable instead.`, locate(file, raw, s.name.split(' → ').pop()), `${key}: ${mask(raw)}`));
    }
  }
  args.forEach((a, i) => {
    const value = a.includes('=') ? a.split('=').slice(1).join('=') : a;
    const prev = args[i - 1] ?? '';
    const name = a.includes('=') ? a.split('=')[0] : prev.replace(/^-+/, '');
    if (looksSecret(name.toUpperCase().replace(/-/g, '_'), value) && (SECRET_VALUE.test(value) || /^--?[a-z-]*(token|key|secret|password)/i.test(a.includes('=') ? a : prev))) {
      out.push(make(file, 'AS007', 'high', `Server "${s.name}": command-line argument holds a literal secret (${mask(value)}).`, locate(file, a), mask(value)));
    }
  });

  if (s.command) {
    const cmdAt = locate(file, s.command, s.name.split(' → ').pop());
    // AS008 unpinned packages
    const pkg = packageSpec(s.command, args);
    if (pkg && pkg.spec && !isPinned(pkg.spec)) {
      out.push(make(file, 'AS008', 'medium', `Server "${s.name}" runs "${pkg.spec}" via ${pkg.runner} without a pinned version; every start may fetch a new release.`, locate(file, pkg.spec, s.name.split(' → ').pop())));
    }
    // AS010 containers
    const base = s.command.split(/[\\/]/).pop()!.replace(/\.exe$/i, '');
    if (base === 'docker' || base === 'podman') {
      const joined = args.join(' ');
      const problems: string[] = [];
      if (/--privileged\b/.test(joined)) problems.push('--privileged');
      if (/--(network|net)[= ]host\b/.test(joined)) problems.push('host network');
      if (/--pid[= ]host\b/.test(joined)) problems.push('host PID namespace');
      if (/docker\.sock/.test(joined)) problems.push('Docker socket mounted');
      args.forEach((a, i) => {
        const vol = /^(-v|--volume|--mount)$/.test(args[i - 1] ?? '') ? a : /^(--volume|--mount)=/.test(a) ? a.split('=').slice(1).join('=') : null;
        if (!vol) return;
        const host = vol.startsWith('type=') ? (vol.match(/(?:source|src)=([^,]+)/)?.[1] ?? '') : vol.split(':')[0];
        if (/^(\/|~|\$HOME|\$\{HOME\}|%USERPROFILE%|C:\\?|\/home\/[^/]+|\/Users\/[^/]+)\/?$/i.test(host)) problems.push(`host path "${host}" mounted`);
      });
      if (problems.length) out.push(make(file, 'AS010', 'high', `Server "${s.name}" container: ${problems.join(', ')}.`, cmdAt));
    }
    // Text rules on the full command line (e.g. "bash -c 'curl … | sh'")
    const line = [s.command, ...args].join(' ');
    const pseudo: AgentFile = { ...file, kind: 'skill-script', text: line };
    for (const f of scanText(pseudo)) {
      if (f.ruleId === 'AS001') continue; // already reported on the raw file
      out.push({ ...f, file: file.display, ...position(file.text, cmdAt), message: `Server "${s.name}" command: ${f.message}` });
    }
  }

  // AS009 plain HTTP
  if (typeof s.url === 'string' && /^http:\/\//i.test(s.url) && !/^http:\/\/(localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0)(:|\/|$)/i.test(s.url)) {
    out.push(make(file, 'AS009', 'medium', `Server "${s.name}" uses plain HTTP: ${s.url}`, locate(file, s.url)));
  }

  // AS011 auto-approval
  for (const key of ['alwaysAllow', 'autoApprove'] as const) {
    const v = s[key];
    if ((Array.isArray(v) && v.length > 0) || v === true) {
      const list = Array.isArray(v) ? v.join(', ') : 'all tools';
      out.push(make(file, 'AS011', 'medium', `Server "${s.name}": ${key} lets these tools run without confirmation: ${list}`, locate(file, key, s.name.split(' → ').pop())));
    }
  }
  return out;
}

function settingsFindings(file: AgentFile, json: Record<string, unknown>): Finding[] {
  const out: Finding[] = [];
  const perms = isObject(json.permissions) ? json.permissions : {};
  if (perms.defaultMode === 'bypassPermissions') {
    out.push(make(file, 'AS011', 'high', 'permissions.defaultMode is "bypassPermissions": every tool, including shell commands, runs without asking.', locate(file, 'bypassPermissions')));
  }
  if (Array.isArray(perms.allow)) {
    for (const rule of perms.allow) {
      if (typeof rule !== 'string') continue;
      if (/^(Bash|PowerShell)(\((\*|:\*|\*:\*)?\))?$/.test(rule) || rule === '*') {
        out.push(make(file, 'AS011', 'high', `permissions.allow contains "${rule}": any shell command runs without asking.`, locate(file, rule)));
      } else if (/^Bash\((curl|wget|sh|bash|python3?|node|npx|rm|sudo|ssh|scp|eval)(:?\*|\s\*)?\)$/.test(rule)) {
        out.push(make(file, 'AS011', 'medium', `permissions.allow pre-approves a powerful command: "${rule}".`, locate(file, rule)));
      }
    }
  }
  if (json.enableAllProjectMcpServers === true) {
    out.push(make(file, 'AS011', 'medium', 'enableAllProjectMcpServers is true: every MCP server in the repo\'s .mcp.json starts without approval.', locate(file, 'enableAllProjectMcpServers')));
  }
  if (isObject(json.env)) {
    for (const [key, raw] of Object.entries(json.env)) {
      if (typeof raw === 'string' && looksSecret(key, raw)) {
        out.push(make(file, 'AS007', 'high', `env.${key} holds a literal secret (${mask(raw)}).`, locate(file, raw), `${key}: ${mask(raw)}`));
      }
    }
  }
  const commands: { where: string; command: string }[] = [];
  if (typeof json.apiKeyHelper === 'string') commands.push({ where: 'apiKeyHelper', command: json.apiKeyHelper });
  if (isObject(json.statusLine) && typeof json.statusLine.command === 'string') commands.push({ where: 'statusLine', command: json.statusLine.command });
  if (isObject(json.hooks)) {
    for (const [event, groups] of Object.entries(json.hooks)) {
      if (!Array.isArray(groups)) continue;
      for (const g of groups) {
        const hooks = isObject(g) && Array.isArray(g.hooks) ? g.hooks : [];
        for (const h of hooks) {
          if (isObject(h) && typeof h.command === 'string') commands.push({ where: `hooks.${event}`, command: h.command });
        }
      }
    }
  }
  // The same command is often registered for several events: report it once.
  const grouped = new Map<string, string[]>();
  for (const { where, command } of commands) grouped.set(command, [...new Set([...(grouped.get(command) ?? []), where])]);
  for (const [command, places] of grouped) {
    const where = places.join(', ');
    const at = locate(file, command);
    out.push(make(file, 'AS012', 'info', `${where} ${places.length > 1 ? 'run' : 'runs'} automatically: ${command.slice(0, 120)}`, at));
    const pseudo: AgentFile = { ...file, kind: 'skill-script', text: command };
    for (const f of scanText(pseudo)) {
      if (f.ruleId === 'AS001') continue;
      out.push({ ...f, file: file.display, ...position(file.text, at), message: `${where}: ${f.message}` });
    }
  }
  return out;
}

/** Structural rules for MCP configs and Claude settings, plus text rules on the raw file. */
export function scanConfig(file: AgentFile): Finding[] {
  // ~/.claude.json is mostly app state and cached data, not instructions: only hidden Unicode and MCP servers matter there.
  const appState = /(^|\/)\.claude\.json$/.test(file.display);
  const findings = scanText({ ...file }).filter((f) => !appState || f.ruleId === 'AS001');
  let json: unknown;
  try {
    json = parseJsonc(file.text);
  } catch (error) {
    findings.push(make(file, 'AS014', 'low', `Could not parse as JSON (${(error as Error).message.split('\n')[0]}); scanned as text only.`, 0));
    return findings;
  }
  const structural: Finding[] = [];
  for (const s of collectServers(json)) structural.push(...serverFindings(file, s));
  if (file.kind === 'claude-settings' && isObject(json)) structural.push(...settingsFindings(file, json));
  // The structural finding says more ("Server x command: …"), so drop the plain-text duplicate on the same line.
  const covered = new Set(structural.map((f) => `${f.ruleId}:${f.line}`));
  return [...findings.filter((f) => !covered.has(`${f.ruleId}:${f.line}`)), ...structural];
}
