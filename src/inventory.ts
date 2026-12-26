import type { AgentFile } from './types.js';
import { CONFIG_KINDS } from './types.js';
import { collectServers, hookCommands, isPinned, packageSpec, parseConfig } from './config-rules.js';
import { printable } from './text-rules.js';
import { markdownCell, markdownCode } from './report/index.js';

export type InventoryKind = 'mcp-server' | 'hook' | 'plugin' | 'skill' | 'instructions' | 'auto-run';

export interface InventoryItem {
  tool: string;
  kind: InventoryKind;
  name: string;
  file: string;
  detail: string;
}

export interface Inventory {
  files: number;
  items: InventoryItem[];
  /** Config files that could not be parsed (their contents are not listed). */
  unparsed: string[];
}

const TOOLS: [RegExp, string][] = [
  [/(^|\/)\.claude-plugin\/|(^|\/)hooks\/hooks\.json$|(^|\/)\.claude\/plugins\//i, 'Claude Code plugins'],
  [/claude_desktop_config\.json$/i, 'Claude Desktop'],
  [/(^|\/)(\.claude\/|\.claude\.json$|\.mcp\.json$|claude(\.local)?\.md$)/i, 'Claude Code'],
  [/(^|\/)(\.cursor\/|\.cursorrules$|cursor\/user\/)/i, 'Cursor'],
  [/(^|\/)(\.windsurf\/|\.windsurfrules$|\.codeium\/windsurf\/|windsurf\/user\/)/i, 'Windsurf'],
  [/(^|\/)(\.vscode\/|code( - insiders)?\/user\/|\.github\/)/i, 'VS Code / Copilot'],
  [/(^|\/)\.codex\//i, 'Codex'],
  [/(^|\/)(\.gemini\/|gemini\.md$)/i, 'Gemini CLI'],
  [/(^|\/)(\.clinerules|cline_mcp_settings\.json$|mcp_settings\.json$)/i, 'Cline'],
  [/(^|\/)\.kiro\//i, 'Kiro'],
  [/(^|\/)(\.amazonq\/|\.aws\/amazonq\/)/i, 'Amazon Q'],
  [/(^|\/)\.junie\//i, 'Junie'],
  [/(^|\/)\.continue\//i, 'Continue'],
  [/(^|\/)(\.zed|\.config\/zed|zed)\/settings\.json$/i, 'Zed'],
  [/(^|\/)agents\.md$/i, 'AGENTS.md (Codex, Copilot, Cursor, …)'],
];

/** Which agent or editor reads this file, from its path. */
export function toolOf(file: AgentFile): string {
  if (file.kind === 'skill' || file.kind === 'skill-script') return 'Skills';
  for (const [re, tool] of TOOLS) if (re.test(file.display)) return tool;
  return 'Other';
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const short = (s: string, n = 100) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

function frontmatterValue(text: string, key: string): string | undefined {
  const fm = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---/.exec(text);
  if (!fm) return undefined;
  const m = new RegExp(`^${key}[ \\t]*:[ \\t]*(.+)$`, 'm').exec(fm[1]);
  return m?.[1].trim().replace(/^["']|["']$/g, '');
}

/** Lists everything the agent files set up: MCP servers, hooks, plugins, skills and instruction files. Nothing is judged here. */
export function inventory(files: AgentFile[]): Inventory {
  const items: InventoryItem[] = [];
  const unparsed: string[] = [];
  const push = (file: AgentFile, kind: InventoryKind, name: string, detail: string) => items.push({ tool: toolOf(file), kind, name, file: file.display, detail });

  for (const file of files) {
    if (file.kind === 'skill' && /(^|\/)skill\.md$/i.test(file.display)) {
      const tools = frontmatterValue(file.text, 'allowed-tools');
      push(file, 'skill', frontmatterValue(file.text, 'name') ?? file.display.split('/').slice(-2, -1)[0] ?? file.display, tools ? `allowed-tools: ${tools}` : 'no pre-approved tools');
      continue;
    }
    if (file.kind === 'instructions') {
      const n = file.text.split('\n').length;
      push(file, 'instructions', file.display.split('/').pop()!, `${n} line${n === 1 ? '' : 's'}`);
      continue;
    }
    if (!CONFIG_KINDS.has(file.kind)) continue;

    let json: unknown;
    try {
      json = parseConfig(file);
    } catch {
      unparsed.push(file.display);
      continue;
    }
    if (!isObject(json)) continue;

    if (/(^|\/)\.gemini\/settings\.json$/i.test(file.display)) for (const c of hookCommands(json.hooks)) push(file, 'hook', c.where.replace(/^hooks\./, ''), short(c.command ?? `POST ${c.url}`));
    for (const s of collectServers(json)) {
      const args = Array.isArray(s.args) ? s.args.map(String) : [];
      let detail: string;
      if (s.command) {
        const pkg = packageSpec(s.command, args);
        detail = `stdio: ${short([s.command, ...args].join(' '))}${pkg?.spec ? (isPinned(pkg.spec) ? ' (pinned)' : ' (unpinned)') : ''}`;
      } else if (typeof s.url === 'string') detail = `remote: ${s.url}`;
      else detail = 'no command or url';
      push(file, 'mcp-server', s.name, detail);
    }

    const hooks: { where: string; target: string }[] = [];
    const addHooks = (h: unknown) => {
      for (const c of hookCommands(h)) hooks.push({ where: c.where.replace(/^hooks\./, ''), target: c.command ?? `POST ${c.url}` });
    };
    if (file.kind === 'claude-settings') {
      addHooks(json.hooks);
      for (const key of ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper']) {
        if (typeof json[key] === 'string') hooks.push({ where: key, target: json[key] as string });
      }
      if (isObject(json.statusLine) && typeof json.statusLine.command === 'string') hooks.push({ where: 'statusLine', target: json.statusLine.command });
    }
    if (file.kind === 'hooks-config') addHooks(isObject(json.hooks) ? json.hooks : json);
    if (file.kind === 'plugin-manifest' && isObject(json.hooks)) addHooks(isObject(json.hooks.hooks) ? json.hooks.hooks : json.hooks);
    if (file.kind === 'codex-config' && Array.isArray(json.notify)) hooks.push({ where: 'notify', target: json.notify.map(String).join(' ') });
    // One row per command, listing every event that runs it.
    const byTarget = new Map<string, string[]>();
    for (const h of hooks) byTarget.set(h.target, [...new Set([...(byTarget.get(h.target) ?? []), h.where])]);
    for (const [target, events] of byTarget) push(file, 'hook', events.join(', '), short(target));

    if (file.kind === 'plugin-manifest') {
      if (Array.isArray(json.plugins)) {
        for (const p of json.plugins) {
          if (!isObject(p)) continue;
          const src = p.source;
          const where = typeof src === 'string' ? src : isObject(src) ? `${src.source ?? '?'}: ${src.repo ?? src.url ?? src.package ?? ''}${src.sha ? ` @${String(src.sha).slice(0, 7)}` : src.ref ? ` #${src.ref}` : ''}` : '?';
          push(file, 'plugin', String(p.name ?? '?'), `marketplace entry, ${where}`);
        }
      } else if (typeof json.name === 'string') {
        push(file, 'plugin', json.name, `plugin manifest${json.version ? ` v${json.version}` : ''}`);
      }
    }

    if (file.kind === 'vscode-tasks' && Array.isArray(json.tasks)) {
      for (const t of json.tasks) {
        if (isObject(t) && isObject(t.runOptions) && t.runOptions.runOn === 'folderOpen') {
          push(file, 'auto-run', String(t.label ?? 'task'), `runs on folder open: ${short(String(t.command ?? ''))}`);
        }
      }
    }
  }

  const order: InventoryKind[] = ['mcp-server', 'hook', 'auto-run', 'plugin', 'skill', 'instructions'];
  items.sort((a, b) => a.tool.localeCompare(b.tool) || order.indexOf(a.kind) - order.indexOf(b.kind) || a.file.localeCompare(b.file) || a.name.localeCompare(b.name));
  return { files: files.length, items, unparsed };
}

const LABEL: Record<InventoryKind, string> = {
  'mcp-server': 'MCP server',
  hook: 'hook',
  'auto-run': 'auto-run',
  plugin: 'plugin',
  skill: 'skill',
  instructions: 'instructions',
};

function counts(inv: Inventory): string {
  const noun: Record<InventoryKind, string> = { 'mcp-server': 'MCP server', hook: 'hook', 'auto-run': 'auto-run task', plugin: 'plugin', skill: 'skill', instructions: 'instruction file' };
  const order: InventoryKind[] = ['mcp-server', 'hook', 'auto-run', 'plugin', 'skill', 'instructions'];
  const parts = order
    .map((k) => [k, inv.items.filter((i) => i.kind === k).length] as const)
    .filter(([, n]) => n > 0)
    .map(([k, n]) => `${n} ${noun[k]}${n === 1 ? '' : 's'}`);
  return `${inv.files} agent files: ${parts.join(', ') || 'nothing configured'}${inv.unparsed.length ? `, ${inv.unparsed.length} unparsed` : ''}`;
}

export function inventoryText(inv: Inventory, color = true): string {
  const paint = (code: string, s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const lines: string[] = [];
  let tool = '';
  for (const i of inv.items) {
    if (i.tool !== tool) {
      tool = i.tool;
      lines.push('', paint('1', tool));
    }
    lines.push(`  ${paint('36', LABEL[i.kind].padEnd(12))} ${printable(i.name)}  ${paint('2', printable(i.file))}`, `  ${' '.repeat(12)} ${printable(i.detail)}`);
  }
  for (const f of inv.unparsed) lines.push('', paint('33', `Could not parse ${printable(f)}; run a scan for details.`));
  lines.push('', counts(inv));
  return lines.join('\n').replace(/^\n/, '');
}

export function inventoryMarkdown(inv: Inventory): string {
  const rows = inv.items.map((i) => `| ${i.tool} | ${LABEL[i.kind]} | ${markdownCell(i.name)} | ${markdownCode(i.file)} | ${markdownCell(i.detail)} |`);
  return `### 🧾 agent-sentinel inventory\n\n${counts(inv)}\n${rows.length ? `\n| Tool | Type | Name | File | Details |\n| --- | --- | --- | --- | --- |\n${rows.join('\n')}\n` : ''}`;
}

export function inventoryJson(inv: Inventory, version: string): string {
  return JSON.stringify({ tool: { name: 'agent-sentinel', version }, ...inv }, null, 2);
}
