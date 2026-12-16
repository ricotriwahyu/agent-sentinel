import fs from 'node:fs';
import path from 'node:path';
import type { AgentFile, Finding } from './types.js';
import { severityRank } from './types.js';
import { scanText } from './text-rules.js';
import { scanConfig } from './config-rules.js';
import { discover, discoverUserPath, userLocations } from './discover.js';

export interface IgnoreConfig {
  rules?: string[];
  paths?: string[];
}

export interface ScanOptions {
  ignore?: IgnoreConfig;
}

export interface ScanResult {
  files: AgentFile[];
  findings: Finding[];
  suppressed: number;
}

/** Converts a simple glob (*, **, ?) to a RegExp over forward-slash paths. */
export function globToRegExp(glob: string): RegExp {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === '*' && glob[i + 1] === '*') {
      re += glob[i + 2] === '/' ? '(?:.*/)?' : '.*';
      i += glob[i + 2] === '/' ? 2 : 1;
    } else if (ch === '*') re += '[^/]*';
    else if (ch === '?') re += '[^/]';
    else re += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

const INLINE_IGNORE = /agent-sentinel-ignore(?:[: ]+([A-Z0-9, ]+))?/;

function inlineSuppressed(file: AgentFile, f: Finding): boolean {
  const lines = file.text.split('\n');
  for (const n of [f.line - 1, f.line - 2]) {
    const m = lines[n]?.match(INLINE_IGNORE);
    if (!m) continue;
    if (!m[1]) return true;
    if (m[1].split(/[ ,]+/).includes(f.ruleId)) return true;
  }
  return false;
}

export function scanFiles(files: AgentFile[], options: ScanOptions = {}): ScanResult {
  const ignoredRules = new Set(options.ignore?.rules ?? []);
  const ignoredPaths = (options.ignore?.paths ?? []).map(globToRegExp);
  const findings: Finding[] = [];
  let suppressed = 0;

  for (const file of files) {
    if (ignoredPaths.some((re) => re.test(file.display))) continue;
    const raw = file.kind === 'mcp-config' || file.kind === 'claude-settings' ? scanConfig(file) : scanText(file);
    const seen = new Set<string>();
    for (const f of raw) {
      const key = `${f.ruleId}:${f.line}:${f.message}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (ignoredRules.has(f.ruleId) || inlineSuppressed(file, f)) {
        suppressed++;
        continue;
      }
      findings.push(f);
    }
  }

  findings.sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.file.localeCompare(b.file) || a.line - b.line);
  return { files, findings, suppressed };
}

/** Loads .agent-sentinel.json from the scan root, if present. */
export function loadIgnoreConfig(root: string): IgnoreConfig | undefined {
  const file = path.join(fs.statSync(root).isDirectory() ? root : path.dirname(root), '.agent-sentinel.json');
  if (!fs.existsSync(file)) return undefined;
  const json = JSON.parse(fs.readFileSync(file, 'utf8'));
  return json.ignore ?? undefined;
}

export function scanPaths(paths: string[], { user = false, ignore }: { user?: boolean; ignore?: IgnoreConfig } = {}): ScanResult {
  const files: AgentFile[] = [];
  for (const p of paths) files.push(...discover(p));
  if (user) for (const p of userLocations()) files.push(...discoverUserPath(p));
  return scanFiles(files, { ignore });
}
