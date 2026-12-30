import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { AgentFile, Finding } from './types.js';
import { CONFIG_KINDS, severityRank } from './types.js';
import { scanText } from './text-rules.js';
import { scanConfig } from './config-rules.js';
import { scanFrontmatter } from './frontmatter-rules.js';
import { discover, discoverUserPath, userLocations } from './discover.js';
import { integrityFindings, type IntegritySnapshot } from './integrity.js';
import { dependencyFindings } from './dependencies.js';

export interface IgnoreConfig {
  rules?: string[];
  paths?: string[];
}

export interface ScanOptions {
  ignore?: IgnoreConfig;
  /** Disregard inline agent-sentinel-ignore comments, which the author of a scanned file controls. */
  untrusted?: boolean;
  /** Fingerprints of accepted findings (see fingerprint()); matching findings are not reported. */
  baseline?: string[];
  dependencies?: boolean;
  integrity?: IntegritySnapshot;
  hashFiles?: boolean;
}

export interface ScanResult {
  files: AgentFile[];
  findings: Finding[];
  suppressed: number;
  /** How many of the suppressed findings are high or critical. */
  suppressedSevere?: number;
  /** Findings hidden because they are in the baseline. */
  baselined: number;
}

/** Stable ID for a finding that survives unrelated edits: rule + file + message, without line numbers. */
export function fingerprint(f: Finding): string {
  return crypto.createHash('sha256').update(`${f.ruleId}\0${f.file}\0${f.message}`).digest('hex').slice(0, 16);
}

export interface BaselineFile {
  tool: 'agent-sentinel';
  version: 1;
  findings: { fingerprint: string; ruleId: string; file: string; message: string }[];
}

export function makeBaseline(findings: Finding[]): BaselineFile {
  return {
    tool: 'agent-sentinel',
    version: 1,
    findings: findings.map((f) => ({ fingerprint: fingerprint(f), ruleId: f.ruleId, file: f.file, message: f.message })),
  };
}

export function loadBaseline(file: string): string[] {
  const json = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<BaselineFile>;
  if (json.tool !== 'agent-sentinel' || !Array.isArray(json.findings)) throw new Error(`${file} is not an agent-sentinel baseline`);
  return json.findings.map((f) => f.fingerprint);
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

function inlineSuppressed(lines: string[], f: Finding): boolean {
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
  let suppressedSevere = 0;
  const npm = options.dependencies ? dependencyFindings(files) : [];

  for (const file of files) {
    const pathIgnored = ignoredPaths.some((re) => re.test(file.display));
    const lines = file.kind !== 'npm-metadata' && !options.untrusted && INLINE_IGNORE.test(file.text) ? file.text.split('\n') : null;
    const raw = file.kind === 'npm-metadata' ? npm.filter((f) => f.file === file.display)
      : CONFIG_KINDS.has(file.kind) ? scanConfig(file) : [...scanText(file), ...scanFrontmatter(file)];
    if (file.problem) {
      const severity = file.kind === 'skill-script' || file.display.startsWith('~/') ? 'medium' : 'high';
      raw.push({ ruleId: 'AS018', severity, message: `This file ${file.problem}. Review it by hand.`, file: file.display, line: 1, column: 1 });
    }
    const seen = new Set<string>();
    for (const f of raw) {
      const key = `${f.ruleId}:${f.line}:${f.message}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (pathIgnored || ignoredRules.has(f.ruleId) || (lines && inlineSuppressed(lines, f))) {
        suppressed++;
        if (severityRank(f.severity) >= severityRank('high')) suppressedSevere++;
        continue;
      }
      findings.push(f);
    }
  }

  // Baseline entries are consumed one by one, so a second identical finding is still reported.
  const remaining = new Map<string, number>();
  for (const fp of options.baseline ?? []) remaining.set(fp, (remaining.get(fp) ?? 0) + 1);
  let baselined = 0;
  const reported = findings.filter((f) => {
    const fp = fingerprint(f);
    const left = remaining.get(fp) ?? 0;
    if (left === 0) return true;
    remaining.set(fp, left - 1);
    baselined++;
    return false;
  });

  // A repository cannot opt out of comparison with an external trust anchor.
  if (options.integrity) reported.push(...integrityFindings(files, options.integrity));
  reported.sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.file.localeCompare(b.file) || a.line - b.line);
  return { files, findings: reported, suppressed, suppressedSevere, baselined };
}

/** Loads .agent-sentinel.json from the scan root, if present. */
export function loadIgnoreConfig(root: string): IgnoreConfig | undefined {
  const file = path.join(fs.statSync(root).isDirectory() ? root : path.dirname(root), '.agent-sentinel.json');
  if (!fs.existsSync(file)) return undefined;
  let ignore: IgnoreConfig | undefined;
  try {
    ignore = JSON.parse(fs.readFileSync(file, 'utf8'))?.ignore;
  } catch (error) {
    throw new Error(`${file} is not valid JSON: ${(error as Error).message}`);
  }
  const strings = (v: unknown) => v === undefined || (Array.isArray(v) && v.every((s) => typeof s === 'string'));
  if (ignore !== undefined && (typeof ignore !== 'object' || ignore === null || !strings(ignore.rules) || !strings(ignore.paths))) {
    throw new Error(`${file}: "ignore" must look like { "rules": ["AS012"], "paths": ["docs/**"] }`);
  }
  return ignore;
}

/** Every agent file under the given paths, plus user-level configs when user is set. */
export function collectFiles(paths: string[], user = false): AgentFile[] {
  const files: AgentFile[] = [];
  for (const p of paths) files.push(...discover(p));
  if (user) for (const p of userLocations()) files.push(...discoverUserPath(p));
  return files;
}

export function scanPaths(paths: string[], { user = false, ...options }: { user?: boolean } & ScanOptions = {}): ScanResult {
  const hashFiles = !!(options.hashFiles || options.integrity);
  if (!hashFiles && !options.dependencies) return scanFiles(collectFiles(paths, user), options);
  if (user || paths.length !== 1 || !fs.statSync(paths[0]).isDirectory()) throw new Error('Expected one repository directory.');
  if (options.integrity && options.integrity.dependencies !== !!options.dependencies) {
    throw new Error('Use the same --dependencies setting as the trusted snapshot.');
  }
  return scanFiles(discover(paths[0], { hashFiles, dependencies: options.dependencies }), options);
}
