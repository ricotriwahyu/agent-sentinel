import fs from 'node:fs';
import { isObject } from './config-rules.js';
import type { AgentFile, Finding } from './types.js';

export interface IntegritySnapshot {
  tool: 'agent-sentinel';
  version: 1;
  dependencies: boolean;
  sha256: Record<string, string>;
}

const MAX_SNAPSHOT = 5_000_000;

export function writeIntegrity(file: string, files: AgentFile[], dependencies: boolean): void {
  if (files.some((f) => f.problem || !f.sha256)) throw new Error('Cannot snapshot partially scanned files. Review AS018 first.');
  const snapshot: IntegritySnapshot = {
    tool: 'agent-sentinel', version: 1, dependencies,
    sha256: Object.fromEntries(files.map((f) => [f.display, f.sha256!])),
  };
  const data = JSON.stringify(snapshot, null, 2) + '\n';
  if (Buffer.byteLength(data) > MAX_SNAPSHOT) throw new Error('Integrity snapshot exceeds 5 MB.');
  fs.writeFileSync(file, data, { flag: 'wx', mode: 0o600 });
}

export function loadIntegrity(file: string): IntegritySnapshot {
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.size > MAX_SNAPSHOT) throw new Error('Expected a regular integrity snapshot of at most 5 MB.');
  let data: unknown;
  try {
    data = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    throw new Error('Cannot read integrity snapshot as JSON.');
  }
  if (!isObject(data) || data.tool !== 'agent-sentinel' || data.version !== 1 || typeof data.dependencies !== 'boolean' ||
      !isObject(data.sha256) || Object.entries(data.sha256).some(([name, digest]) =>
        !name || /^(?:\/|[a-z]:)|(?:^|\/)\.\.?(?:\/|$)|[\0\r\n]/i.test(name) ||
        typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest))) {
    throw new Error('Invalid agent-sentinel integrity snapshot.');
  }
  return { tool: 'agent-sentinel', version: 1, dependencies: data.dependencies, sha256: data.sha256 as Record<string, string> };
}

/** Only compare names; a snapshot entry must never become an input path. */
export function integrityFindings(files: AgentFile[], expected: IntegritySnapshot): Finding[] {
  const previous = new Map(Object.entries(expected.sha256));
  const findings: Finding[] = [];
  const add = (file: string, message: string) => findings.push({ ruleId: 'AS019', severity: 'high', file, line: 1, column: 1, message });
  for (const f of files) {
    const before = previous.get(f.display);
    if (f.problem || !f.sha256) add(f.display, 'Cannot verify the complete file against the snapshot.');
    else if (!before) add(f.display, 'New file since the trusted snapshot.');
    else if (before !== f.sha256) add(f.display, 'File content differs from the trusted snapshot.');
    previous.delete(f.display);
  }
  for (const name of previous.keys()) add(name, 'File from the trusted snapshot is no longer in the scan.');
  return findings;
}
