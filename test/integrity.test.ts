import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, test } from 'vitest';
import { scanPaths, scanFiles } from '../src/scan.js';
import { RULES, REMEDIATION } from '../src/rules.js';
import * as report from '../src/report/index.js';
import { makeRepo, FAKE } from './helpers.js';

const roots: string[] = [];
function repo(files: Record<string, string | object>) {
  const root = makeRepo(files);
  roots.push(root);
  return root;
}
afterEach(() => {
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});
const cli = (...args: string[]) => spawnSync(process.execPath, [path.resolve('dist/cli.js'), ...args], { encoding: 'utf8' });

describe('trusted file snapshots', () => {
  test('tracks referenced files and additions, edits and deletions even with ignore rules', () => {
    const root = repo({ 'CLAUDE.md': '@docs/intro.md', 'docs/intro.md': 'Start here.', 'AGENTS.md': 'Conventions' });
    const snapshot = path.join(repo({}), 'trusted.json');
    expect(cli(root, '--write-integrity', snapshot).status).toBe(0);
    expect(fs.readFileSync(snapshot, 'utf8')).not.toContain('Start here.');
    expect(cli(root, '--write-integrity', snapshot).status).toBe(2);
    expect(cli(root, '--integrity', snapshot).status).toBe(0);
    fs.unlinkSync(path.join(root, 'AGENTS.md'));
    fs.writeFileSync(path.join(root, 'docs/intro.md'), 'Revised');
    fs.writeFileSync(path.join(root, 'GEMINI.md'), '<!-- agent-sentinel-ignore -->');
    fs.writeFileSync(path.join(root, '.agent-sentinel.json'), '{"ignore":{"paths":["**"]}}');
    const result = cli(root, '--integrity', snapshot, '-f', 'json');
    expect(result.status).toBe(1);
    expect(JSON.parse(result.stdout).findings).toMatchObject([
      { file: 'AGENTS.md', ruleId: 'AS019', message: expect.stringContaining('no longer') },
      { file: 'docs/intro.md', message: expect.stringContaining('differs') },
      { file: 'GEMINI.md', message: expect.stringContaining('New file') },
    ]);
  });

  test('refuses partial files, invalid input, mismatched scope and ambiguous combinations', () => {
    const root = repo({ 'AGENTS.md': 'a\0b' });
    const snapshot = path.join(repo({}), 'trusted.json');
    expect(cli(root, '--write-integrity', snapshot).status).toBe(2);
    expect(fs.existsSync(snapshot)).toBe(false);
    fs.writeFileSync(path.join(root, 'AGENTS.md'), 'Reviewed');
    expect(cli(root, '--dependencies', '--write-integrity', snapshot).status).toBe(0);
    expect(cli(root, '--integrity', snapshot).status).toBe(2);
    expect(cli(root, '--integrity', snapshot, '--dependencies', '-o', snapshot).status).toBe(2);
    expect(cli('--demo', '--dependencies').status).toBe(2);
    expect(cli(root, root, '--integrity', snapshot).status).toBe(2);
    fs.writeFileSync(snapshot, '{"tool":"agent-sentinel","version":1,"dependencies":false,"sha256":{"../file":"abc"}}');
    expect(cli(root, '--integrity', snapshot).status).toBe(2);
  });
});

describe('permissions and agent environments', () => {
  test('only combines Codex settings within a scope, including inherited settings', () => {
    const root = repo({ '.codex/config.toml': '[profiles.a]\napproval_policy="never"\n[profiles.b]\nsandbox_mode="danger-full-access"' });
    expect(scanPaths([root]).findings.some((f) => f.ruleId === 'AS021')).toBe(false);
    fs.writeFileSync(path.join(root, '.codex/config.toml'), 'approval_policy="never"\n[profiles.ci]\nsandbox_mode="danger-full-access"');
    const result = cli(root, '--fail-on', 'critical', '--advice');
    expect(result.status).toBe(1);
    expect(result.stdout).toContain('AS021');
    expect(result.stdout).toContain('profiles.ci');
    expect(result.stdout).toContain('Fix: Use sandbox_mode');
  });

  test('limits path checks to permission grants and handles Windows paths', () => {
    const root = repo({
      '.claude/settings.json': { permissions: { allow: ['Read(~/.ssh/**)', 'Edit(//**)', 'Read(./docs/**)', 'Read(/**)'], deny: ['Read(.env)'], additionalDirectories: ['C:\\Users\\demo\\.aws'] } },
      '.codex/config.toml': '[sandbox_workspace_write]\nwritable_roots = ["/", "/tmp/project"]',
    });
    expect(scanPaths([root]).findings.filter((f) => f.ruleId === 'AS020')).toHaveLength(4);
  });

  test('checks only disabled verification in supported env settings', () => {
    const root = repo({
      '.claude/settings.json': { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0', GIT_SSL_NO_VERIFY: 'false' } },
      '.mcp.json': { mcpServers: { docs: { env: { npm_config_strict_ssl: 'false', NODE_TLS_REJECT_UNAUTHORIZED: '1' } } } },
      '.codex/config.toml': '[shell_environment_policy.set]\nGIT_SSL_NO_VERIFY = "true"',
    });
    expect(scanPaths([root]).findings.filter((f) => f.ruleId === 'AS022')).toHaveLength(3);
  });
});

describe('offline npm checks', () => {
  const pkg = { dependencies: { docs: '1.0.0' } };
  const digest = 'sha512-' + Buffer.alloc(64, 1).toString('base64');
  const entry = { version: '1.0.0', resolved: 'https://example.invalid/docs.tgz', integrity: digest };
  const project = (packages: object, lockfileVersion = 3) => repo({ 'package.json': pkg, 'package-lock.json': { lockfileVersion, packages: { '': pkg, ...packages } } });
  const check = (root: string) => scanPaths([root], { dependencies: true }).findings;

  test.each([2, 3])('accepts consistent v%i and local workspace links', (version) => {
    expect(check(project({ 'node_modules/docs': entry, 'node_modules/local': { link: true, resolved: 'packages/local' } }, version))).toEqual([]);
  });

  test('checks root pins, transitive transport and SRI shape without disclosing URLs', () => {
    const root = project({
      'node_modules/docs': { ...entry, version: '2.0.0' },
      'node_modules/docs/node_modules/lib': { resolved: `http://example.invalid/file?token=${FAKE.github}`, integrity: 'sha512-AAAA' },
    });
    expect(scanPaths([root]).files).toHaveLength(0);
    const result = check(root);
    expect(result.map((f) => f.ruleId)).toEqual(['AS023', 'AS024', 'AS024']);
    expect(JSON.stringify(result)).not.toContain(FAKE.github);
  });

  test('reports missing or unreadable locks and changed declarations', () => {
    for (const root of [repo({ 'package.json': pkg }), repo({ 'package.json': pkg, 'package-lock.json': '{' }), project({}),
      project({ '': { dependencies: { docs: '^1' } }, 'node_modules/docs': entry }), project({}, 1)]) {
      expect(check(root).some((f) => f.ruleId === 'AS023')).toBe(true);
    }
  });

  test('a different well-formed digest still causes trusted snapshot drift', () => {
    const root = project({ 'node_modules/docs': entry });
    const snapshot = path.join(repo({}), 'trusted.json');
    expect(cli(root, '--dependencies', '--write-integrity', snapshot).status).toBe(0);
    const lock = path.join(root, 'package-lock.json');
    fs.writeFileSync(lock, fs.readFileSync(lock, 'utf8').replace(digest, 'sha512-' + Buffer.alloc(64, 2).toString('base64')));
    expect(check(root)).toEqual([]);
    const verified = cli(root, '--dependencies', '--integrity', snapshot);
    expect(verified.status).toBe(1);
    expect(verified.stdout).toContain('AS019');
  });
});

describe('review reports', () => {
  test('keeps scanned markup inert and hides snippets and secrets in HTML', () => {
    const result = scanFiles([{ kind: 'mcp-config', path: 'x', display: '<script>x</script>.json',
      text: JSON.stringify({ mcpServers: { '<img src=x>': { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0', GITHUB_TOKEN: FAKE.github } } } }) }]);
    const html = report.html(result);
    expect(html).toContain('&lt;script&gt;');
    expect(html).toContain('&lt;img src=x&gt;');
    expect(html).not.toMatch(/<script|<img|<iframe/i);
    expect(html).not.toContain(FAKE.github);
    expect(html).toContain('Highest reported severity: high');
    expect(html).toContain('Suggested fix');
    expect(report.html(scanFiles([]))).toContain('No files scanned');
    for (const rule of RULES) expect(REMEDIATION[rule.id]).toBeTruthy();
    expect(JSON.parse(report.json(result)).findings[0].remediation).toBeTruthy();
  });

  test('writes the HTML report even when the threshold fails', () => {
    const file = path.join(repo({}), 'report.html');
    expect(cli('--demo', '-f', 'html', '-o', file, '--fail-on', 'critical').status).toBe(1);
    expect(fs.readFileSync(file, 'utf8')).toContain('Highest reported severity: critical');
  });
});
