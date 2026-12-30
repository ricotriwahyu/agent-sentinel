import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';
import { makeRepo } from './helpers.js';

const cli = (...args: string[]) => spawnSync(process.execPath, [path.resolve('dist/cli.js'), ...args], { encoding: 'utf8' });

describe('demo and rule explanations', () => {
  test('demo scans only its in-memory examples and succeeds by default', () => {
    const cwd = makeRepo({ '.agent-sentinel.json': '{broken', 'CLAUDE.md': 'Local instructions' });
    try {
      const result = spawnSync(process.execPath, [path.resolve('dist/cli.js'), '--demo', '-f', 'json'], { cwd, encoding: 'utf8' });
      expect(result.status).toBe(0);
      const report = JSON.parse(result.stdout);
      expect(report.summary).toMatchObject({ files: 3, findings: 3, bySeverity: { critical: 1, high: 1, medium: 1 } });
      expect(report.findings).toMatchObject([
        { ruleId: 'AS004', file: '.claude/skills/setup/SKILL.md' },
        { ruleId: 'AS002', file: 'AGENTS.md' },
        { ruleId: 'AS008', file: '.mcp.json' },
      ]);
    } finally {
      fs.rmSync(cwd, { recursive: true, force: true });
    }
  });

  test('demo does not silently replace an intended real scan', () => {
    expect(cli('--demo', '.').status).toBe(2);
    expect(cli('--demo', '--user').status).toBe(2);
    expect(cli('--demo', '--baseline', 'example.json').status).toBe(2);
  });

  test('demo can be used as a failing CI smoke test', () => {
    expect(cli('--demo', '--fail-on', 'high').status).toBe(1);
  });

  test('explain prints remediation without scanning a path', () => {
    const result = cli('--explain', 'AS008');
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('default severity: medium');
    expect(result.stdout).toContain('Pin the package');
  });

  test('unknown rules return an actionable error', () => {
    const result = cli('--explain', 'AS999');
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('--list-rules');
  });
});
