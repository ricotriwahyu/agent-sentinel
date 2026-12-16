#!/usr/bin/env node
import fs from 'node:fs';
import { parseArgs } from 'node:util';
import { scanPaths, loadIgnoreConfig } from './scan.js';
import { RULES } from './rules.js';
import { SEVERITIES, severityRank, type Severity } from './types.js';
import * as report from './report/index.js';

const HELP = `agent-sentinel ${report.VERSION}
Offline security scanner for AI agent files: MCP configs, Claude Code settings and hooks,
skills, CLAUDE.md / AGENTS.md / Cursor rules. Never executes or downloads anything.

Usage
  agent-sentinel [paths...] [options]

Options
  --user               also scan your user-level configs (~/.claude, Claude Desktop, Cursor, ...)
  -f, --format <fmt>   text (default), json, sarif, markdown
  -o, --output <file>  write the report to a file instead of stdout
  --fail-on <sev>      exit 1 if any finding is at least this severity:
                       ${SEVERITIES.join(', ')}, none (default: high)
  --ignore <ids>       comma-separated rule IDs to skip, e.g. AS008,AS012
  --no-color           plain text output
  --list-rules         print all rules
  -v, --version
  -h, --help

Suppress a single finding with a comment on the same or previous line:
  agent-sentinel-ignore AS008

Examples
  npx github:ricotriwahyu/agent-sentinel .
  npx github:ricotriwahyu/agent-sentinel --user
  agent-sentinel . --format sarif -o agent-sentinel.sarif --fail-on none
`;

function main(argv: string[]): number {
  let values;
  let positionals: string[];
  try {
    ({ values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        user: { type: 'boolean', default: false },
        format: { type: 'string', short: 'f', default: 'text' },
        output: { type: 'string', short: 'o' },
        'fail-on': { type: 'string', default: 'high' },
        ignore: { type: 'string' },
        'no-color': { type: 'boolean', default: false },
        'list-rules': { type: 'boolean', default: false },
        version: { type: 'boolean', short: 'v', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    }));
  } catch (error) {
    process.stderr.write(`${(error as Error).message}\n\n${HELP}`);
    return 2;
  }

  if (values.help) return void process.stdout.write(HELP), 0;
  if (values.version) return void process.stdout.write(`${report.VERSION}\n`), 0;
  if (values['list-rules']) {
    for (const r of RULES) process.stdout.write(`${r.id}  ${r.severity.padEnd(8)} ${r.name.padEnd(24)} ${r.summary}\n`);
    return 0;
  }

  const format = values.format!;
  if (!['text', 'json', 'sarif', 'markdown'].includes(format)) {
    process.stderr.write(`Unknown format "${format}". Use text, json, sarif or markdown.\n`);
    return 2;
  }
  const failOn = values['fail-on']!;
  if (failOn !== 'none' && !SEVERITIES.includes(failOn as Severity)) {
    process.stderr.write(`Unknown severity "${failOn}". Use ${SEVERITIES.join(', ')} or none.\n`);
    return 2;
  }

  const paths = positionals.length ? positionals : values.user ? [] : ['.'];
  for (const p of paths) {
    if (!fs.existsSync(p)) {
      process.stderr.write(`Path not found: ${p}\n`);
      return 2;
    }
  }

  const fileIgnore = paths[0] ? loadIgnoreConfig(paths[0]) : undefined;
  const cliRules = values.ignore ? values.ignore.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean) : [];
  const result = scanPaths(paths, {
    user: values.user,
    ignore: { rules: [...(fileIgnore?.rules ?? []), ...cliRules], paths: fileIgnore?.paths ?? [] },
  });

  const color = !values['no-color'] && !values.output && process.stdout.isTTY && !process.env.NO_COLOR;
  const out =
    format === 'json' ? report.json(result) : format === 'sarif' ? report.sarif(result) : format === 'markdown' ? report.markdown(result) : report.text(result, color);

  if (values.output) fs.writeFileSync(values.output, out + '\n');
  else process.stdout.write(out + '\n');

  if (failOn === 'none') return 0;
  const threshold = severityRank(failOn as Severity);
  return result.findings.some((f) => severityRank(f.severity) >= threshold) ? 1 : 0;
}

process.exitCode = main(process.argv.slice(2));
