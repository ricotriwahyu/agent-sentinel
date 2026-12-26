#!/usr/bin/env node
import fs from 'node:fs';
import { parseArgs } from 'node:util';
import { scanPaths, loadIgnoreConfig, loadBaseline, makeBaseline, collectFiles } from './scan.js';
import { inventory, inventoryJson, inventoryMarkdown, inventoryText } from './inventory.js';
import { RULES } from './rules.js';
import { SEVERITIES, severityRank } from './types.js';
import * as report from './report/index.js';
const HELP = `agent-sentinel ${report.VERSION}
Offline security scanner for AI agent files: MCP configs, Claude Code settings, hooks and plugins,
skills, CLAUDE.md / AGENTS.md / Cursor rules and hooks, Codex config.toml, Gemini CLI,
VS Code agent settings and tasks. Never executes or downloads anything.

Usage
  agent-sentinel [paths...] [options]           scan for security issues
  agent-sentinel inventory [paths...] [options] list MCP servers, hooks, plugins, skills and
                                                instruction files without judging them
                                                (formats: text, json, markdown; exit code 0)

Options
  --user               also scan your user-level configs (~/.claude, Claude Desktop, Cursor,
                       Codex, Gemini, VS Code, installed Claude Code plugins)
  -f, --format <fmt>   text (default), json, sarif, markdown, github (Actions annotations)
  -o, --output <file>  write the report to a file instead of stdout
  --fail-on <sev>      exit 1 if any finding is at least this severity:
                       ${SEVERITIES.join(', ')}, none (default: high)
  --ignore <ids>       comma-separated rule IDs to skip, e.g. AS008,AS012
  --untrusted          for repos you do not trust yet: disregard the repo's own .agent-sentinel.json
                       and agent-sentinel-ignore comments
  --baseline <file>    only report findings that are not in this baseline file
  --write-baseline <file>
                       save the current findings as the accepted baseline and exit 0
  --no-color           plain text output
  --list-rules         print all rules
  -v, --version
  -h, --help

Suppress a single finding with a comment on the same or previous line:
  agent-sentinel-ignore AS008

Examples
  npx github:ricotriwahyu/agent-sentinel . --untrusted
  npx github:ricotriwahyu/agent-sentinel --user
  agent-sentinel . --format sarif -o agent-sentinel.sarif --fail-on none
  agent-sentinel . --write-baseline .agent-sentinel-baseline.json
  agent-sentinel . --baseline .agent-sentinel-baseline.json --format github
  agent-sentinel inventory --user
`;
function main(argv) {
    let values;
    let positionals;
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
                untrusted: { type: 'boolean', default: false },
                baseline: { type: 'string' },
                'write-baseline': { type: 'string' },
                'no-color': { type: 'boolean', default: false },
                'list-rules': { type: 'boolean', default: false },
                version: { type: 'boolean', short: 'v', default: false },
                help: { type: 'boolean', short: 'h', default: false },
            },
        }));
    }
    catch (error) {
        process.stderr.write(`${error.message}\n\n${HELP}`);
        return 2;
    }
    if (values.help)
        return void process.stdout.write(HELP), 0;
    if (values.version)
        return void process.stdout.write(`${report.VERSION}\n`), 0;
    if (values['list-rules']) {
        for (const r of RULES)
            process.stdout.write(`${r.id}  ${r.severity.padEnd(8)} ${r.name.padEnd(24)} ${r.summary}\n`);
        return 0;
    }
    const isInventory = positionals[0] === 'inventory';
    if (isInventory)
        positionals = positionals.slice(1);
    const format = values.format;
    if (isInventory && !['text', 'json', 'markdown'].includes(format)) {
        process.stderr.write(`Unknown inventory format "${format}". Use text, json or markdown.\n`);
        return 2;
    }
    if (!['text', 'json', 'sarif', 'markdown', 'github'].includes(format)) {
        process.stderr.write(`Unknown format "${format}". Use text, json, sarif, markdown or github.\n`);
        return 2;
    }
    const failOn = values['fail-on'];
    if (failOn !== 'none' && !SEVERITIES.includes(failOn)) {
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
    if (isInventory) {
        const inv = inventory(collectFiles(paths, values.user));
        const color = !values['no-color'] && !values.output && process.stdout.isTTY && !process.env.NO_COLOR;
        const out = format === 'json' ? inventoryJson(inv, report.VERSION) : format === 'markdown' ? inventoryMarkdown(inv) : inventoryText(inv, color);
        if (values.output)
            fs.writeFileSync(values.output, out + '\n');
        else
            process.stdout.write(out + '\n');
        return 0;
    }
    const fileIgnore = paths[0] && !values.untrusted ? loadIgnoreConfig(paths[0]) : undefined;
    const cliRules = values.ignore ? values.ignore.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean) : [];
    let baseline;
    if (values.baseline && !values['write-baseline']) {
        if (!fs.existsSync(values.baseline)) {
            process.stderr.write(`Baseline not found: ${values.baseline} (create it with --write-baseline)\n`);
            return 2;
        }
        try {
            baseline = loadBaseline(values.baseline);
        }
        catch (error) {
            process.stderr.write(`${error.message}\n`);
            return 2;
        }
    }
    const result = scanPaths(paths, {
        user: values.user,
        untrusted: values.untrusted,
        ignore: { rules: [...(fileIgnore?.rules ?? []), ...cliRules], paths: fileIgnore?.paths ?? [] },
        baseline,
    });
    if (values['write-baseline']) {
        fs.writeFileSync(values['write-baseline'], JSON.stringify(makeBaseline(result.findings), null, 2) + '\n');
        process.stdout.write(`Wrote ${result.findings.length} finding${result.findings.length === 1 ? '' : 's'} to ${values['write-baseline']}\n`);
        return 0;
    }
    const color = !values['no-color'] && !values.output && process.stdout.isTTY && !process.env.NO_COLOR;
    const out = format === 'json'
        ? report.json(result)
        : format === 'sarif'
            ? report.sarif(result)
            : format === 'markdown'
                ? report.markdown(result)
                : format === 'github'
                    ? report.github(result)
                    : report.text(result, color);
    if (values.output)
        fs.writeFileSync(values.output, out + '\n');
    else
        process.stdout.write(out + '\n');
    if (failOn === 'none')
        return 0;
    const threshold = severityRank(failOn);
    return result.findings.some((f) => severityRank(f.severity) >= threshold) ? 1 : 0;
}
try {
    process.exitCode = main(process.argv.slice(2));
}
catch (error) {
    process.stderr.write(`agent-sentinel: ${error.message}\n`);
    process.exitCode = 2;
}
