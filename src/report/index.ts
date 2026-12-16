import type { ScanResult } from '../scan.js';
import type { Severity } from '../types.js';
import { SEVERITIES } from '../types.js';
import { RULES, RULE_BY_ID } from '../rules.js';

export const VERSION = '1.2.0';
export const HOMEPAGE = 'https://github.com/ricotriwahyu/agent-sentinel';

export function counts(result: ScanResult): Record<Severity, number> {
  const c = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of result.findings) c[f.severity]++;
  return c;
}

/** " (2 suppressed, 5 in baseline)" or "" when nothing was hidden. */
function hidden(result: ScanResult, style: (s: string) => string): string {
  const parts = [result.suppressed ? `${result.suppressed} suppressed` : '', result.baselined ? `${result.baselined} in baseline` : ''].filter(Boolean);
  return parts.length ? style(` (${parts.join(', ')})`) : '';
}

const COLORS: Record<Severity, string> = { critical: '\x1b[1;37;41m', high: '\x1b[31m', medium: '\x1b[33m', low: '\x1b[36m', info: '\x1b[90m' };
const RESET = '\x1b[0m';
const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';

export function text(result: ScanResult, color = true): string {
  const paint = (code: string, s: string) => (color ? `${code}${s}${RESET}` : s);
  const lines: string[] = [];
  const byFile = new Map<string, typeof result.findings>();
  for (const f of result.findings) byFile.set(f.file, [...(byFile.get(f.file) ?? []), f]);

  for (const [file, findings] of byFile) {
    lines.push('', paint(BOLD, file));
    for (const f of findings) {
      const sev = paint(COLORS[f.severity], ` ${f.severity.toUpperCase()} `);
      lines.push(`  ${sev} ${f.ruleId} ${RULE_BY_ID.get(f.ruleId)?.name ?? ''} ${paint(DIM, `${f.line}:${f.column}`)}`);
      lines.push(`    ${f.message}`);
      if (f.snippet) lines.push(paint(DIM, `    > ${f.snippet}`));
    }
  }

  const c = counts(result);
  const summary = SEVERITIES.slice()
    .reverse()
    .filter((s) => c[s] > 0)
    .map((s) => paint(COLORS[s], `${c[s]} ${s}`))
    .join(', ');
  lines.push(
    '',
    `Scanned ${result.files.length} agent file${result.files.length === 1 ? '' : 's'}: ` +
      (result.findings.length ? summary : paint('\x1b[32m', 'no findings')) +
      hidden(result, (s) => paint(DIM, s)),
  );
  return lines.join('\n').replace(/^\n/, '');
}

export function json(result: ScanResult): string {
  return JSON.stringify(
    {
      tool: { name: 'agent-sentinel', version: VERSION },
      summary: { files: result.files.length, findings: result.findings.length, suppressed: result.suppressed, baselined: result.baselined, bySeverity: counts(result) },
      files: result.files.map((f) => ({ path: f.display, kind: f.kind })),
      findings: result.findings,
    },
    null,
    2,
  );
}

const SARIF_LEVEL: Record<Severity, string> = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
const SECURITY_SEVERITY: Record<Severity, string> = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '1.0' };

/** SARIF 2.1.0, ready for github/codeql-action/upload-sarif. */
export function sarif(result: ScanResult): string {
  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'agent-sentinel',
              version: VERSION,
              informationUri: HOMEPAGE,
              rules: RULES.map((r) => ({
                id: r.id,
                name: r.name,
                shortDescription: { text: r.summary.split('. ')[0].replace(/\.$/, '') },
                fullDescription: { text: r.summary },
                helpUri: `${HOMEPAGE}#${r.id.toLowerCase()}-${r.name}`,
                help: { text: `${r.summary} (${r.owasp})` },
                defaultConfiguration: { level: SARIF_LEVEL[r.severity] },
                properties: { tags: ['security', 'ai-agent', r.owasp], 'security-severity': SECURITY_SEVERITY[r.severity] },
              })),
            },
          },
          results: result.findings.map((f) => ({
            ruleId: f.ruleId,
            ruleIndex: RULES.findIndex((r) => r.id === f.ruleId),
            level: SARIF_LEVEL[f.severity],
            message: { text: f.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file.replace(/^~\//, '') },
                  region: { startLine: f.line, startColumn: f.column },
                },
              },
            ],
            properties: { severity: f.severity },
          })),
        },
      ],
    },
    null,
    2,
  );
}

const ANNOTATION: Record<Severity, string> = { critical: 'error', high: 'error', medium: 'warning', low: 'notice', info: 'notice' };
const escData = (s: string) => s.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escProp = (s: string) => escData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

/** GitHub Actions workflow commands: findings show up as annotations on the PR diff, no code scanning needed. */
export function github(result: ScanResult): string {
  const lines = result.findings.map((f) => {
    const rule = RULE_BY_ID.get(f.ruleId);
    const title = `${f.ruleId} ${rule?.name ?? ''} (${f.severity})`.trim();
    const file = f.file.replace(/^~\//, '');
    return `::${ANNOTATION[f.severity]} file=${escProp(file)},line=${f.line},col=${f.column},title=${escProp(title)}::${escData(f.message)}`;
  });
  const c = counts(result);
  const summary = SEVERITIES.slice()
    .reverse()
    .filter((s) => c[s])
    .map((s) => `${c[s]} ${s}`)
    .join(', ');
  lines.push(`agent-sentinel: scanned ${result.files.length} agent files, ${result.findings.length ? summary : 'no findings'}${hidden(result, (s) => s)}`);
  return lines.join('\n');
}

const ICON: Record<Severity, string> = { critical: '🟥', high: '🟧', medium: '🟨', low: '🟦', info: '⬜' };

/** GitHub-flavoured markdown, e.g. for $GITHUB_STEP_SUMMARY or a PR comment. */
export function markdown(result: ScanResult): string {
  const c = counts(result);
  const head = `### 🛡️ agent-sentinel\n\nScanned **${result.files.length}** agent files: ${
    result.findings.length
      ? SEVERITIES.slice()
          .reverse()
          .filter((s) => c[s])
          .map((s) => `${ICON[s]} ${c[s]} ${s}`)
          .join(' · ')
      : '✅ no findings'
  }${hidden(result, (s) => s)}\n`;
  if (!result.findings.length) return head;
  const esc = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');
  const rows = result.findings.map((f) => `| ${ICON[f.severity]} ${f.severity} | ${f.ruleId} | \`${esc(f.file)}:${f.line}\` | ${esc(f.message)} |`);
  return `${head}\n| Severity | Rule | Location | Finding |\n| --- | --- | --- | --- |\n${rows.join('\n')}\n`;
}
