import type { ScanResult } from '../scan.js';
import type { Severity } from '../types.js';
import { SEVERITIES } from '../types.js';
import { REMEDIATION, RULES, RULE_BY_ID } from '../rules.js';
import { renderHtml } from './html.js';
import { printable } from '../text-rules.js';

export const VERSION = '1.4.0';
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

/** The repository's own ignore rules can hide an attack, so say when they hide something serious. */
function severeWarning(result: ScanResult): string | null {
  const n = result.suppressedSevere ?? 0;
  if (!n) return null;
  return `${n} high or critical finding${n === 1 ? ' is' : 's are'} suppressed by ignore rules or comments. If you do not trust this repository, scan with --untrusted.`;
}

const COLORS: Record<Severity, string> = { critical: '\x1b[1;37;41m', high: '\x1b[31m', medium: '\x1b[33m', low: '\x1b[36m', info: '\x1b[90m' };
const RESET = '\x1b[0m';
const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';

export function html(result: ScanResult): string {
  return renderHtml(result, counts(result), severeWarning(result));
}

function fileSummary(result: ScanResult): string {
  const npm = result.files.filter((file) => file.kind === 'npm-metadata').length;
  const agents = result.files.length - npm;
  return `${agents} agent file${agents === 1 ? '' : 's'}` + (npm ? ` and ${npm} npm file${npm === 1 ? '' : 's'}` : '');
}

export function text(result: ScanResult, color = true, advice = false): string {
  const paint = (code: string, s: string) => (color ? `${code}${s}${RESET}` : s);
  const lines: string[] = [];
  const byFile = new Map<string, typeof result.findings>();
  for (const f of result.findings) {
    const group = byFile.get(f.file);
    if (group) group.push(f);
    else byFile.set(f.file, [f]);
  }

  for (const [file, findings] of byFile) {
    lines.push('', paint(BOLD, printable(file)));
    for (const f of findings) {
      const sev = paint(COLORS[f.severity], ` ${f.severity.toUpperCase()} `);
      lines.push(`  ${sev} ${f.ruleId} ${RULE_BY_ID.get(f.ruleId)?.name ?? ''} ${paint(DIM, `${f.line}:${f.column}`)}`);
      lines.push(`    ${printable(f.message)}`);
      if (f.snippet) lines.push(paint(DIM, `    > ${printable(f.snippet)}`));
      if (advice && REMEDIATION[f.ruleId]) lines.push(`    Fix: ${REMEDIATION[f.ruleId]}`);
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
    `Scanned ${fileSummary(result)}: ` +
      (result.findings.length ? summary : paint('\x1b[32m', 'no findings')) +
      hidden(result, (s) => paint(DIM, s)),
  );
  const warning = severeWarning(result);
  if (warning) lines.push(paint('\x1b[33m', `Warning: ${warning}`));
  return lines.join('\n').replace(/^\n/, '');
}

export function json(result: ScanResult): string {
  return JSON.stringify(
    {
      tool: { name: 'agent-sentinel', version: VERSION },
      summary: { files: result.files.length, findings: result.findings.length, suppressed: result.suppressed, suppressedSevere: result.suppressedSevere ?? 0, baselined: result.baselined, bySeverity: counts(result) },
      files: result.files.map((f) => ({ path: f.display, kind: f.kind })),
      findings: result.findings.map((f) => ({ ...f, remediation: REMEDIATION[f.ruleId] })),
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
                help: { text: `${r.summary} (${r.owasp})\n\nFix: ${REMEDIATION[r.id]}` },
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
    return `::${ANNOTATION[f.severity]} file=${escProp(file)},line=${f.line},col=${f.column},title=${escProp(title)}::${escData(f.message.split('\n').map(printable).join('\n'))}`;
  });
  const c = counts(result);
  const summary = SEVERITIES.slice()
    .reverse()
    .filter((s) => c[s])
    .map((s) => `${c[s]} ${s}`)
    .join(', ');
  lines.push(`agent-sentinel: scanned ${fileSummary(result)}, ${result.findings.length ? summary : 'no findings'}${hidden(result, (s) => s)}`);
  const warning = severeWarning(result);
  if (warning) lines.push(`::warning title=agent-sentinel::${escData(warning)}`);
  return lines.join('\n');
}

/** Escapes text from scanned files for a markdown table cell, so it cannot add links, images or HTML. */
export const markdownCell = (s: string): string => printable(s).replace(/[\\`|[\]*_]/g, '\\$&').replace(/</g, '&lt;');
/** Same for a code span, where backslash escapes do not work. */
export const markdownCode = (s: string): string => `\`${printable(s).replace(/`/g, "'").replace(/\|/g, '\\|')}\``;

const ICON: Record<Severity, string> = { critical: '🟥', high: '🟧', medium: '🟨', low: '🟦', info: '⬜' };

/** GitHub-flavoured markdown, e.g. for $GITHUB_STEP_SUMMARY or a PR comment. */
export function markdown(result: ScanResult): string {
  const c = counts(result);
  const head = `### 🛡️ agent-sentinel\n\nScanned **${fileSummary(result)}**: ${
    result.findings.length
      ? SEVERITIES.slice()
          .reverse()
          .filter((s) => c[s])
          .map((s) => `${ICON[s]} ${c[s]} ${s}`)
          .join(' · ')
      : '✅ no findings'
  }${hidden(result, (s) => s)}\n${severeWarning(result) ? `\n> ⚠️ ${severeWarning(result)}\n` : ''}`;
  if (!result.findings.length) return head;
  const rows = result.findings.map((f) => `| ${ICON[f.severity]} ${f.severity} | ${f.ruleId} | ${markdownCode(`${f.file}:${f.line}`)} | ${markdownCell(f.message)}<br>**Fix:** ${markdownCell(REMEDIATION[f.ruleId] ?? 'Review manually.')} |`);
  return `${head}\n| Severity | Rule | Location | Finding |\n| --- | --- | --- | --- |\n${rows.join('\n')}\n`;
}
