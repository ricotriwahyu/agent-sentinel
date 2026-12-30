import { REMEDIATION, RULE_BY_ID } from '../rules.js';
import type { ScanResult } from '../scan.js';
import { printable } from '../text-rules.js';
import { SEVERITIES, type Severity } from '../types.js';

// All dynamic text goes in text nodes. No scripts, external resources or raw source snippets.
const escape = (value: string) => printable(value).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

export function renderHtml(result: ScanResult, counts: Record<Severity, number>, warning: string | null): string {
  const levels = [...SEVERITIES].reverse();
  const top = levels.find((level) => counts[level]);
  const stats = levels.map((level) => {
    const value = `<strong>${counts[level]}</strong>${level}`;
    return counts[level] ? `<a class="${level}" href="#${level}">${value}</a>` : `<span>${value}</span>`;
  }).join('');
  const groups = levels.filter((level) => counts[level]).map((level) => {
    const rows = result.findings.filter((f) => f.severity === level).map((f) => {
      const rule = RULE_BY_ID.get(f.ruleId);
      // Command and endpoint messages may include private arguments or query strings.
      const message = ['AS007', 'AS008', 'AS009', 'AS012', 'AS014', 'AS016'].includes(f.ruleId) && rule ? rule.summary : f.message;
      return `<article><div><b>${escape(f.ruleId)}</b> ${escape(rule?.name ?? '')}</div>
        <code>${escape(f.file)}:${f.line}:${f.column}</code><p>${escape(message)}</p>
        <aside><strong>Suggested fix</strong> ${escape(REMEDIATION[f.ruleId] ?? 'Review manually.')}</aside></article>`;
    }).join('');
    return `<section id="${level}" class="${level}"><h2>${level} · ${counts[level]}</h2>${rows}</section>`;
  }).join('');
  const scope = result.files.filter((f) => f.kind === 'npm-metadata').length;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Security report · agent-sentinel</title>
<style>
*{box-sizing:border-box}body{margin:0;color:#182b3b;background:#f3f6f8;font:16px/1.55 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:960px;margin:auto;padding:36px 20px}header{background:#102537;color:#f3fcff;padding:clamp(20px,4vw,40px);border-radius:18px}
header b{font:700 16px monospace;color:#77ead1}h1{font-size:clamp(26px,5vw,42px);margin:20px 0 6px;line-height:1.15}header p{margin:6px 0;color:#c7dbe8}
nav{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-top:20px}nav>*{padding:14px;border-top:4px solid var(--tone,#cad3dc);color:#596976;background:white;border-radius:8px;text-transform:capitalize}
nav strong{display:block;font-size:25px}a{color:var(--tone);text-underline-offset:4px}a:focus-visible{outline:3px solid #007886}
.critical{--tone:#b31943}.high{--tone:#a43b00}.medium{--tone:#845400}.low{--tone:#006383}.info{--tone:#5642a0}
h2{font-size:20px;color:var(--tone);text-transform:capitalize;margin:30px 0 10px}article{margin:12px 0;padding:20px;background:#fff;border:1px solid #dce4ea;border-radius:12px;break-inside:avoid}
article div{font-weight:650}article b{color:var(--tone);margin-right:6px}code,footer{color:#51657a;font-size:14px}aside{background:#edf8f6;padding:12px 16px;border-radius:8px}aside strong{color:#156257;margin-right:8px}
footer{margin-top:26px}.warn{border-left:4px solid #b64c00;background:#fff2df;padding:12px}
@media(max-width:600px){nav{grid-template-columns:repeat(2,1fr)}nav>*{padding:8px 12px}main{padding:14px}article{padding:15px}}
@media print{header,header p,header b{background:white;color:black}main{padding:0}nav a{text-decoration:none}}
</style></head><body><main><header><b>agent-sentinel / offline scan</b><h1>Security report</h1>
<p>${result.files.length - scope} agent files · ${scope} npm files · ${result.findings.length} reported findings</p>
<p>${top ? `Highest reported severity: ${top}` : result.files.length ? 'No findings reported' : 'No files scanned'}</p></header>
<nav aria-label="Jump to severity">${stats}</nav>
<p>${result.suppressed} suppressed · ${result.baselined} in baseline</p>${warning ? `<p class="warn">${escape(warning)}</p>` : ''}
${groups}<footer>Static checks only. Review the original files and any skipped or suppressed findings before trusting a repository.</footer>
</main></body></html>`;
}
