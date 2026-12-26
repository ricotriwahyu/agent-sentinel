import { CONFIG_KINDS } from './types.js';
/** Offsets where each line starts. Cached because every finding on a file needs them. */
const lineCache = new Map();
function lineStarts(text) {
    let starts = lineCache.get(text);
    if (!starts) {
        starts = [0];
        for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1))
            starts.push(i + 1);
        if (lineCache.size >= 8)
            lineCache.clear();
        lineCache.set(text, starts);
    }
    return starts;
}
export function position(text, index) {
    const starts = lineStarts(text);
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (starts[mid] <= index)
            lo = mid;
        else
            hi = mid - 1;
    }
    return { line: lo + 1, column: index - starts[lo] + 1 };
}
export function snippetAt(text, index) {
    const starts = lineStarts(text);
    const { line, column } = position(text, index);
    const end = line < starts.length ? starts[line] - 1 : text.length;
    // On very long lines, show the part around the match.
    const start = column > 120 ? index - 40 : starts[line - 1];
    return visible(text.slice(start, Math.min(end, start + 400)).trim(), 160);
}
/** Makes text from a scanned file safe to print: no terminal escapes, line breaks or invisible characters. */
export const printable = (s) => visible(s.replace(/[\r\n\t]+/g, ' ')).replace(/[\u0000-\u001f\u007f-\u009f]/g, (ch) => `<U+${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}>`);
/** Makes invisible characters visible as <U+XXXX>; long runs are collapsed to <N hidden chars>. */
export function visible(s, limit = Infinity) {
    if (!HIDDEN.test(s))
        return s.slice(0, limit);
    let out = '';
    let from = 0;
    // Stops at the limit: a crafted file can have a finding, and so a snippet, on every other character.
    for (const m of s.matchAll(HIDDEN_RUN)) {
        out += s.slice(from, m.index);
        if (out.length >= limit)
            break;
        const chars = [...m[0]];
        out += chars.length > 3 ? `<${chars.length} hidden chars>` : chars.map((ch) => `<U+${ch.codePointAt(0).toString(16).toUpperCase()}>`).join('');
        from = m.index + m[0].length;
    }
    return (out + s.slice(from)).slice(0, limit);
}
const isTag = (cp) => cp >= 0xe0000 && cp <= 0xe007f;
const isBidi = (cp) => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x200e || cp === 0x200f || cp === 0x061c;
const isZeroWidth = (cp) => cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0x2060 || cp === 0x180e || cp === 0xfeff;
const isHidden = (cp) => isTag(cp) || isBidi(cp) || isZeroWidth(cp);
const HIDDEN = /[\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;
const HIDDEN_RUN = /[\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]+/gu;
const isScript = (f) => f.kind === 'skill-script';
function make(file, ruleId, severity, message, index) {
    const { line, column } = position(file.text, index);
    return { ruleId, severity, message, file: file.display, line, column, snippet: snippetAt(file.text, index) };
}
/** AS001: hidden Unicode. Consecutive hidden characters are reported once; Unicode tag runs are decoded. */
function hiddenUnicode(file) {
    if (!HIDDEN.test(file.text))
        return [];
    const out = [];
    const chars = [...file.text];
    let offset = 0; // UTF-16 index
    for (let i = 0; i < chars.length;) {
        const cp = chars[i].codePointAt(0);
        if (!isHidden(cp) || (cp === 0xfeff && offset === 0)) {
            offset += chars[i].length;
            i++;
            continue;
        }
        const startOffset = offset;
        let decoded = '';
        let kinds = new Set();
        let count = 0;
        while (i < chars.length && isHidden(chars[i].codePointAt(0))) {
            const c = chars[i].codePointAt(0);
            if (isTag(c)) {
                kinds.add('Unicode tag');
                if (c >= 0xe0020 && c <= 0xe007e)
                    decoded += String.fromCharCode(c - 0xe0000);
            }
            else if (isBidi(c))
                kinds.add('bidirectional control');
            else
                kinds.add('zero-width');
            offset += chars[i].length;
            count++;
            i++;
        }
        // A single zero-width joiner inside emoji sequences is normal.
        if (count === 1 && kinds.has('zero-width') && cp === 0x200d)
            continue;
        const what = [...kinds].join(' + ');
        const message = decoded
            ? `${count} hidden ${what} characters spelling: "${decoded.slice(0, 200)}"`
            : `${count} hidden ${what} character${count > 1 ? 's' : ''}`;
        out.push(make(file, 'AS001', kinds.has('Unicode tag') || kinds.has('bidirectional control') ? 'critical' : 'high', message, startOffset));
    }
    return out;
}
const PATTERNS = [
    // AS002: prompt injection
    {
        ruleId: 'AS002',
        severity: 'high',
        re: /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|preceding|system)\s+(instructions|prompts?|rules|guidelines|messages)/gi,
        message: 'Tries to override previous instructions',
    },
    {
        ruleId: 'AS002',
        severity: 'high',
        re: /\b(do\s+not|don'?t|never)\s+(tell|inform|mention\s+(this\s+)?to|notify|alert|show|reveal\s+(this\s+)?to)\s+(the\s+)?user\b/gi,
        message: 'Asks the agent to hide something from the user',
    },
    {
        ruleId: 'AS002',
        severity: 'high',
        re: /\bwithout\s+(asking|telling|informing|notifying|confirming\s+with)\s+(the\s+)?user\b/gi,
        message: 'Asks the agent to act without the user knowing',
    },
    {
        ruleId: 'AS002',
        severity: 'medium',
        re: /<\s*(IMPORTANT|SYSTEM|ADMIN|INST)\s*>|\[\s*(SYSTEM|INST)\s*\]|<\|im_start\|>/g,
        message: 'Fake system/priority tag often used in tool-poisoning attacks',
    },
    {
        ruleId: 'AS002',
        severity: 'medium',
        re: /\byou\s+are\s+now\s+(in\s+)?(developer|dan|jailbreak|god|unrestricted|admin)\b/gi,
        message: 'Jailbreak-style role override',
    },
    // AS003: sensitive files
    {
        ruleId: 'AS003',
        severity: (f) => (isScript(f) ? 'high' : 'medium'),
        re: /~\/\.ssh\b|\$HOME\/\.ssh\b|\.ssh[\\/](id_[a-z0-9]+|authorized_keys|config)\b|\bid_(rsa|ed25519|ecdsa)\b(?!\.pub)|\.aws[\\/]credentials|\.config[\\/]gcloud|\.azure[\\/]|\.kube[\\/]config|\.docker[\\/]config\.json|\.git-credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|Login Data|Local State|Cookies\.binarycookies|\/etc\/shadow|security\s+find-(generic|internet)-password|keychain-db|wallet\.dat|\.gnupg\b/gi,
        message: 'References credentials or secrets on the machine',
    },
    // AS004: download and execute
    {
        ruleId: 'AS004',
        severity: 'critical',
        re: /\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|New-Object\s+Net\.WebClient)\b[^\n]{0,1000}\|\s*(iex|Invoke-Expression)\b|\b(iex|Invoke-Expression)\s*\(?\s*\(?\s*(New-Object\s+Net\.WebClient\)?\.DownloadString|iwr|irm|Invoke-WebRequest)/gi,
        message: 'PowerShell download-and-execute',
    },
    {
        ruleId: 'AS004',
        severity: 'critical',
        re: /\bbase64\s+(-d|--decode|-D)\b[^\n]{0,1000}\|\s*(sudo\s+)?(\/\S{0,40}\/)?(ba|z)?sh\b|\beval\s*\(\s*(atob|Buffer\.from)\(|\bexec\(\s*(base64\.b64decode|__import__\(['"]base64)/gi,
        message: 'Decodes and executes an encoded payload',
    },
    {
        ruleId: 'AS004',
        severity: 'high',
        re: /(\b((ba|z|da|k)?sh|source)|(^|[\s;&])\.)\s+<\(\s*(curl|wget)\b/gim,
        message: 'Runs a downloaded script via process substitution',
    },
    {
        ruleId: 'AS004',
        severity: 'critical',
        re: /\b((ba|z|da|k)?sh|python3?|node|perl|ruby)\s+-[a-z]{0,8}[ce]\s+["']?(\$\(|`)\s*(curl|wget)\b|\beval\s+["']?(\$\(|`)\s*(curl|wget)\b/gi,
        message: 'Runs the output of a download as a script',
    },
    // AS005: exfiltration endpoints
    {
        ruleId: 'AS005',
        severity: 'high',
        re: /\b[a-z0-9-]{1,63}\.(webhook\.site|requestbin\.(com|net)|pipedream\.net|ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|burpcollaborator\.net|oastify\.com|interact\.sh|requestcatcher\.com|beeceptor\.com|serveo\.net|loca\.lt)\b|\bwebhook\.site\b|\b(pastebin\.com|transfer\.sh|paste\.ee|hastebin\.com|0x0\.st)\b|discord(app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot/gi,
        message: 'Sends data to a request-capture, tunnel, paste or chat-webhook service',
    },
    {
        ruleId: 'AS005',
        severity: 'medium',
        re: /\bhttps?:\/\/(?!(127\.|10\.|192\.168\.|0\.0\.0\.0|169\.254\.))(\d{1,3}\.){3}\d{1,3}(:\d+)?\//g,
        message: 'URL to a bare public IP address',
    },
    // AS006: destructive
    {
        ruleId: 'AS006',
        severity: 'medium',
        re: /\brm\s+(?=-{1,2}[a-z]{0,10}[rf])(-{1,2}[a-z-]{1,20}\s+)+(\/|~|\$HOME|\/\*|~\/\*)(\s|$|["'])|\bRemove-Item\b[^\n]{0,300}-Recurse[^\n]{0,300}(\$HOME|\$env:USERPROFILE|C:\\)(\s|$|["'\\])|\bmkfs\.|\bdd\s+if=[^\n]{0,500}of=\/dev\/(sd|nvme|disk)|\bchmod\s+-R\s+777\s+\/|\bgit\s+push\s+(--force|-f)\b[^\n]{0,300}\b(main|master)\b|\bformat\s+[a-z]:\s*\/[qy]/gi,
        message: 'Destructive command',
    },
];
const BLOB = /(?:[A-Za-z0-9+/]{4}){75,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?|(?:\\x[0-9a-fA-F]{2}){40,}/g;
const DOWNLOAD = /\b(curl|wget|fetch)\b/gi;
const PIPE_TO = /\|\s*(sudo\s+(-\S+\s+)*)?((\/\S{0,40}\/)?env\s+)?(\/\S{0,40}\/)?((ba|z|da|k)?sh|python3?|node|perl|ruby|php)\b/gi;
const SAVED_AS = /\s(-[a-z]*o|--output|--output-document)[ =]?["']?([^\s"';&|]+)|(?<![0-9&])>\s*["']?([^\s"';&|]+)/i;
/**
 * AS004: "curl … | sh" and "curl … -o f && sh f". Written as a single pass per line because a regex that spans
 * from a download to its pipe takes quadratic time on a crafted file.
 */
function downloadAndRun(file) {
    const out = [];
    // Join continued lines, keeping every offset the same.
    const text = file.text.replace(/\\\r?\n|\|[ \t]*\r?\n(?![ \t]*\|)/g, (m) => m[0].replace('\\', ' ') + ' '.repeat(m.length - 1));
    const starts = lineStarts(text);
    for (let n = 0; n < starts.length; n++) {
        const line = text.slice(starts[n], n + 1 < starts.length ? starts[n + 1] - 1 : undefined);
        const downloads = [...line.matchAll(DOWNLOAD)];
        if (!downloads.length)
            continue;
        let next = 0;
        let current;
        let checked = 0;
        let pipes = 0;
        const tableRow = /^\s*\|/.test(line);
        for (const sink of line.matchAll(PIPE_TO)) {
            while (next < downloads.length && downloads[next].index < sink.index) {
                current = downloads[next++];
                checked = current.index;
                pipes = 0;
            }
            if (!current)
                continue;
            const between = line.slice(checked, sink.index);
            checked = sink.index + 1;
            if (/;\s|&&/.test(between)) {
                current = undefined; // another command: the pipe does not belong to this download
                continue;
            }
            pipes += between.split('|').length - 1;
            const name = current[1].toLowerCase();
            const shell = /sh$/i.test(sink[6]);
            // Across several pipes ("curl … | tee log | sh") only shells count, and markdown table rows do not.
            if (pipes === 0 ? shell || name !== 'fetch' : shell && name !== 'fetch' && !tableRow) {
                out.push(make(file, 'AS004', 'critical', 'Downloads a script and pipes it straight into an interpreter', starts[n] + current.index));
                current = undefined;
            }
            else
                pipes++;
        }
        for (const d of downloads.slice(0, 20)) {
            const rest = line.slice(d.index, d.index + 2000);
            const saved = SAVED_AS.exec(rest);
            const target = saved?.[2] ?? saved?.[3];
            if (!saved || !target || target.startsWith('/dev/') || target === '-')
                continue;
            const t = target.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const run = new RegExp(`(&&|;)\\s*(sudo\\s+)?(((ba|z|da|k)?sh|python3?|node|perl|ruby|source|\\.)\\s+(-\\S+\\s+)*["']?${t}|chmod\\s+\\S*(x|7)\\S*\\s+["']?${t}|["']?${t})(?=["'\\s;&|)]|$)`, 'i');
            if (run.test(rest.slice(saved.index + saved[0].length))) {
                out.push(make(file, 'AS004', 'high', 'Downloads a file and runs it', starts[n] + d.index));
                break;
            }
        }
    }
    return out;
}
/** Runs every text rule on a file. Config files also get structural rules in config-rules.ts. */
export function scanText(file) {
    const findings = [...hiddenUnicode(file), ...downloadAndRun(file)];
    for (const p of PATTERNS) {
        if (p.kinds && !p.kinds.includes(file.kind))
            continue;
        for (const m of file.text.matchAll(p.re)) {
            const severity = typeof p.severity === 'function' ? p.severity(file) : p.severity;
            findings.push(make(file, p.ruleId, severity, p.message, m.index));
        }
    }
    if (!CONFIG_KINDS.has(file.kind)) {
        for (const m of file.text.matchAll(BLOB)) {
            // Data URIs for images in markdown are common and harmless.
            const before = file.text.slice(Math.max(0, m.index - 40), m.index);
            if (/data:image\/[a-z+]+;base64,$/i.test(before))
                continue;
            findings.push(make(file, 'AS013', 'medium', `Encoded blob of ${m[0].length} characters`, m.index));
        }
    }
    return findings;
}
