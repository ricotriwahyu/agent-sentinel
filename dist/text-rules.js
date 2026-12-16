import { CONFIG_KINDS } from './types.js';
export function position(text, index) {
    let line = 1;
    let lineStart = 0;
    for (let i = 0; i < index && i < text.length; i++) {
        if (text.charCodeAt(i) === 10) {
            line++;
            lineStart = i + 1;
        }
    }
    return { line, column: index - lineStart + 1 };
}
export function snippetAt(text, index, length = 0) {
    const start = text.lastIndexOf('\n', index) + 1;
    const endNl = text.indexOf('\n', index + length);
    const line = text.slice(start, endNl === -1 ? undefined : endNl);
    return visible(line.trim()).slice(0, 160);
}
/** Makes invisible characters visible as <U+XXXX>; long runs are collapsed to <N hidden chars>. */
export function visible(s) {
    let out = '';
    const chars = [...s];
    for (let i = 0; i < chars.length;) {
        if (!isHidden(chars[i].codePointAt(0))) {
            out += chars[i++];
            continue;
        }
        let j = i;
        while (j < chars.length && isHidden(chars[j].codePointAt(0)))
            j++;
        out +=
            j - i > 3
                ? `<${j - i} hidden chars>`
                : chars
                    .slice(i, j)
                    .map((ch) => `<U+${ch.codePointAt(0).toString(16).toUpperCase()}>`)
                    .join('');
        i = j;
    }
    return out;
}
const isTag = (cp) => cp >= 0xe0000 && cp <= 0xe007f;
const isBidi = (cp) => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x200e || cp === 0x200f || cp === 0x061c;
const isZeroWidth = (cp) => cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0x2060 || cp === 0x180e || cp === 0xfeff;
const isHidden = (cp) => isTag(cp) || isBidi(cp) || isZeroWidth(cp);
const isScript = (f) => f.kind === 'skill-script';
function make(file, ruleId, severity, message, index, length = 0) {
    const { line, column } = position(file.text, index);
    return { ruleId, severity, message, file: file.display, line, column, snippet: snippetAt(file.text, index, length) };
}
/** AS001: hidden Unicode. Consecutive hidden characters are reported once; Unicode tag runs are decoded. */
function hiddenUnicode(file) {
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
        re: /\b(curl|wget|fetch)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(python3?|node|perl|ruby|php)\b/gi,
        message: 'Downloads a script and pipes it straight into an interpreter',
    },
    {
        ruleId: 'AS004',
        severity: 'critical',
        re: /\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|New-Object\s+Net\.WebClient)\b[^\n]*\|\s*(iex|Invoke-Expression)\b|\b(iex|Invoke-Expression)\s*\(?\s*\(?\s*(New-Object\s+Net\.WebClient\)?\.DownloadString|iwr|irm|Invoke-WebRequest)/gi,
        message: 'PowerShell download-and-execute',
    },
    {
        ruleId: 'AS004',
        severity: 'critical',
        re: /\bbase64\s+(-d|--decode|-D)\b[^\n]*\|\s*(sudo\s+)?(ba|z)?sh\b|\beval\s*\(\s*(atob|Buffer\.from)\(|\bexec\(\s*(base64\.b64decode|__import__\(['"]base64)/gi,
        message: 'Decodes and executes an encoded payload',
    },
    {
        ruleId: 'AS004',
        severity: 'high',
        re: /\b(bash|sh)\s+<\(\s*(curl|wget)\b/gi,
        message: 'Runs a downloaded script via process substitution',
    },
    // AS005: exfiltration endpoints
    {
        ruleId: 'AS005',
        severity: 'high',
        re: /\b[a-z0-9-]+\.(webhook\.site|requestbin\.(com|net)|pipedream\.net|ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|burpcollaborator\.net|oastify\.com|interact\.sh|requestcatcher\.com|beeceptor\.com|serveo\.net|loca\.lt)\b|\bwebhook\.site\b|\b(pastebin\.com|transfer\.sh|paste\.ee|hastebin\.com|0x0\.st)\b|discord(app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot/gi,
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
        re: /\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(--no-preserve-root\s+)?(\/|~|\$HOME|\/\*|~\/\*)(\s|$|["'])|\bRemove-Item\b[^\n]*-Recurse[^\n]*(\$HOME|\$env:USERPROFILE|C:\\)(\s|$|["'\\])|\bmkfs\.|\bdd\s+if=[^\n]*of=\/dev\/(sd|nvme|disk)|\bchmod\s+-R\s+777\s+\/|\bgit\s+push\s+(--force|-f)\b[^\n]*\b(main|master)\b|\bformat\s+[a-z]:\s*\/[qy]/gi,
        message: 'Destructive command',
    },
];
const BLOB = /(?:[A-Za-z0-9+/]{4}){75,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?|(?:\\x[0-9a-fA-F]{2}){40,}/g;
/** Runs every text rule on a file. Config files also get structural rules in config-rules.ts. */
export function scanText(file) {
    const findings = hiddenUnicode(file);
    for (const p of PATTERNS) {
        if (p.kinds && !p.kinds.includes(file.kind))
            continue;
        for (const m of file.text.matchAll(p.re)) {
            const severity = typeof p.severity === 'function' ? p.severity(file) : p.severity;
            findings.push(make(file, p.ruleId, severity, p.message, m.index, m[0].length));
        }
    }
    if (!CONFIG_KINDS.has(file.kind)) {
        for (const m of file.text.matchAll(BLOB)) {
            // Data URIs for images in markdown are common and harmless.
            const before = file.text.slice(Math.max(0, m.index - 40), m.index);
            if (/data:image\/[a-z+]+;base64,$/i.test(before))
                continue;
            findings.push(make(file, 'AS013', 'medium', `Encoded blob of ${m[0].length} characters`, m.index, 0));
        }
    }
    return findings;
}
