export function parseToml(src) {
    const text = src.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
    const root = {};
    let current = root;
    let i = 0;
    const fail = (msg) => {
        const line = text.slice(0, i).split('\n').length;
        throw new Error(`${msg} at line ${line}`);
    };
    const skipWs = () => {
        while (i < text.length && (text[i] === ' ' || text[i] === '\t'))
            i++;
    };
    const skipWsNlComments = () => {
        for (;;) {
            while (i < text.length && /[ \t\n]/.test(text[i]))
                i++;
            if (text[i] === '#')
                while (i < text.length && text[i] !== '\n')
                    i++;
            else
                break;
        }
    };
    const endOfLine = () => {
        skipWs();
        if (text[i] === '#')
            while (i < text.length && text[i] !== '\n')
                i++;
        if (i < text.length && text[i] !== '\n')
            fail(`Unexpected "${text[i]}"`);
    };
    const ESC = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\' };
    function basicString() {
        const multi = text.startsWith('"""', i);
        i += multi ? 3 : 1;
        if (multi && text[i] === '\n')
            i++;
        let out = '';
        for (;;) {
            if (i >= text.length)
                fail('Unterminated string');
            if (multi ? text.startsWith('"""', i) : text[i] === '"') {
                i += multi ? 3 : 1;
                return out;
            }
            const ch = text[i];
            if (!multi && ch === '\n')
                fail('Newline in string');
            if (ch === '\\') {
                const n = text[i + 1];
                if (n === 'u' || n === 'U') {
                    const len = n === 'u' ? 4 : 8;
                    out += String.fromCodePoint(parseInt(text.slice(i + 2, i + 2 + len), 16));
                    i += 2 + len;
                }
                else if (multi && n === '\n') {
                    i += 2;
                    while (/[ \t\n]/.test(text[i] ?? ''))
                        i++;
                }
                else if (n in ESC) {
                    out += ESC[n];
                    i += 2;
                }
                else
                    fail(`Bad escape \\${n}`);
            }
            else {
                out += ch;
                i++;
            }
        }
    }
    function literalString() {
        const multi = text.startsWith("'''", i);
        i += multi ? 3 : 1;
        if (multi && text[i] === '\n')
            i++;
        const end = text.indexOf(multi ? "'''" : "'", i);
        if (end === -1)
            fail('Unterminated string');
        const out = text.slice(i, end);
        if (!multi && out.includes('\n'))
            fail('Newline in string');
        i = end + (multi ? 3 : 1);
        return out;
    }
    function key() {
        const parts = [];
        for (;;) {
            skipWs();
            if (text[i] === '"')
                parts.push(basicString());
            else if (text[i] === "'")
                parts.push(literalString());
            else {
                const m = /^[A-Za-z0-9_-]+/.exec(text.slice(i));
                if (!m)
                    fail('Expected key');
                parts.push(m[0]);
                i += m[0].length;
            }
            skipWs();
            if (text[i] !== '.')
                return parts;
            i++;
        }
    }
    function value() {
        const ch = text[i];
        if (ch === '"')
            return basicString();
        if (ch === "'")
            return literalString();
        if (ch === '[') {
            i++;
            const arr = [];
            for (;;) {
                skipWsNlComments();
                if (text[i] === ']') {
                    i++;
                    return arr;
                }
                arr.push(value());
                skipWsNlComments();
                if (text[i] === ',')
                    i++;
                else if (text[i] !== ']')
                    fail('Expected , or ] in array');
            }
        }
        if (ch === '{') {
            i++;
            const obj = {};
            skipWs();
            if (text[i] === '}') {
                i++;
                return obj;
            }
            for (;;) {
                const k = key();
                if (text[i] !== '=')
                    fail('Expected =');
                i++;
                skipWs();
                setPath(obj, k, value());
                skipWs();
                if (text[i] === ',')
                    i++;
                else if (text[i] === '}') {
                    i++;
                    return obj;
                }
                else
                    fail('Expected , or } in inline table');
            }
        }
        const m = /^[^\s,\]}#]+/.exec(text.slice(i));
        if (!m)
            fail('Expected value');
        const raw = m[0];
        i += raw.length;
        if (raw === 'true')
            return true;
        if (raw === 'false')
            return false;
        if (/^[+-]?(\d[\d_]*)(\.\d[\d_]*)?([eE][+-]?\d+)?$/.test(raw))
            return Number(raw.replace(/_/g, ''));
        if (/^0x[0-9a-fA-F_]+$/.test(raw))
            return parseInt(raw.slice(2).replace(/_/g, ''), 16);
        if (/^[+-]?(inf|nan)$/.test(raw))
            return Number(raw.replace('inf', 'Infinity'));
        if (/^\d{4}-\d{2}-\d{2}/.test(raw) || /^\d{2}:\d{2}/.test(raw)) {
            // Date-time with a space separator: "1979-05-27 07:32:00Z"
            const rest = /^ \d{2}:\d{2}[^\s,\]}#]*/.exec(text.slice(i));
            if (rest)
                i += rest[0].length;
            return raw + (rest?.[0] ?? '');
        }
        return fail(`Unknown value "${raw}"`);
    }
    function setPath(obj, parts, v) {
        let t = obj;
        for (const p of parts.slice(0, -1)) {
            if (t[p] === undefined)
                t[p] = {};
            if (typeof t[p] !== 'object' || t[p] === null || Array.isArray(t[p]))
                fail(`Key "${p}" is not a table`);
            t = t[p];
        }
        t[parts[parts.length - 1]] = v;
    }
    function tableAt(parts, arrayTable) {
        let t = root;
        parts.forEach((p, idx) => {
            const last = idx === parts.length - 1;
            if (last && arrayTable) {
                if (t[p] === undefined)
                    t[p] = [];
                if (!Array.isArray(t[p]))
                    fail(`Key "${p}" is not an array of tables`);
                const fresh = {};
                t[p].push(fresh);
                t = fresh;
                return;
            }
            if (t[p] === undefined)
                t[p] = {};
            const next = t[p];
            if (Array.isArray(next))
                t = next[next.length - 1];
            else if (typeof next === 'object' && next !== null)
                t = next;
            else
                fail(`Key "${p}" is not a table`);
        });
        return t;
    }
    while (i < text.length) {
        skipWsNlComments();
        if (i >= text.length)
            break;
        if (text[i] === '[') {
            const arrayTable = text[i + 1] === '[';
            i += arrayTable ? 2 : 1;
            const parts = key();
            if (text[i] !== ']' || (arrayTable && text[i + 1] !== ']'))
                fail('Expected ]');
            i += arrayTable ? 2 : 1;
            current = tableAt(parts, arrayTable);
            endOfLine();
            continue;
        }
        const k = key();
        if (text[i] !== '=')
            fail('Expected =');
        i++;
        skipWs();
        setPath(current, k, value());
        endOfLine();
    }
    return root;
}
