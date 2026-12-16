const fail = (msg, no) => {
    throw new Error(`${msg} at line ${no}`);
};
/** Removes a trailing comment that is outside quotes. */
function stripComment(s) {
    let quote = '';
    for (let i = 0; i < s.length; i++) {
        const ch = s[i];
        if (quote) {
            if (ch === quote && !(quote === '"' && s[i - 1] === '\\'))
                quote = '';
        }
        else if (ch === '"' || ch === "'")
            quote = ch;
        else if (ch === '#' && (i === 0 || /\s/.test(s[i - 1])))
            return s.slice(0, i).trimEnd();
    }
    return s.trimEnd();
}
const ESC = { n: '\n', t: '\t', r: '\r', '"': '"', '\\': '\\', '/': '/', '0': '\0' };
function scalar(raw, no) {
    const s = raw.trim();
    if (s === '' || s === '~' || s === 'null' || s === 'Null' || s === 'NULL')
        return null;
    if (/^[&*!]/.test(s))
        fail('Anchors, aliases and tags are not supported', no);
    if (s.startsWith('"')) {
        if (!s.endsWith('"') || s.length < 2)
            fail('Unterminated string', no);
        return s.slice(1, -1).replace(/\\(u[0-9a-fA-F]{4}|.)/g, (_, e) => (e.length > 1 ? String.fromCharCode(parseInt(e.slice(1), 16)) : (ESC[e] ?? e)));
    }
    if (s.startsWith("'")) {
        if (!s.endsWith("'") || s.length < 2)
            fail('Unterminated string', no);
        return s.slice(1, -1).replace(/''/g, "'");
    }
    if (s.startsWith('[') || s.startsWith('{'))
        return flow(s, no);
    if (/^(true|True|TRUE)$/.test(s))
        return true;
    if (/^(false|False|FALSE)$/.test(s))
        return false;
    if (/^[-+]?\d+(\.\d+)?([eE][-+]?\d+)?$/.test(s))
        return Number(s);
    return s;
}
/** Parses a single-line flow collection: [a, "b", {c: d}] or {a: 1, b: [x]}. */
function flow(s, no) {
    let i = 0;
    const ws = () => {
        while (/\s/.test(s[i] ?? ''))
            i++;
    };
    const token = (stops) => {
        ws();
        if (s[i] === '"' || s[i] === "'") {
            const q = s[i];
            let j = i + 1;
            while (j < s.length && !(s[j] === q && (q === "'" ? s[j + 1] !== "'" : s[j - 1] !== '\\')))
                j += q === "'" && s[j] === "'" ? 2 : 1;
            const t = s.slice(i, j + 1);
            i = j + 1;
            return t;
        }
        let j = i;
        while (j < s.length && !stops.includes(s[j]))
            j++;
        const t = s.slice(i, j).trim();
        i = j;
        return t;
    };
    const value = () => {
        ws();
        if (s[i] === '[') {
            i++;
            const arr = [];
            for (;;) {
                ws();
                if (s[i] === ']') {
                    i++;
                    return arr;
                }
                arr.push(value());
                ws();
                if (s[i] === ',')
                    i++;
                else if (s[i] !== ']')
                    fail('Expected , or ] in flow list', no);
            }
        }
        if (s[i] === '{') {
            i++;
            const obj = {};
            for (;;) {
                ws();
                if (s[i] === '}') {
                    i++;
                    return obj;
                }
                const key = String(scalar(token(':,}'), no));
                ws();
                if (s[i] !== ':')
                    fail('Expected : in flow map', no);
                i++;
                obj[key] = value();
                ws();
                if (s[i] === ',')
                    i++;
                else if (s[i] !== '}')
                    fail('Expected , or } in flow map', no);
            }
        }
        return scalar(token(',]}'), no);
    };
    const v = value();
    ws();
    if (i < s.length)
        fail('Unexpected text after flow collection', no);
    return v;
}
/** Splits "key: value" (key may be quoted); returns null when the line is not a mapping entry. */
function splitKey(text) {
    const m = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'#\-?:[\]{},][^:#]*?|-[^\s:#][^:#]*?)\s*:(\s+(.*)|$)/.exec(text);
    if (!m)
        return null;
    const rawKey = m[1];
    const key = rawKey.startsWith('"') || rawKey.startsWith("'") ? String(scalar(rawKey, 0)) : rawKey.trim();
    return { key, rest: (m[3] ?? '').trim() };
}
export function parseYaml(src) {
    const all = src.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').split('\n');
    const lines = [];
    let started = false;
    for (let n = 0; n < all.length; n++) {
        const rawLine = all[n];
        if (/^\t/.test(rawLine))
            fail('Tabs are not allowed for indentation', n + 1);
        const indent = rawLine.length - rawLine.trimStart().length;
        const text = stripComment(rawLine.slice(indent));
        if (indent === 0 && /^---(\s|$)/.test(rawLine)) {
            if (started)
                fail('Multiple documents are not supported', n + 1);
            started = true;
            continue;
        }
        if (indent === 0 && /^\.\.\.(\s|$)/.test(rawLine))
            break;
        if (/^%/.test(rawLine))
            continue; // directives
        if (text === '') {
            lines.push({ indent: -1, text: '', no: n + 1 }); // blank: kept for block scalars
            continue;
        }
        if (text !== '---')
            started = true;
        lines.push({ indent, text, no: n + 1 });
    }
    let i = 0;
    const next = () => {
        while (i < lines.length && lines[i].indent === -1)
            i++;
        return lines[i];
    };
    /** Reads a | or > block scalar whose lines are indented more than `parent`. */
    function blockScalar(style, parent) {
        const out = [];
        let blockIndent = -1;
        while (i < lines.length) {
            const l = lines[i];
            if (l.indent === -1) {
                out.push('');
                i++;
                continue;
            }
            if (l.indent <= parent)
                break;
            if (blockIndent === -1)
                blockIndent = l.indent;
            const raw = all[l.no - 1];
            out.push(raw.slice(Math.min(blockIndent, raw.length - raw.trimStart().length)));
            i++;
        }
        while (out.length && out[out.length - 1] === '')
            out.pop();
        const text = style.startsWith('>') ? out.join('\n').replace(/([^\n])\n(?=[^\n])/g, '$1 ') : out.join('\n');
        return style.includes('-') ? text : text + '\n';
    }
    /** Parses the value that follows "key:" or "- " on the same line, or the indented block below. */
    function valueAfter(rest, parent, no) {
        if (/^[|>][-+]?$/.test(rest)) {
            i++;
            return blockScalar(rest, parent);
        }
        if (rest !== '') {
            i++;
            return scalar(rest, no);
        }
        i++;
        const l = next();
        if (!l || l.indent < parent || (l.indent === parent && !l.text.startsWith('- ')))
            return null;
        if (l.indent === parent && l.text.startsWith('- '))
            return block(parent); // "key:\n- item" at same indent
        return block(l.indent);
    }
    function block(indent) {
        const first = next();
        if (!first)
            return null;
        if (first.text === '-' || first.text.startsWith('- ')) {
            const arr = [];
            for (let l = next(); l && l.indent === indent && (l.text === '-' || l.text.startsWith('- ')); l = next()) {
                const rest = l.text === '-' ? '' : l.text.slice(2).trim();
                const kv = splitKey(rest);
                if (kv && !rest.startsWith('"') && !rest.startsWith("'") && !rest.startsWith('[') && !rest.startsWith('{')) {
                    // "- key: value" starts a mapping whose other keys are indented to align with "key".
                    const itemIndent = indent + 2 + (l.text.slice(2).length - l.text.slice(2).trimStart().length);
                    lines[i] = { indent: itemIndent, text: rest, no: l.no };
                    arr.push(mapping(itemIndent));
                }
                else
                    arr.push(valueAfter(rest, indent, l.no));
            }
            return arr;
        }
        if (splitKey(first.text))
            return mapping(indent);
        i++;
        return scalar(first.text, first.no);
    }
    function mapping(indent) {
        const obj = {};
        for (let l = next(); l && l.indent === indent; l = next()) {
            const kv = splitKey(l.text);
            if (!kv)
                fail(`Expected "key: value"`, l.no);
            obj[kv.key] = valueAfter(kv.rest, indent, l.no);
        }
        const l = next();
        if (l && l.indent > indent)
            fail('Unexpected indentation', l.no);
        return obj;
    }
    const first = next();
    if (!first)
        return null;
    const result = block(first.indent);
    const rest = next();
    if (rest)
        fail('Unexpected content', rest.no);
    return result;
}
