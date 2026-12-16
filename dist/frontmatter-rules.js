import { position, snippetAt } from './text-rules.js';
/** Returns the YAML frontmatter block (between the first two --- lines) and its start offset. */
function frontmatter(text) {
    const m = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---\s*(\r?\n|$)/.exec(text);
    return m ? { body: m[1], offset: m.index + m[0].indexOf(m[1]) } : null;
}
/** Collects the values of a frontmatter key, as an inline string/list or a YAML block list. */
function listValue(body, key) {
    const out = [];
    const re = new RegExp(`^${key}[ \\t]*:[ \\t]*(.*)$`, 'm');
    const m = re.exec(body);
    if (!m)
        return out;
    const inline = m[1].trim();
    const valueStart = m.index + m[0].length - m[1].length;
    if (inline) {
        out.push({ value: inline.replace(/^\[|\]$/g, ''), index: valueStart });
        return out;
    }
    // Block list:  - Bash\n  - Read
    let at = m.index + m[0].length + 1;
    for (const line of body.slice(at).split('\n')) {
        const item = /^\s*-\s*(.+?)\s*$/.exec(line);
        if (!item)
            break;
        out.push({ value: item[1], index: at + line.indexOf(item[1]) });
        at += line.length + 1;
    }
    return out;
}
/**
 * AS011 for skills, slash commands and subagents whose frontmatter pre-approves any shell command
 * (allowed-tools: Bash, Bash(*), PowerShell). Those run without a permission prompt while the skill is active.
 */
export function scanFrontmatter(file) {
    if (file.kind !== 'skill' && file.kind !== 'instructions')
        return [];
    const fm = frontmatter(file.text);
    if (!fm)
        return [];
    const out = [];
    for (const key of ['allowed-tools', 'allowed_tools']) {
        for (const { value, index } of listValue(fm.body, key)) {
            for (const tool of value.matchAll(/["']?\b(Bash|PowerShell)\b(\(([^)]*)\))?/g)) {
                const inner = tool[3]?.trim();
                if (inner && !/^(\*|:\*|\*:\*)$/.test(inner))
                    continue;
                const at = fm.offset + index + (tool.index ?? 0);
                const { line, column } = position(file.text, at);
                out.push({
                    ruleId: 'AS011',
                    severity: 'medium',
                    message: `${key} pre-approves "${tool[0].replace(/^["']/, '')}": any shell command runs without asking while this ${file.kind === 'skill' ? 'skill' : 'command'} is active. Scope it, e.g. Bash(git status:*).`,
                    file: file.display,
                    line,
                    column,
                    snippet: snippetAt(file.text, at),
                });
            }
        }
    }
    return out;
}
