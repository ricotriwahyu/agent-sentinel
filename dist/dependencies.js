import { isObject } from './config-rules.js';
import { position } from './text-rules.js';
const sections = ['dependencies', 'devDependencies', 'optionalDependencies'];
const digestSize = new Map([['sha256', 32], ['sha384', 48], ['sha512', 64]]);
function strongDigest(value) {
    return typeof value === 'string' && value.split(/\s+/).some((token) => {
        const match = /^(sha256|sha384|sha512)-([A-Za-z0-9+/]{43,86}={0,2})$/.exec(token);
        if (!match)
            return false;
        const bytes = Buffer.from(match[2], 'base64');
        return bytes.length === digestSize.get(match[1]) && bytes.toString('base64') === match[2];
    });
}
/** Static metadata checks only. Never resolve a package, URL or path from the lockfile. */
export function dependencyFindings(files) {
    const out = [];
    const manifest = files.find((f) => f.display === 'package.json');
    const lock = files.find((f) => f.display === 'package-lock.json');
    const add = (file, ruleId, message, offset = 0) => {
        out.push({ ruleId, file: file.display, severity: 'high', message, ...position(file.text, offset) });
    };
    function parse(file) {
        if (!file || file.problem)
            return;
        try {
            const data = JSON.parse(file.text.replace(/^\uFEFF/, ''));
            if (isObject(data))
                return data;
        }
        catch { /* Do not echo parser errors containing raw metadata. */ }
        add(file, 'AS023', 'Expected an npm JSON object. Dependency checks are incomplete.');
    }
    const pkg = parse(manifest);
    const data = parse(lock);
    if (!manifest && lock)
        add(lock, 'AS023', 'No root package.json to compare with this lockfile.');
    if (manifest && pkg) {
        let hasDependencies = false;
        for (const group of sections) {
            const deps = pkg[group];
            if (deps === undefined)
                continue;
            if (!isObject(deps)) {
                add(manifest, 'AS023', `Expected ${group} to be a package map.`);
                continue;
            }
            for (const [name, spec] of Object.entries(deps)) {
                hasDependencies = true;
                if (typeof spec !== 'string')
                    add(manifest, 'AS023', `Invalid dependency specifier for ${name}.`);
                else if (/^(git\+)?http:\/\//i.test(spec.trim()))
                    add(manifest, 'AS024', `Dependency ${name} uses plain HTTP.`);
            }
        }
        if (hasDependencies && !lock)
            add(manifest, 'AS023', 'Declared dependencies have no root package-lock.json.');
    }
    if (!lock || !data)
        return out;
    const packages = data.packages;
    if ((data.lockfileVersion !== 2 && data.lockfileVersion !== 3) || !isObject(packages) || !isObject(packages[''])) {
        add(lock, 'AS023', 'Expected npm lockfile v2 or v3 with a root packages entry.');
        return out;
    }
    if (pkg)
        for (const group of sections) {
            const declared = pkg[group] ?? {};
            const locked = packages[''][group] ?? {};
            if (!isObject(declared))
                continue;
            if (!isObject(locked)) {
                add(lock, 'AS023', `Invalid root ${group} in lockfile.`);
                continue;
            }
            for (const name of new Set([...Object.keys(declared), ...Object.keys(locked)])) {
                const spec = declared[name];
                const entry = packages[`node_modules/${name}`];
                if (!Object.hasOwn(declared, name) || !Object.hasOwn(locked, name) || spec !== locked[name]) {
                    add(lock, 'AS023', `Root ${group} entry for ${name} differs from package.json.`);
                }
                else if (!isObject(entry)) {
                    add(lock, 'AS023', `Missing installed package entry for ${name}.`);
                }
                else if (typeof spec === 'string' && /^\d+\.\d+\.\d+(-[\w.-]+)?$/.test(spec) && entry.version !== spec) {
                    add(lock, 'AS023', `Locked version of ${name} differs from its exact pin.`);
                }
            }
        }
    // One pass over the keys keeps location lookup linear even for a large lockfile.
    const offsets = new Map();
    for (const match of lock.text.matchAll(/"([^"\r\n]+)"\s*:\s*\{/g)) {
        if (match[1].includes('node_modules/'))
            offsets.set(match[1], match.index);
    }
    for (const [key, entry] of Object.entries(packages)) {
        if (!key || !/(^|\/)node_modules\//.test(key))
            continue;
        const at = offsets.get(key) ?? 0;
        if (!isObject(entry)) {
            add(lock, 'AS023', `Invalid package record for ${key}.`, at);
            continue;
        }
        const source = typeof entry.resolved === 'string' ? entry.resolved.trim() : '';
        if (/^(git\+)?http:\/\//i.test(source))
            add(lock, 'AS024', `${key} resolves over plain HTTP.`, at);
        if (/^https?:\/\//i.test(source) || (!source && !entry.link && !entry.inBundle)) {
            if (!strongDigest(entry.integrity))
                add(lock, 'AS024', `${key} lacks a valid SHA-256, SHA-384 or SHA-512 integrity value.`, at);
        }
    }
    return out;
}
