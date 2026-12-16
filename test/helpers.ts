import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/** Writes a fake repository to a temp folder. Keys are relative paths. */
export function makeRepo(files: Record<string, string | object>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-sentinel-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, typeof content === 'string' ? content : JSON.stringify(content, null, 2));
  }
  return root;
}

/** Hides ASCII text as invisible Unicode tag characters (U+E0000 block). */
export const tagSmuggle = (s: string) => [...s].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join('');

// Built at runtime so no secret-looking strings are committed to the repository.
export const FAKE = {
  github: 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8',
  anthropic: 'sk-' + 'ant-' + 'api03-' + 'x'.repeat(4) + 'Z9y8X7w6V5u4T3s2R1q0P9o8',
  aws: 'AK' + 'IA' + 'Z3EXAMPLEKEY7Q2W',
};
