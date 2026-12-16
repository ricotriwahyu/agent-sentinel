// Fails when dist/ differs from a fresh build of src/ (changed, missing or extra files).
// dist/ is committed so that git installs (npx, npm -g, pre-commit, the GitHub Action) need no build step.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';

fs.rmSync('dist', { recursive: true, force: true });
execFileSync(process.execPath, ['node_modules/typescript/bin/tsc'], { stdio: 'inherit' });
const status = execFileSync('git', ['status', '--porcelain', '--', 'dist'], { encoding: 'utf8' });
if (status) {
  console.error(`dist/ is out of date. Run "npm run build" and commit dist/.\n${status}`);
  process.exit(1);
}
console.log('dist/ is up to date');
