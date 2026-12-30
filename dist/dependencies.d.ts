import type { AgentFile, Finding } from './types.js';
/** Static metadata checks only. Never resolve a package, URL or path from the lockfile. */
export declare function dependencyFindings(files: AgentFile[]): Finding[];
