import type { AgentFile } from './types.js';
/**
 * Paths a file pulls in: "@docs/setup.md" imports in instructions, and local scripts started by hooks,
 * MCP servers and folder-open tasks. The caller checks that they exist and stay inside the repository.
 */
export declare function references(file: AgentFile, root: string): {
    path: string;
    kind: 'instructions' | 'skill-script';
}[];
