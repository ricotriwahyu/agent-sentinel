import type { AgentFile, Finding } from './types.js';
export interface IntegritySnapshot {
    tool: 'agent-sentinel';
    version: 1;
    dependencies: boolean;
    sha256: Record<string, string>;
}
export declare function writeIntegrity(file: string, files: AgentFile[], dependencies: boolean): void;
export declare function loadIntegrity(file: string): IntegritySnapshot;
/** Only compare names; a snapshot entry must never become an input path. */
export declare function integrityFindings(files: AgentFile[], expected: IntegritySnapshot): Finding[];
