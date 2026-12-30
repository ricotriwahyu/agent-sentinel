import type { AgentFile, Finding } from './types.js';
import { type IntegritySnapshot } from './integrity.js';
export interface IgnoreConfig {
    rules?: string[];
    paths?: string[];
}
export interface ScanOptions {
    ignore?: IgnoreConfig;
    /** Disregard inline agent-sentinel-ignore comments, which the author of a scanned file controls. */
    untrusted?: boolean;
    /** Fingerprints of accepted findings (see fingerprint()); matching findings are not reported. */
    baseline?: string[];
    dependencies?: boolean;
    integrity?: IntegritySnapshot;
    hashFiles?: boolean;
}
export interface ScanResult {
    files: AgentFile[];
    findings: Finding[];
    suppressed: number;
    /** How many of the suppressed findings are high or critical. */
    suppressedSevere?: number;
    /** Findings hidden because they are in the baseline. */
    baselined: number;
}
/** Stable ID for a finding that survives unrelated edits: rule + file + message, without line numbers. */
export declare function fingerprint(f: Finding): string;
export interface BaselineFile {
    tool: 'agent-sentinel';
    version: 1;
    findings: {
        fingerprint: string;
        ruleId: string;
        file: string;
        message: string;
    }[];
}
export declare function makeBaseline(findings: Finding[]): BaselineFile;
export declare function loadBaseline(file: string): string[];
/** Converts a simple glob (*, **, ?) to a RegExp over forward-slash paths. */
export declare function globToRegExp(glob: string): RegExp;
export declare function scanFiles(files: AgentFile[], options?: ScanOptions): ScanResult;
/** Loads .agent-sentinel.json from the scan root, if present. */
export declare function loadIgnoreConfig(root: string): IgnoreConfig | undefined;
/** Every agent file under the given paths, plus user-level configs when user is set. */
export declare function collectFiles(paths: string[], user?: boolean): AgentFile[];
export declare function scanPaths(paths: string[], { user, ...options }?: {
    user?: boolean;
} & ScanOptions): ScanResult;
