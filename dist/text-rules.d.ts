import type { AgentFile, Finding } from './types.js';
export declare function position(text: string, index: number): {
    line: number;
    column: number;
};
export declare function snippetAt(text: string, index: number, length?: number): string;
/** Makes invisible characters visible as <U+XXXX>; long runs are collapsed to <N hidden chars>. */
export declare function visible(s: string): string;
/** Runs every text rule on a file. Config files also get structural rules in config-rules.ts. */
export declare function scanText(file: AgentFile): Finding[];
