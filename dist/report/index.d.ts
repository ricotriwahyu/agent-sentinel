import type { ScanResult } from '../scan.js';
import type { Severity } from '../types.js';
export declare const VERSION = "1.4.0";
export declare const HOMEPAGE = "https://github.com/ricotriwahyu/agent-sentinel";
export declare function counts(result: ScanResult): Record<Severity, number>;
export declare function html(result: ScanResult): string;
export declare function text(result: ScanResult, color?: boolean, advice?: boolean): string;
export declare function json(result: ScanResult): string;
/** SARIF 2.1.0, ready for github/codeql-action/upload-sarif. */
export declare function sarif(result: ScanResult): string;
/** GitHub Actions workflow commands: findings show up as annotations on the PR diff, no code scanning needed. */
export declare function github(result: ScanResult): string;
/** Escapes text from scanned files for a markdown table cell, so it cannot add links, images or HTML. */
export declare const markdownCell: (s: string) => string;
/** Same for a code span, where backslash escapes do not work. */
export declare const markdownCode: (s: string) => string;
/** GitHub-flavoured markdown, e.g. for $GITHUB_STEP_SUMMARY or a PR comment. */
export declare function markdown(result: ScanResult): string;
