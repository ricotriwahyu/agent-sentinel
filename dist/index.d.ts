export { scanPaths, scanFiles, type ScanResult, type IgnoreConfig } from './scan.js';
export { discover, classify, userLocations } from './discover.js';
export { RULES } from './rules.js';
export type { AgentFile, Finding, Severity, FileKind, RuleInfo } from './types.js';
export * as report from './report/index.js';
