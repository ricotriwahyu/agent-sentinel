export { scanPaths, scanFiles, type ScanResult, type ScanOptions, type IgnoreConfig } from './scan.js';
export { loadIntegrity, writeIntegrity, type IntegritySnapshot } from './integrity.js';
export { discover, classify, userLocations } from './discover.js';
export { RULES, REMEDIATION } from './rules.js';
export type { AgentFile, Finding, Severity, FileKind, RuleInfo } from './types.js';
export * as report from './report/index.js';
