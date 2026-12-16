import type { AgentFile, Finding } from './types.js';
/**
 * AS011 for skills, slash commands and subagents whose frontmatter pre-approves any shell command
 * (allowed-tools: Bash, Bash(*), PowerShell). Those run without a permission prompt while the skill is active.
 */
export declare function scanFrontmatter(file: AgentFile): Finding[];
