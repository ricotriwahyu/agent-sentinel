import type { RuleInfo } from './types.js';

export const RULES: RuleInfo[] = [
  {
    id: 'AS001',
    name: 'hidden-unicode',
    severity: 'critical',
    summary:
      'Invisible characters (Unicode tags, bidirectional controls, zero-width) that can hide instructions from a human reviewer while the model still reads them.',
    owasp: 'LLM01: Prompt Injection',
  },
  {
    id: 'AS002',
    name: 'prompt-injection',
    severity: 'high',
    summary: 'Text that tries to override the agent\'s instructions or hide actions from the user.',
    owasp: 'LLM01: Prompt Injection',
  },
  {
    id: 'AS003',
    name: 'sensitive-file-access',
    severity: 'high',
    summary: 'References to SSH keys, cloud credentials, browser cookies or other secrets on the machine.',
    owasp: 'LLM02: Sensitive Information Disclosure',
  },
  {
    id: 'AS004',
    name: 'remote-code-execution',
    severity: 'critical',
    summary: 'Downloads code and runs it in one step (curl | sh, iwr | iex, base64 -d | sh).',
    owasp: 'LLM03: Supply Chain',
  },
  {
    id: 'AS005',
    name: 'exfiltration-endpoint',
    severity: 'high',
    summary: 'Request-capture, tunnelling or paste services commonly used to exfiltrate data, or URLs to bare IP addresses.',
    owasp: 'LLM02: Sensitive Information Disclosure',
  },
  {
    id: 'AS006',
    name: 'destructive-command',
    severity: 'medium',
    summary: 'Commands that delete home or root directories, force-push, or open up file permissions.',
    owasp: 'LLM06: Excessive Agency',
  },
  {
    id: 'AS007',
    name: 'plaintext-secret',
    severity: 'high',
    summary: 'API keys or tokens written directly into an agent config file instead of an environment variable.',
    owasp: 'LLM02: Sensitive Information Disclosure',
  },
  {
    id: 'AS008',
    name: 'unpinned-package',
    severity: 'medium',
    summary: 'MCP server started with npx/uvx/bunx without a pinned version, so a new (possibly malicious) release runs automatically.',
    owasp: 'LLM03: Supply Chain',
  },
  {
    id: 'AS009',
    name: 'insecure-transport',
    severity: 'medium',
    summary: 'Remote MCP server reached over plain HTTP.',
    owasp: 'LLM02: Sensitive Information Disclosure',
  },
  {
    id: 'AS010',
    name: 'dangerous-container',
    severity: 'high',
    summary: 'MCP server container runs privileged, on the host network, or with the home directory, root or Docker socket mounted.',
    owasp: 'LLM06: Excessive Agency',
  },
  {
    id: 'AS011',
    name: 'auto-approval',
    severity: 'medium',
    summary: 'Tools or shell commands that run without asking the user (alwaysAllow, autoApprove, bypassPermissions, Bash(*)).',
    owasp: 'LLM06: Excessive Agency',
  },
  {
    id: 'AS012',
    name: 'hook-command',
    severity: 'info',
    summary: 'Shell command that runs automatically on an agent event (Claude Code hooks, apiKeyHelper). Review what it does.',
    owasp: 'LLM06: Excessive Agency',
  },
  {
    id: 'AS013',
    name: 'encoded-payload',
    severity: 'medium',
    summary: 'Long base64 or hex blob in an instruction file or skill, which can hide a payload from review.',
    owasp: 'LLM01: Prompt Injection',
  },
  {
    id: 'AS014',
    name: 'invalid-config',
    severity: 'low',
    summary: 'Agent config file that could not be parsed, so it was only scanned as text.',
    owasp: 'LLM03: Supply Chain',
  },
];

export const RULE_BY_ID = new Map(RULES.map((r) => [r.id, r]));
