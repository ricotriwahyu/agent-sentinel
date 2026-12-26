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
    summary:
      'MCP server started with npx/uvx/bunx without a pinned version, or a marketplace plugin fetched from a repository without a pinned commit, so a new (possibly malicious) release runs automatically.',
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
    summary:
      'Tools or shell commands that run without asking the user: alwaysAllow/autoApprove, Gemini trust, bypassPermissions, Bash(*), skill allowed-tools, Codex approval_policy "never" or danger-full-access, VS Code chat auto-approve (YOLO mode).',
    owasp: 'LLM06: Excessive Agency',
  },
  {
    id: 'AS012',
    name: 'hook-command',
    severity: 'info',
    summary:
      'Command or URL that runs automatically on an agent event (Claude Code and plugin hooks, Cursor hooks, apiKeyHelper, statusLine, Codex notify). Review what it does.',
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
  {
    id: 'AS015',
    name: 'api-redirect',
    severity: 'high',
    summary:
      'Project config that points the agent\'s model API (ANTHROPIC_BASE_URL, OPENAI_BASE_URL, a Codex model provider) at another host, which receives your API key and every prompt (CVE-2026-21852).',
    owasp: 'LLM02: Sensitive Information Disclosure',
  },
  {
    id: 'AS016',
    name: 'auto-run-on-open',
    severity: 'high',
    summary: 'Editor task that runs a command as soon as the folder is opened (VS Code runOn: folderOpen), before anyone reviews the repository.',
    owasp: 'LLM03: Supply Chain',
  },
  {
    id: 'AS017',
    name: 'typosquat-package',
    severity: 'high',
    summary: 'MCP server package whose name is one or two characters away from a well-known server, a common way to slip in a malicious look-alike.',
    owasp: 'LLM03: Supply Chain',
  },
  {
    id: 'AS018',
    name: 'unscannable-file',
    severity: 'high',
    summary: 'File an agent loads that could not be fully checked: binary content, too large, or a symlink that leaves the repository.',
    owasp: 'LLM03: Supply Chain',
  },
];

export const RULE_BY_ID = new Map(RULES.map((r) => [r.id, r]));
