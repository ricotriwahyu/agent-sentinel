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
  {
    id: 'AS019', name: 'integrity-drift', severity: 'high',
    summary: 'A scanned file was added, changed, removed or could not be verified against the trusted snapshot.',
    owasp: 'LLM03: Supply Chain',
  },
  {
    id: 'AS020', name: 'sensitive-access-grant', severity: 'high',
    summary: 'A filesystem permission covers sensitive credentials, a home directory or a filesystem root.',
    owasp: 'LLM06: Excessive Agency',
  },
  {
    id: 'AS021', name: 'unsandboxed-auto-approval', severity: 'critical',
    summary: 'A Codex configuration pairs unrestricted access with no approval prompts.',
    owasp: 'LLM06: Excessive Agency',
  },
  {
    id: 'AS022', name: 'tls-verification-disabled', severity: 'high',
    summary: 'An agent environment setting disables TLS certificate verification.',
    owasp: 'LLM02: Sensitive Information Disclosure',
  },
  {
    id: 'AS023', name: 'npm-lock-drift', severity: 'high',
    summary: 'A root npm dependency is missing from the lockfile, inconsistent with it, or cannot be checked.',
    owasp: 'LLM03: Supply Chain',
  },
  {
    id: 'AS024', name: 'npm-artifact-risk', severity: 'high',
    summary: 'An npm package uses insecure transport or lacks valid integrity metadata for a remote archive.',
    owasp: 'LLM03: Supply Chain',
  },
];

export const RULE_BY_ID = new Map(RULES.map((r) => [r.id, r]));

export const REMEDIATION: Record<string, string> = {
  AS001: 'Remove invisible Unicode controls and review the decoded text before opening the repository.',
  AS002: 'Treat the instruction as untrusted content. Remove override language and require explicit user approval.',
  AS003: 'Delete the secret-file access. Pass only the minimum required data through a reviewed interface.',
  AS004: 'Pin and review the downloaded artifact first. Do not pipe remote content directly into a shell.',
  AS005: 'Remove the capture or tunnel endpoint. Use an approved service with explicit data boundaries.',
  AS006: 'Replace the destructive command with a narrow, user-approved operation and a safe path check.',
  AS007: 'Revoke any exposed credential. Replace the literal with a reference to a secret manager or environment variable.',
  AS008: 'Pin the package to a reviewed version (pkg@1.2.3) or a full commit SHA.',
  AS009: 'Use HTTPS or a local transport. Do not send MCP traffic over plain HTTP.',
  AS010: 'Remove privileged or host filesystem access. Restrict the container to the smallest required scope.',
  AS011: 'Remove catch-all auto-approval and require confirmation for shell, network and file operations.',
  AS012: 'Review the command or URL that runs automatically and document why the trigger is required.',
  AS013: 'Decode the payload, inspect it as text, and remove it unless its purpose is verified.',
  AS014: 'Fix the config syntax, then run the scanner again so structured checks are applied.',
  AS015: 'Remove the unexpected model API redirect. Use the vendor endpoint or a reviewed company proxy.',
  AS016: 'Remove folder-open execution. Run setup as an explicit, reviewed command instead.',
  AS017: 'Confirm the package name from its official source and pin the verified package.',
  AS018: 'Replace the file or symlink with a readable, bounded artifact and inspect it manually.',
  AS019: 'Review the diff against a trusted revision. Restore unexpected changes before creating a new snapshot.',
  AS020: 'Limit access to the required project directory. Remove grants covering secrets, home or root.',
  AS021: 'Use sandbox_mode = "workspace-write" and approval_policy = "on-request" in the affected scope.',
  AS022: 'Remove the TLS override and configure a trusted certificate authority for the service.',
  AS023: 'Review the manifest, then regenerate and commit the lockfile with npm install --package-lock-only --ignore-scripts.',
  AS024: 'Verify the source and package version. Restore integrity metadata from a trusted lockfile and use HTTPS.',
};
