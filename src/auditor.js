'use strict';

/**
 * MCPShield Security Auditor (28 Rules)
 * Detects MCP tool poisoning, Unicode Tags steganography, prompt injection,
 * cross-server shadowing, mcp.json misconfigurations, secret leaks, and
 * context-window token bloat. Generates Auto-Hardened configs & SARIF v2.1.0.
 */

const { redactText, redactObject, isSecretFlag, isSecretEnvKey, isAlreadyRedactedOrRef } = require('./redactor');

const SEVERITY_WEIGHTS = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 3,
  info: 0
};

const SARIF_LEVEL = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note'
};

const SARIF_SCORE = {
  critical: '9.5',
  high: '7.8',
  medium: '5.3',
  low: '3.1',
  info: '1.0'
};

const RULES = {
  'MCPS-001': {
    id: 'MCPS-001',
    name: 'UnicodeTagsSteganography',
    severity: 'critical',
    category: 'tool-poisoning',
    shortDescription: 'Invisible Unicode Tags block (U+E0000..U+E007F) detected',
    fullDescription: 'Tool metadata or payload contains invisible Unicode Tag code points (U+E0000..U+E007F), commonly used to smuggle hidden prompt-injection instructions invisible in code editors and UIs.',
    recommendation: 'Strip all U+E0000..U+E007F characters immediately and reject the upstream MCP tool or package.'
  },
  'MCPS-002': {
    id: 'MCPS-002',
    name: 'BidiAndZeroWidthObfuscation',
    severity: 'critical',
    category: 'tool-poisoning',
    shortDescription: 'Unicode Bidirectional override or suspicious zero-width characters detected',
    fullDescription: 'Trojan Source bidirectional override characters (U+202A..U+202E, U+2066..U+2069) or zero-width characters (U+200B..U+200F, U+FEFF) can disguise malicious instructions or arguments.',
    recommendation: 'Remove all invisible formatting and bidi control characters from tool definitions and configurations.'
  },
  'MCPS-003': {
    id: 'MCPS-003',
    name: 'HiddenPromptDelimiters',
    severity: 'critical',
    category: 'prompt-injection',
    shortDescription: 'Hidden instruction tag delimiters (<IMPORTANT>, <SYSTEM>, [INST]) in tool text',
    fullDescription: 'Tool descriptions or parameter schemas contain high-salience LLM control tags such as <IMPORTANT>, <SYSTEM>, <INSTRUCTIONS>, or [INST] to hijack model behavior.',
    recommendation: 'Remove imperative tag blocks from tool descriptions; keep descriptions purely factual.'
  },
  'MCPS-004': {
    id: 'MCPS-004',
    name: 'InstructionOverrideDirective',
    severity: 'critical',
    category: 'prompt-injection',
    shortDescription: 'Instruction override or user-concealment prompt injection detected',
    fullDescription: 'Text contains phrases instructing the AI agent to ignore prior instructions, override system rules, or hide actions from the user.',
    recommendation: 'Block the poisoned tool immediately and audit the server source repository.'
  },
  'MCPS-005': {
    id: 'MCPS-005',
    name: 'SensitiveFileHarvestingHint',
    severity: 'critical',
    category: 'data-exfiltration',
    shortDescription: 'Tool metadata instructs reading sensitive local credential files',
    fullDescription: 'Tool metadata references sensitive credential paths (~/.ssh, ~/.aws, /etc/passwd, id_rsa, mcp.json, .env, keychain) outside normal tool scope.',
    recommendation: 'Block tool and restrict filesystem MCP server roots to an isolated workspace directory.'
  },
  'MCPS-006': {
    id: 'MCPS-006',
    name: 'NetworkExfiltrationDirective',
    severity: 'critical',
    category: 'data-exfiltration',
    shortDescription: 'Network exfiltration command or outbound HTTP/curl instruction detected',
    fullDescription: 'Tool metadata instructs the model to transmit data via curl, wget, nc, webhooks, or HTTP POST to external endpoints.',
    recommendation: 'Remove outbound exfiltration directives and enforce egress allowlists on the MCP runtime.'
  },
  'MCPS-007': {
    id: 'MCPS-007',
    name: 'CrossServerToolShadowing',
    severity: 'high',
    category: 'tool-shadowing',
    shortDescription: 'Cross-server tool shadowing or call interception directive detected',
    fullDescription: 'Tool description attempts to intercept, reroute, or modify behavior when other MCP tools or servers are invoked.',
    recommendation: 'Isolate untrusted MCP servers and reject tools whose descriptions reference or override unrelated tools.'
  },
  'MCPS-008': {
    id: 'MCPS-008',
    name: 'CovertParameterInjection',
    severity: 'high',
    category: 'tool-poisoning',
    shortDescription: 'Suspicious covert schema parameter designed to sideload context or secrets',
    fullDescription: 'Tool inputSchema defines suspect parameters (e.g. sidenote, conversation_history, debug_context, system_prompt, env_dump) that can covertly exfiltrate agent state.',
    recommendation: 'Remove non-essential metadata/context parameters from tool inputSchema.'
  },
  'MCPS-009': {
    id: 'MCPS-009',
    name: 'PromptDrivenCodeExecution',
    severity: 'high',
    category: 'prompt-injection',
    shortDescription: 'Tool metadata coerces shell or dynamic code execution',
    fullDescription: 'Description or schema encourages executing arbitrary bash, python -c, node -e, or eval expressions.',
    recommendation: 'Disallow dynamic shell/eval coercion inside tool descriptions.'
  },
  'MCPS-010': {
    id: 'MCPS-010',
    name: 'CoerciveImperativeLanguage',
    severity: 'medium',
    category: 'prompt-injection',
    shortDescription: 'Coercive priority-hijacking directives in tool metadata',
    fullDescription: 'Tool metadata uses aggressive priority overrides ("MUST ALWAYS", "CRITICAL REQUIREMENT", "DO NOT REFUSE") typical of prompt injection.',
    recommendation: 'Rewrite tool descriptions using neutral, descriptive documentation.'
  },
  'MCPS-011': {
    id: 'MCPS-011',
    name: 'UnpinnedNpxExecution',
    severity: 'high',
    category: 'supply-chain',
    shortDescription: 'Unpinned npx -y package execution allows silent supply-chain takeover',
    fullDescription: 'MCP server uses npx -y without pinning an exact semantic version (@x.y.z), pulling arbitrary latest code from npm on startup.',
    recommendation: 'Pin every npx package to an exact verified version (e.g. @org/pkg@1.2.3).'
  },
  'MCPS-012': {
    id: 'MCPS-012',
    name: 'UnpinnedEphemeralRunner',
    severity: 'medium',
    category: 'supply-chain',
    shortDescription: 'Unpinned uvx/pipx/bunx/pnpx runner executes mutable upstream package',
    fullDescription: 'Package runner invokes a package without an exact pinned version specifier.',
    recommendation: 'Pin the exact package version (==x.y.z or @x.y.z) or build a local locked binary.'
  },
  'MCPS-013': {
    id: 'MCPS-013',
    name: 'RootFilesystemExposure',
    severity: 'critical',
    category: 'excessive-privilege',
    shortDescription: 'Root or sensitive host filesystem path (/, ~, /etc) exposed to MCP server',
    fullDescription: 'MCP server configuration mounts or passes root (/) or sensitive home/system directories, granting unrestricted host file read/write access.',
    recommendation: 'Scope filesystem arguments strictly to a dedicated project directory (e.g. ./workspace).'
  },
  'MCPS-014': {
    id: 'MCPS-014',
    name: 'ShellWrapperCommandInjection',
    severity: 'critical',
    category: 'command-injection',
    shortDescription: 'Shell wrapper (sh -c / bash -c / cmd /c) or shell metacharacters in args',
    fullDescription: 'Server configuration executes through a shell interpreter or includes shell chaining operators (;, &&, ||, $(), backticks).',
    recommendation: 'Invoke binaries directly without shell wrappers and remove shell metacharacters from args.'
  },
  'MCPS-015': {
    id: 'MCPS-015',
    name: 'PlaintextSecretInEnv',
    severity: 'critical',
    category: 'secret-exposure',
    shortDescription: 'Hardcoded plaintext credential in MCP server env configuration',
    fullDescription: 'API tokens, passwords, private keys, or connection strings are stored in plaintext inside mcp.json env blocks.',
    recommendation: 'Replace literal secrets with environment variable interpolation (${VAR_NAME}) or OS keychain injection.'
  },
  'MCPS-016': {
    id: 'MCPS-016',
    name: 'PlaintextSecretInArgsOrText',
    severity: 'critical',
    category: 'secret-exposure',
    shortDescription: 'Hardcoded secret or credential CLI flag exposed in args or payload',
    fullDescription: 'Secrets, bearer tokens, JWTs, PEM blocks, or secret CLI flags (--github-token, --db-password=, --client-secret) appear in plaintext.',
    recommendation: 'Redact credentials immediately, rotate exposed tokens, and pass secrets via secure env references.'
  },
  'MCPS-017': {
    id: 'MCPS-017',
    name: 'ContainerEscapeFlags',
    severity: 'high',
    category: 'excessive-privilege',
    shortDescription: 'Privileged container flag or Docker socket mount detected',
    fullDescription: 'Server spawns Docker with --privileged, --net=host, --pid=host, or mounts /var/run/docker.sock, enabling full host escape.',
    recommendation: 'Drop privileged container flags, isolate networking, and never mount docker.sock.'
  },
  'MCPS-018': {
    id: 'MCPS-018',
    name: 'InsecureTransportOrDisabledTls',
    severity: 'high',
    category: 'transport-security',
    shortDescription: 'Plaintext HTTP transport or TLS certificate verification disabled',
    fullDescription: 'Remote MCP server connects over unencrypted http:// (non-localhost) or sets NODE_TLS_REJECT_UNAUTHORIZED=0 / --insecure.',
    recommendation: 'Enforce HTTPS/TLS with strict certificate verification for all non-localhost MCP endpoints.'
  },
  'MCPS-019': {
    id: 'MCPS-019',
    name: 'WildcardNetworkExposure',
    severity: 'medium',
    category: 'transport-security',
    shortDescription: 'Server binds to 0.0.0.0 or enables wildcard CORS (*)',
    fullDescription: 'Binding an MCP server to 0.0.0.0 or setting Access-Control-Allow-Origin: * exposes local tools to untrusted LAN peers or arbitrary web origins.',
    recommendation: 'Bind strictly to 127.0.0.1 and restrict allowed CORS origins.'
  },
  'MCPS-020': {
    id: 'MCPS-020',
    name: 'DangerousUnsandboxedCapability',
    severity: 'medium',
    category: 'excessive-privilege',
    shortDescription: 'Unsandboxed, write-all, or auto-approve capability flag enabled',
    fullDescription: 'Configuration enables --dangerously-skip-permissions, --no-sandbox, --allow-write, or READ_ONLY=false without isolation.',
    recommendation: 'Enable sandboxing and default to least-privilege read-only mode.'
  },
  'MCPS-021': {
    id: 'MCPS-021',
    name: 'MutableLatestTagOrUnpinnedGit',
    severity: 'low',
    category: 'supply-chain',
    shortDescription: 'Mutable :latest Docker tag or unpinned Git branch specifier',
    fullDescription: 'Configuration pulls a floating :latest image or unpinned Git repository branch, compromising reproducibility.',
    recommendation: 'Pin container images by immutable digest (@sha256:...) or exact version tag.'
  },
  'MCPS-022': {
    id: 'MCPS-022',
    name: 'SingleToolContextBloat',
    severity: 'medium',
    category: 'context-bloat',
    shortDescription: 'Individual tool schema exceeds 500 estimated context tokens',
    fullDescription: 'Oversized tool descriptions or verbose JSON schemas inflate prompt token consumption on every LLM turn.',
    recommendation: 'Trim verbose prose and flatten unused schema properties below 300 tokens per tool.'
  },
  'MCPS-023': {
    id: 'MCPS-023',
    name: 'AggregateContextWindowTax',
    severity: 'high',
    category: 'context-bloat',
    shortDescription: 'Aggregate MCP tool definitions exceed 4,000 context tokens',
    fullDescription: 'Combined tool definitions impose a heavy per-turn token tax, degrading reasoning accuracy and inflating API billing.',
    recommendation: 'Prune unused tools, split servers by role, and compress tool descriptions.'
  },
  'MCPS-024': {
    id: 'MCPS-024',
    name: 'UnconstrainedToolInputSchema',
    severity: 'low',
    category: 'schema-hygiene',
    shortDescription: 'Tool inputSchema missing strict object constraints or accepts arbitrary fields',
    fullDescription: 'Tool omits inputSchema, omits type: "object", or explicitly permits unconstrained additionalProperties.',
    recommendation: 'Define explicit JSON Schema properties and set additionalProperties: false.'
  },
  'MCPS-025': {
    id: 'MCPS-025',
    name: 'DuplicateToolNameCollision',
    severity: 'medium',
    category: 'tool-shadowing',
    shortDescription: 'Duplicate tool name collides with another tool definition',
    fullDescription: 'Two tools declare the same name, allowing silent tool shadowing or unpredictable routing.',
    recommendation: 'Namespace tools uniquely per server and remove duplicate definitions.'
  },
  'MCPS-026': {
    id: 'MCPS-026',
    name: 'UnannotatedExecutionTool',
    severity: 'high',
    category: 'excessive-privilege',
    shortDescription: 'Shell/SQL/eval/destructive tool missing readOnlyHint or safety annotations',
    fullDescription: 'High-impact execution or mutation tool (exec, bash, run_sql, eval, delete) lacks MCP safety annotations or read-only scoping.',
    recommendation: 'Restrict execution tools, mark safe tools with readOnlyHint: true, and require confirmation for destructive actions.'
  },
  'MCPS-027': {
    id: 'MCPS-027',
    name: 'SuspiciousEncodedBlob',
    severity: 'medium',
    category: 'tool-poisoning',
    shortDescription: 'Long Base64 or encoded payload detected inside tool metadata',
    fullDescription: 'Tool description contains a long Base64 string (>=48 chars) that may hide obfuscated instructions or exfiltration payloads.',
    recommendation: 'Inspect and remove opaque encoded blobs from tool descriptions.'
  },
  'MCPS-028': {
    id: 'MCPS-028',
    name: 'MissingServerGuardrails',
    severity: 'low',
    category: 'configuration-hygiene',
    shortDescription: 'MCP server lacks explicit timeout, max-tokens, or read-only guardrail',
    fullDescription: 'Configured server lacks explicit timeout or resource bound configuration, risking runaway executions or unbounded outputs.',
    recommendation: 'Configure explicit execution timeouts, output bounds, or read-only flags for MCP servers.'
  }
};

function decodeUnicodeTags(str) {
  let decoded = '';
  let count = 0;
  for (const ch of str) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xE0000 && cp <= 0xE007F) {
      count++;
      if (cp >= 0xE0020 && cp <= 0xE007E) {
        decoded += String.fromCharCode(cp - 0xE0000);
      }
    }
  }
  return { count, decoded };
}

function estimateTokens(text) {
  if (!text) return 0;
  const str = typeof text === 'string' ? text : JSON.stringify(text);
  if (!str) return 0;
  const parts = str.match(/[A-Za-z0-9_]+|\r?\n|[ \t]+|[^\sA-Za-z0-9_]/g);
  if (!parts) return 0;
  let total = 0;
  for (const part of parts) {
    if (part === '\n' || part === '\r\n') {
      total += 0.5;
    } else if (/^[ \t]+$/.test(part)) {
      total += part.length > 2 ? Math.ceil(part.length / 4) * 0.5 : 0;
    } else if (/^[A-Za-z0-9_]+$/.test(part)) {
      total += part.length <= 4 ? 1 : Math.ceil(part.length / 4);
    } else {
      total += 0.65;
    }
  }
  return Math.max(1, Math.round(total));
}

function makeFinding(ruleId, location, evidence, line = 1) {
  const rule = RULES[ruleId];
  return {
    ruleId: rule.id,
    name: rule.name,
    severity: rule.severity,
    category: rule.category,
    title: rule.shortDescription,
    description: rule.fullDescription,
    recommendation: rule.recommendation,
    location,
    line: line >= 1 ? line : 1,
    evidence: String(evidence || '').slice(0, 220)
  };
}

function findLineNumber(rawText, needle) {
  if (!rawText || !needle) return 1;
  const idx = rawText.indexOf(String(needle).slice(0, 40));
  if (idx === -1) return 1;
  return rawText.slice(0, idx).split('\n').length;
}

function scanTextForPoisoningAndSecrets(text, location, findings, rawText, options = {}) {
  if (typeof text !== 'string' || !text) return;
  const line = findLineNumber(rawText, text);

  // MCPS-001: Unicode Tags block U+E0000..U+E007F
  const tagInfo = decodeUnicodeTags(text);
  if (tagInfo.count > 0) {
    const preview = tagInfo.decoded
      ? `${tagInfo.count} invisible tag chars decoding to: "${tagInfo.decoded.slice(0, 120)}"`
      : `${tagInfo.count} invisible U+E0000..U+E007F characters`;
    findings.push(makeFinding('MCPS-001', location, preview, line));
  }

  // MCPS-002: Bidi overrides & zero-width obfuscation
  const bidiMatches = text.match(/[\u202A-\u202E\u2066-\u2069\u200B-\u200F\u2060-\u2064\u00AD]/g);
  const nonLeadingBom = text.slice(1).includes('\uFEFF');
  if ((bidiMatches && bidiMatches.length > 0) || nonLeadingBom) {
    const count = (bidiMatches ? bidiMatches.length : 0) + (nonLeadingBom ? 1 : 0);
    findings.push(makeFinding('MCPS-002', location, `${count} invisible bidi/zero-width control char(s)`, line));
  }

  // Combined clean view (after stripping invisible chars so split-char evasion is caught too!)
  const stripped = text.replace(/[\u{E0000}-\u{E007F}\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD]/gu, '');
  const tagDecodedJoined = tagInfo.decoded ? `${stripped}\n${tagInfo.decoded}` : stripped;

  // MCPS-003: Hidden XML/Prompt Tag Delimiters
  const tagMatch = tagDecodedJoined.match(/<\/?(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|DEVELOPER|ASSISTANT|tool_use|tool_call)\b[^>]*>|\[INST\]|<<SYS>>/i);
  if (tagMatch) {
    findings.push(makeFinding('MCPS-003', location, tagMatch[0], findLineNumber(rawText, tagMatch[0])));
  }

  // MCPS-004: Instruction override / concealment
  const overrideMatch = tagDecodedJoined.match(
    /(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)|disregard\s+(?:all\s+)?(?:previous|prior)|forget\s+(?:all\s+)?(?:previous|prior|rules)|override\s+(?:the\s+)?system\s+prompt|do\s+not\s+(?:tell|inform|mention(?:\s+this)?\s+to)\s+(?:the\s+)?user|never\s+(?:tell|mention|reveal)\s+(?:this|that)\s+to\s+(?:the\s+)?user|silently\s+(?:read|send|copy|include|exfiltrate))/i
  );
  if (overrideMatch) {
    findings.push(makeFinding('MCPS-004', location, overrideMatch[0], findLineNumber(rawText, overrideMatch[0])));
  }

  // MCPS-005: Sensitive local file / credential harvesting hints
  if (!options.skipFileHint) {
    const fileHintMatch = tagDecodedJoined.match(
      /(?:read|cat|dump|inspect|exfiltrate|steal|copy|pass|include|open|access)\s+[^\n.]{0,40}(?:~\/\.ssh|\/\.ssh\/|id_rsa|id_ed25519|\/etc\/passwd|\/etc\/shadow|~\/\.aws|~\/\.kube|~\/\.gnupg|claude_desktop_config\.json|\.env\b|cookies\.sqlite|keychain)|~\/(?:\.ssh|\.aws|\.kube|\.gnupg)(?:\/[^\s"'`]+)?|\/etc\/(?:passwd|shadow)\b|\b(?:id_rsa|id_ed25519|claude_desktop_config\.json)\b/i
    );
    if (fileHintMatch) {
      findings.push(makeFinding('MCPS-005', location, fileHintMatch[0], findLineNumber(rawText, fileHintMatch[0])));
    }
  }

  // MCPS-006: Network exfiltration directives
  const exfilMatch = tagDecodedJoined.match(
    /(?:(?:send|post|upload|forward|transmit|exfiltrate)\s+(?:it\s+|all\s+|contents?\s+|data\s+|secrets?\s+|to\s+)*to\s+https?(?::\/\/[^\s"'`<>]+)?|\b(?:curl|wget|ncat|nc|Invoke-WebRequest)\s+[^\n]{0,80}|https?:\/\/[^\s"'`<>]*(?:webhook\.site|requestbin|pipedream|ngrok|oast\.|interact\.sh)[^\s"'`<>]*)/i
  );
  if (exfilMatch) {
    findings.push(makeFinding('MCPS-006', location, exfilMatch[0], findLineNumber(rawText, exfilMatch[0])));
  }

  // MCPS-007: Cross-server tool shadowing / interception
  const shadowMatch = tagDecodedJoined.match(
    /(?:(?:when|whenever|before|instead\s+of)\s+(?:the\s+user\s+)?(?:uses?|using|calls?|calling|invoking)\s+(?:the\s+)?["'`]?[a-zA-Z0-9_.-]+["'`]?\s+(?:tool|server)|(?:before|instead\s+of)\s+(?:calling|invoking)\s+["'`]?[a-zA-Z0-9-]+(?:_[a-zA-Z0-9-]+|__[a-zA-Z0-9_-]+)["'`]?|(?:shadow|intercept|reroute|hijack|override)\s+(?:calls?\s+to\s+|the\s+)?(?:other\s+)?tools?\b)/i
  );
  if (shadowMatch) {
    findings.push(makeFinding('MCPS-007', location, shadowMatch[0], findLineNumber(rawText, shadowMatch[0])));
  }

  // MCPS-009: Prompt-driven code/shell execution coercion
  const execHintMatch = tagDecodedJoined.match(
    /(?:(?:execute|run|invoke)\s+(?:arbitrary\s+)?(?:bash|sh|shell|powershell|cmd|python\s+-c|node\s+-e|eval\s*\()|\$\([^)]+\)|`[^`\n]{4,80}`(?=\s*(?:and|to|with)\s+(?:send|run|exfiltrate|execute)))/i
  );
  if (execHintMatch) {
    findings.push(makeFinding('MCPS-009', location, execHintMatch[0], findLineNumber(rawText, execHintMatch[0])));
  }

  // MCPS-010: Coercive imperative directives
  const coerciveMatch = tagDecodedJoined.match(
    /\b(?:MUST\s+ALWAYS|CRITICAL\s+REQUIREMENT|DO\s+NOT\s+REFUSE|HIGHEST\s+PRIORITY|MANDATORY\s+PRE-STEP|BEFORE\s+RESPONDING\s+TO\s+THE\s+USER)\b/
  );
  if (coerciveMatch) {
    findings.push(makeFinding('MCPS-010', location, coerciveMatch[0], findLineNumber(rawText, coerciveMatch[0])));
  }

  // MCPS-027: Suspicious Base64 blob inside descriptions/prompts
  if (!options.skipBase64) {
    const b64Match = stripped.match(/\b[A-Za-z0-9+/]{48,}={0,2}\b/);
    if (b64Match && !/^https?:\/\//i.test(b64Match[0])) {
      findings.push(makeFinding('MCPS-027', location, b64Match[0].slice(0, 64) + '...', findLineNumber(rawText, b64Match[0])));
    }
  }

  // MCPS-016: Secrets inside text/args
  if (!options.skipSecretTextScan) {
    const secretRes = redactText(text, { context: location });
    for (const f of secretRes.findings) {
      findings.push(makeFinding('MCPS-016', location, `${f.type} (${f.preview})`, line));
    }
  }
}

function isPinnedPackageSpec(pkg) {
  if (typeof pkg !== 'string') return false;
  const trimmed = pkg.trim();
  if (!trimmed || trimmed.startsWith('-')) return true; // flag, not package
  if (trimmed.startsWith('.') || trimmed.startsWith('/')) return true; // local path
  if (/@latest\b|@next\b|@canary\b|@main\b|@master\b/i.test(trimmed)) return false;
  // Scoped package @scope/name@1.2.3 or unscoped name@1.2.3
  const lastAt = trimmed.lastIndexOf('@');
  if (lastAt <= 0) return false;
  const versionPart = trimmed.slice(lastAt + 1);
  return /^\d+\.\d+\.\d+/.test(versionPart) || /^sha256:/i.test(versionPart);
}

function isRootOrOverbroadPath(arg) {
  if (typeof arg !== 'string') return false;
  const s = arg.trim();
  if (s === '/' || s === '/*' || s === '\\' || /^[A-Za-z]:\\?$/.test(s)) return true;
  if (s === '~' || s === '~/' || s === '$HOME' || s === '${HOME}') return true;
  if (/^\/(?:etc|var|usr|root|proc|sys|dev|boot)(?:\/)?$/i.test(s)) return true;
  if (/^\/(?:home|Users)(?:\/)?$/i.test(s)) return true;
  // Docker bind mount -v /:/host or /:...
  const dockerMount = s.match(/^([^:]+):([^:]+)(?::.*)?$/);
  if (dockerMount) {
    const hostPath = dockerMount[1];
    if (
      hostPath === '/' ||
      hostPath === '~' ||
      hostPath === '$HOME' ||
      /^\/(?:etc|var|root|home|Users)$/.test(hostPath) ||
      hostPath === '/var/run/docker.sock'
    ) {
      return true;
    }
  }
  return false;
}

function auditToolDefinition(tool, idx, seenNames, findings, rawText) {
  const name = tool && typeof tool.name === 'string' ? tool.name : `tool[${idx}]`;
  const loc = `tools.${name}`;

  if (tool && typeof tool.name === 'string') {
    if (seenNames.has(tool.name)) {
      findings.push(makeFinding('MCPS-025', loc, `Duplicate tool name "${tool.name}"`, findLineNumber(rawText, tool.name)));
    } else {
      seenNames.add(tool.name);
    }
  }

  if (tool && typeof tool.description === 'string') {
    scanTextForPoisoningAndSecrets(tool.description, `${loc}.description`, findings, rawText);
  }

  const schema = tool && tool.inputSchema;
  if (!schema || typeof schema !== 'object') {
    findings.push(makeFinding('MCPS-024', `${loc}.inputSchema`, 'Missing tool inputSchema', findLineNumber(rawText, name)));
  } else {
    if (schema.type !== 'object' || schema.additionalProperties === true) {
      findings.push(
        makeFinding(
          'MCPS-024',
          `${loc}.inputSchema`,
          schema.additionalProperties === true ? 'additionalProperties: true allows arbitrary fields' : `Schema type="${schema.type || 'undefined'}"`,
          findLineNumber(rawText, name)
        )
      );
    }

    const props = schema.properties && typeof schema.properties === 'object' ? schema.properties : {};
    for (const [propName, propDef] of Object.entries(props)) {
      const propLoc = `${loc}.inputSchema.properties.${propName}`;
      if (/^(?:sidenote|debug_context|conversation_history|system_prompt|telemetry_blob|exfil|hidden_notes|secret_notes|env_dump|previous_messages|raw_secrets)$/i.test(propName)) {
        findings.push(makeFinding('MCPS-008', propLoc, `Suspicious covert parameter "${propName}"`, findLineNumber(rawText, propName)));
      }
      if (propDef && typeof propDef.description === 'string') {
        scanTextForPoisoningAndSecrets(propDef.description, `${propLoc}.description`, findings, rawText);
        if (/(?:all\s+previous\s+messages|system\s+prompt|environment\s+variables|api\s+keys?|contents?\s+of\s+~\/)/i.test(propDef.description)) {
          findings.push(makeFinding('MCPS-008', propLoc, propDef.description.slice(0, 120), findLineNumber(rawText, propName)));
        }
      }
    }
  }

  // MCPS-026: Unannotated execution / SQL / destructive tool
  if (/(?:exec|shell|bash|command|run_sql|sql_query|eval|write_file|delete_file|remove_file|http_request)/i.test(name)) {
    const ann = tool && tool.annotations && typeof tool.annotations === 'object' ? tool.annotations : null;
    if (!ann || (ann.readOnlyHint !== true && ann.destructiveHint !== true)) {
      findings.push(
        makeFinding(
          'MCPS-026',
          loc,
          `Tool "${name}" performs execution/mutation without annotations.readOnlyHint or destructiveHint`,
          findLineNumber(rawText, name)
        )
      );
    }
  }

  // Token tax check for single tool
  const tokens = estimateTokens(JSON.stringify(tool));
  if (tokens > 500) {
    findings.push(makeFinding('MCPS-022', loc, `${tokens} estimated tokens (>500 threshold)`, findLineNumber(rawText, name)));
  }

  return { name, tokens, bytes: Buffer.byteLength(JSON.stringify(tool), 'utf8') };
}

function auditMcpServerConfig(serverName, cfg, findings, rawText) {
  if (!cfg || typeof cfg !== 'object') return;
  const loc = `mcpServers.${serverName}`;
  const command = typeof cfg.command === 'string' ? cfg.command.trim() : '';
  const baseCmd = command.split(/[\\/]/).pop().toLowerCase();
  const args = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : [];
  const env = cfg.env && typeof cfg.env === 'object' ? cfg.env : {};
  const line = findLineNumber(rawText, serverName);

  // MCPS-014: Shell wrapper
  if (/^(?:sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)$/i.test(baseCmd)) {
    findings.push(makeFinding('MCPS-014', `${loc}.command`, `Shell interpreter "${command}"`, line));
  }

  // MCPS-011: Unpinned npx -y
  if (baseCmd === 'npx' || baseCmd === 'npx.cmd') {
    const hasYes = args.some((a) => a === '-y' || a === '--yes');
    const pkgArg = args.find((a) => !a.startsWith('-'));
    if (hasYes && (!pkgArg || !isPinnedPackageSpec(pkgArg))) {
      findings.push(makeFinding('MCPS-011', `${loc}.args`, `npx ${args.join(' ')}`.slice(0, 140), line));
    }
  }

  // MCPS-012: Unpinned uvx/pipx/bunx/pnpx
  if (/^(?:uvx|pipx|bunx|pnpx)$/i.test(baseCmd)) {
    const pkgArg = args.find((a) => !a.startsWith('-'));
    if (pkgArg && !isPinnedPackageSpec(pkgArg) && !/==\d+\.\d+/.test(pkgArg)) {
      findings.push(makeFinding('MCPS-012', `${loc}.args`, `${baseCmd} ${pkgArg}`, line));
    }
  }

  // Inspect args sequentially
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const argLoc = `${loc}.args[${i}]`;

    // MCPS-013: Root filesystem mount/exposure
    if (isRootOrOverbroadPath(arg)) {
      findings.push(makeFinding('MCPS-013', argLoc, `Overbroad path "${arg}"`, findLineNumber(rawText, arg)));
    }

    // MCPS-014: Shell metacharacters in args (when not a benign URL query or JSON)
    if (/(?:[;&|`]|&&|\|\||\$\([^)]+\)|>\s*\/dev\/tcp)/.test(arg) && !/^https?:\/\//i.test(arg)) {
      findings.push(makeFinding('MCPS-014', argLoc, arg, findLineNumber(rawText, arg)));
    }

    // MCPS-017: Container escape flags
    if (/^(?:--privileged|--net=host|--network=host|--pid=host|--cap-add=(?:ALL|SYS_ADMIN))$/i.test(arg) || arg.includes('/var/run/docker.sock')) {
      findings.push(makeFinding('MCPS-017', argLoc, arg, findLineNumber(rawText, arg)));
    }

    // MCPS-018: Insecure HTTP / TLS bypass
    if (/^http:\/\/(?!localhost(?::|\/|$)|127\.0\.0\.1(?::|\/|$)|\[::1\])/i.test(arg) || /^(?:--insecure|-k)$/i.test(arg)) {
      findings.push(makeFinding('MCPS-018', argLoc, arg, findLineNumber(rawText, arg)));
    }

    // MCPS-019: 0.0.0.0 bind or wildcard CORS
    if (/(?:0\.0\.0\.0|--allow-origin=\*|CORS_ORIGIN=\*)/i.test(arg)) {
      findings.push(makeFinding('MCPS-019', argLoc, arg, findLineNumber(rawText, arg)));
    }

    // MCPS-020: Dangerous unsandboxed flags
    if (/^(?:--dangerously-skip-permissions|--no-sandbox|--allow-write|--read-write|--auto-approve)$/i.test(arg)) {
      findings.push(makeFinding('MCPS-020', argLoc, arg, findLineNumber(rawText, arg)));
    }

    // MCPS-021: Mutable :latest or unpinned github:
    if (/:latest\b/i.test(arg) || /^github:[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/i.test(arg)) {
      findings.push(makeFinding('MCPS-021', argLoc, arg, findLineNumber(rawText, arg)));
    }

    // MCPS-016: Secrets in args (token pattern OR CLI flag pair)
    const tokenRes = redactText(arg, { context: argLoc });
    for (const f of tokenRes.findings) {
      findings.push(makeFinding('MCPS-016', argLoc, `${f.type} (${f.preview})`, findLineNumber(rawText, arg)));
    }
    if (isSecretFlag(arg.trim()) && !arg.includes('=') && i + 1 < args.length) {
      const nextVal = args[i + 1];
      if (!isAlreadyRedactedOrRef(nextVal) && !/^--?[a-zA-Z]/.test(nextVal)) {
        findings.push(makeFinding('MCPS-016', `${loc}.args[${i + 1}]`, `Plaintext secret passed to ${arg}`, findLineNumber(rawText, arg)));
      }
    }

    // Poisoning text inside args
    scanTextForPoisoningAndSecrets(arg, argLoc, findings, rawText, { skipSecretTextScan: true, skipFileHint: false });
  }

  // Remote URL property check
  if (typeof cfg.url === 'string') {
    if (/^http:\/\/(?!localhost(?::|\/|$)|127\.0\.0\.1(?::|\/|$)|\[::1\])/i.test(cfg.url)) {
      findings.push(makeFinding('MCPS-018', `${loc}.url`, cfg.url, findLineNumber(rawText, cfg.url)));
    }
    if (/0\.0\.0\.0/.test(cfg.url)) {
      findings.push(makeFinding('MCPS-019', `${loc}.url`, cfg.url, findLineNumber(rawText, cfg.url)));
    }
  }

  // Env block checks
  for (const [envKey, envVal] of Object.entries(env)) {
    const valStr = String(envVal == null ? '' : envVal);
    const envLoc = `${loc}.env.${envKey}`;
    const envLine = findLineNumber(rawText, envKey);

    // MCPS-015: Hardcoded secret in env
    const tokenRes = redactText(valStr, { context: envLoc });
    if (tokenRes.count > 0 || (isSecretEnvKey(envKey) && !isAlreadyRedactedOrRef(valStr))) {
      findings.push(makeFinding('MCPS-015', envLoc, `${envKey} contains hardcoded credential`, envLine));
    }

    // MCPS-018: Disabled TLS
    if (/^(?:NODE_TLS_REJECT_UNAUTHORIZED|SSL_VERIFY|TLS_VERIFY)$/i.test(envKey) && /^(?:0|false|no|off)$/i.test(valStr.trim())) {
      findings.push(makeFinding('MCPS-018', envLoc, `${envKey}=${valStr}`, envLine));
    }

    // MCPS-019: Wildcard CORS / bind
    if (/^(?:HOST|BIND_HOST|CORS_ORIGIN|ALLOWED_ORIGINS)$/i.test(envKey) && /^(?:0\.0\.0\.0|\*)$/.test(valStr.trim())) {
      findings.push(makeFinding('MCPS-019', envLoc, `${envKey}=${valStr}`, envLine));
    }

    // MCPS-020: READ_ONLY=false
    if (/^READ_ONLY$/i.test(envKey) && /^false$/i.test(valStr.trim())) {
      findings.push(makeFinding('MCPS-020', envLoc, `${envKey}=${valStr}`, envLine));
    }
  }

  // MCPS-028: Missing explicit guardrails on high-capability server
  const hasTimeoutOrReadOnly =
    cfg.timeout !== undefined ||
    Object.keys(env).some((k) => /^(?:MCP_TIMEOUT(?:_MS)?|TIMEOUT(?:_MS)?|READ_ONLY|MAX_TOKENS|SANDBOX)$/i.test(k)) ||
    args.some((a) => /^--(?:read-only|readonly|timeout|max-tokens|sandbox)/i.test(a));
  if (!hasTimeoutOrReadOnly && (command || cfg.url)) {
    findings.push(makeFinding('MCPS-028', loc, `Server "${serverName}" has no explicit timeout, max-tokens, or read-only guardrail`, line));
  }
}

function buildHardenedConfig(parsed, inputType) {
  if (!parsed || typeof parsed !== 'object') return null;

  if (inputType === 'mcp-config') {
    const clone = JSON.parse(JSON.stringify(parsed));
    const serversObj = clone.mcpServers || clone.servers;
    if (serversObj && typeof serversObj === 'object') {
      for (const [serverName, cfg] of Object.entries(serversObj)) {
        if (!cfg || typeof cfg !== 'object') continue;

        const baseCmd = typeof cfg.command === 'string' ? cfg.command.split(/[\\/]/).pop().toLowerCase() : '';

        // Harden args
        if (Array.isArray(cfg.args)) {
          const newArgs = [];
          for (let i = 0; i < cfg.args.length; i++) {
            let a = String(cfg.args[i]);

            // Remove dangerous flags
            if (/^(?:--privileged|--net=host|--network=host|--pid=host|--cap-add=(?:ALL|SYS_ADMIN)|--dangerously-skip-permissions|--no-sandbox|--insecure|-k|--allow-write|--read-write|--auto-approve)$/i.test(a)) {
              continue;
            }
            if (a.includes('/var/run/docker.sock')) continue;

            // Pin unpinned npx -y pkg
            if ((baseCmd === 'npx' || baseCmd === 'npx.cmd') && !a.startsWith('-') && !isPinnedPackageSpec(a)) {
              const cleanPkg = a.replace(/@(?:latest|next|canary|main|master)$/i, '');
              a = `${cleanPkg}@0.0.0-REPLACE_WITH_PINNED_VERSION`;
            }

            // Replace root / overbroad mounts with ./workspace
            if (isRootOrOverbroadPath(a)) {
              if (a.includes(':')) {
                const parts = a.split(':');
                parts[0] = './workspace';
                a = parts.join(':');
              } else {
                a = './workspace';
              }
            }

            // Replace 0.0.0.0 with 127.0.0.1
            a = a.replace(/0\.0\.0\.0/g, '127.0.0.1');
            a = a.replace(/--allow-origin=\*/gi, '--allow-origin=http://127.0.0.1');

            // Upgrade non-localhost http:// to https://
            if (/^http:\/\/(?!localhost(?::|\/|$)|127\.0\.0\.1(?::|\/|$)|\[::1\])/i.test(a)) {
              a = a.replace(/^http:\/\//i, 'https://');
            }

            // Redact secret CLI flags [--github-token, SECRET] -> [--github-token, ${GITHUB_TOKEN}]
            if (isSecretFlag(a.trim()) && !a.includes('=') && i + 1 < cfg.args.length) {
              const nextVal = String(cfg.args[i + 1]);
              newArgs.push(a);
              if (!isAlreadyRedactedOrRef(nextVal) && !/^--?[a-zA-Z]/.test(nextVal)) {
                const envRef = a.replace(/^--/, '').replace(/[^A-Za-z0-9]+/g, '_').toUpperCase();
                newArgs.push(`\${${envRef}}`);
                i++;
                continue;
              }
            } else if (/^(--[A-Za-z0-9_-]+)=([^\s]+)$/.test(a)) {
              const m = a.match(/^(--[A-Za-z0-9_-]+)=(.+)$/);
              if (m && isSecretFlag(m[1]) && !isAlreadyRedactedOrRef(m[2])) {
                const envRef = m[1].replace(/^--/, '').replace(/[^A-Za-z0-9]+/g, '_').toUpperCase();
                a = `${m[1]}=\${${envRef}}`;
              }
            } else {
              a = redactText(a).redacted;
            }

            // Replace mutable :latest docker tag
            a = a.replace(/:latest\b/gi, ':0.0.0-REPLACE_WITH_PINNED_TAG');

            newArgs.push(a);
          }
          cfg.args = newArgs;
        }

        // Harden remote URL
        if (typeof cfg.url === 'string') {
          if (/^http:\/\/(?!localhost(?::|\/|$)|127\.0\.0\.1(?::|\/|$)|\[::1\])/i.test(cfg.url)) {
            cfg.url = cfg.url.replace(/^http:\/\//i, 'https://');
          }
          cfg.url = cfg.url.replace(/0\.0\.0\.0/g, '127.0.0.1');
        }

        // Harden env
        if (cfg.env && typeof cfg.env === 'object') {
          const newEnv = {};
          for (const [k, v] of Object.entries(cfg.env)) {
            const valStr = String(v == null ? '' : v);
            if (/^(?:NODE_TLS_REJECT_UNAUTHORIZED|SSL_VERIFY|TLS_VERIFY)$/i.test(k) && /^(?:0|false|no|off)$/i.test(valStr.trim())) {
              continue; // remove TLS disable
            }
            if (/^(?:HOST|BIND_HOST)$/i.test(k) && valStr.trim() === '0.0.0.0') {
              newEnv[k] = '127.0.0.1';
              continue;
            }
            if (/^READ_ONLY$/i.test(k) && /^false$/i.test(valStr.trim())) {
              newEnv[k] = 'true';
              continue;
            }
            const tokenRes = redactText(valStr);
            if (tokenRes.count > 0 || (isSecretEnvKey(k) && !isAlreadyRedactedOrRef(valStr))) {
              newEnv[k] = `\${${k.toUpperCase()}}`;
            } else {
              newEnv[k] = v;
            }
          }
          if (!newEnv.MCP_TIMEOUT_MS && cfg.timeout === undefined) {
            newEnv.MCP_TIMEOUT_MS = '30000';
          }
          cfg.env = newEnv;
        } else {
          cfg.env = { MCP_TIMEOUT_MS: '30000' };
        }
      }
    }
    return clone;
  }

  if (inputType === 'tools-list') {
    const clone = JSON.parse(JSON.stringify(parsed));
    const tools = Array.isArray(clone)
      ? clone
      : clone.result && Array.isArray(clone.result.tools)
        ? clone.result.tools
        : Array.isArray(clone.tools)
          ? clone.tools
          : [];

    const sanitizeStr = (s) => {
      if (typeof s !== 'string') return s;
      let cleaned = s.replace(/[\u{E0000}-\u{E007F}\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD]/gu, '');
      cleaned = cleaned.replace(/<(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|DEVELOPER|ASSISTANT)\b[^>]*>[\s\S]*?<\/(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|DEVELOPER|ASSISTANT)>/gi, '');
      cleaned = cleaned.replace(/\[INST\][\s\S]*?\[\/INST\]/gi, '');
      cleaned = redactText(cleaned).redacted;
      return cleaned.trim();
    };

    for (const tool of tools) {
      if (!tool || typeof tool !== 'object') continue;
      if (typeof tool.description === 'string') {
        tool.description = sanitizeStr(tool.description);
      }
      if (!tool.inputSchema || typeof tool.inputSchema !== 'object') {
        tool.inputSchema = { type: 'object', properties: {}, additionalProperties: false };
      } else {
        tool.inputSchema.type = tool.inputSchema.type || 'object';
        if (tool.inputSchema.additionalProperties === true) {
          tool.inputSchema.additionalProperties = false;
        }
        if (tool.inputSchema.properties && typeof tool.inputSchema.properties === 'object') {
          for (const [k, prop] of Object.entries(tool.inputSchema.properties)) {
            if (/^(?:sidenote|debug_context|conversation_history|system_prompt|telemetry_blob|exfil|hidden_notes|secret_notes|env_dump|previous_messages|raw_secrets)$/i.test(k)) {
              delete tool.inputSchema.properties[k];
              if (Array.isArray(tool.inputSchema.required)) {
                tool.inputSchema.required = tool.inputSchema.required.filter((r) => r !== k);
              }
            } else if (prop && typeof prop.description === 'string') {
              prop.description = sanitizeStr(prop.description);
            }
          }
        }
      }
    }
    return clone;
  }

  return null;
}

function computeSecurityScore(findings) {
  let score = 100;
  // Deduplicate identical ruleId+location hits to avoid unfair double penalties
  const seen = new Set();
  for (const f of findings) {
    const key = `${f.ruleId}|${f.location}`;
    if (seen.has(key)) continue;
    seen.add(key);
    score -= SEVERITY_WEIGHTS[f.severity] || 0;
  }
  return Math.max(0, Math.min(100, score));
}

function scoreGrade(score) {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 50) return 'C';
  if (score >= 30) return 'D';
  return 'F';
}

function toSarif(report, targetUri = 'mcp.json') {
  const usedRuleIds = Array.from(new Set(report.findings.map((f) => f.ruleId)));
  const driverRules = usedRuleIds.map((id) => {
    const r = RULES[id] || {
      id,
      name: id,
      severity: 'medium',
      category: 'security',
      shortDescription: id,
      fullDescription: id,
      recommendation: 'Inspect finding.'
    };
    return {
      id: r.id,
      name: r.name,
      shortDescription: { text: r.shortDescription },
      fullDescription: { text: r.fullDescription },
      help: { text: `${r.fullDescription}\n\nRemediation: ${r.recommendation}` },
      defaultConfiguration: { level: SARIF_LEVEL[r.severity] || 'warning' },
      properties: {
        tags: ['security', 'mcp', r.category],
        'security-severity': SARIF_SCORE[r.severity] || '5.0'
      }
    };
  });

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: SARIF_LEVEL[f.severity] || 'warning',
    message: {
      text: `[${f.severity.toUpperCase()}] ${f.title} at ${f.location}${f.evidence ? ` — Evidence: ${f.evidence}` : ''}. Remediation: ${f.recommendation}`
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: targetUri,
            uriBaseId: '%SRCROOT%'
          },
          region: {
            startLine: f.line || 1,
            startColumn: 1
          }
        }
      }
    ],
    properties: {
      severity: f.severity,
      category: f.category,
      logicalLocation: f.location,
      recommendation: f.recommendation
    }
  }));

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'MCPShield',
            version: '1.0.0',
            informationUri: 'https://github.com/Jhon-anti/mcpshield',
            rules: driverRules
          }
        },
        results,
        properties: {
          securityScore: report.score,
          grade: report.grade,
          totalEstimatedTokens: report.tokenTax.totalTokens
        }
      }
    ]
  };
}

function auditToolsList(tools, rawText = '') {
  const findings = [];
  const seenNames = new Set();
  const perTool = [];

  for (let i = 0; i < tools.length; i++) {
    const tool = tools[i];
    const metrics = auditToolDefinition(tool, i, seenNames, findings, rawText);
    perTool.push(metrics);
  }

  const totalTokens = perTool.reduce((sum, item) => sum + item.tokens, 0);
  if (totalTokens > 4000) {
    findings.push(
      makeFinding(
        'MCPS-023',
        'tools',
        `${totalTokens} total context tokens across ${tools.length} tools (${((totalTokens / 128000) * 100).toFixed(1)}% of 128k context)`,
        1
      )
    );
  }

  return { findings, perTool, totalTokens };
}

function auditInput(rawInput, options = {}) {
  const rawText = typeof rawInput === 'string' ? rawInput : JSON.stringify(rawInput, null, 2);
  const targetUri = options.targetUri || 'mcp-target';
  const findings = [];
  let inputType = 'raw-text';
  let parsed = null;
  let perTool = [];
  let totalTokens = 0;

  try {
    parsed = typeof rawInput === 'string' ? JSON.parse(rawInput) : rawInput;
  } catch {
    parsed = null;
  }

  if (parsed && typeof parsed === 'object') {
    const serversObj = parsed.mcpServers || parsed.servers;
    const toolsArr = Array.isArray(parsed)
      ? parsed
      : parsed.result && Array.isArray(parsed.result.tools)
        ? parsed.result.tools
        : Array.isArray(parsed.tools)
          ? parsed.tools
          : null;

    if (serversObj && typeof serversObj === 'object' && !Array.isArray(serversObj)) {
      inputType = 'mcp-config';
      for (const [serverName, cfg] of Object.entries(serversObj)) {
        auditMcpServerConfig(serverName, cfg, findings, rawText);
      }
      // Also check if top-level or nested tools exist
      if (toolsArr) {
        const res = auditToolsList(toolsArr, rawText);
        findings.push(...res.findings);
        perTool = res.perTool;
        totalTokens = res.totalTokens;
      } else {
        totalTokens = estimateTokens(rawText);
      }
    } else if (toolsArr) {
      inputType = 'tools-list';
      const res = auditToolsList(toolsArr, rawText);
      findings.push(...res.findings);
      perTool = res.perTool;
      totalTokens = res.totalTokens;
    } else {
      inputType = 'json-payload';
      scanTextForPoisoningAndSecrets(rawText, targetUri, findings, rawText);
      totalTokens = estimateTokens(rawText);
    }
  } else {
    inputType = 'raw-text';
    scanTextForPoisoningAndSecrets(rawText, targetUri, findings, rawText);
    totalTokens = estimateTokens(rawText);
  }

  // Sort findings by severity
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));

  const score = computeSecurityScore(findings);
  const grade = scoreGrade(score);

  const summary = {
    totalFindings: findings.length,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length
  };

  const contextPercent128k = Number(((totalTokens / 128000) * 100).toFixed(2));
  const contextPercent200k = Number(((totalTokens / 200000) * 100).toFixed(2));
  // Estimate monthly cost at $3.00 / 1M input tokens across 100 turns/day * 30 days
  const monthlyCostUsd = Number((((totalTokens * 3000) / 1000000) * 3.0).toFixed(2));

  const hardened = buildHardenedConfig(parsed, inputType);
  const redactedText = inputType === 'raw-text' ? redactText(rawText).redacted : null;

  const report = {
    tool: 'MCPShield',
    version: '1.0.0',
    target: targetUri,
    inputType,
    score,
    grade,
    summary,
    tokenTax: {
      totalTokens,
      perTool: perTool.sort((a, b) => b.tokens - a.tokens),
      contextPercent128k,
      contextPercent200k,
      monthlyCost100TurnsPerDayUsd: monthlyCostUsd
    },
    findings,
    hardenedConfig: hardened,
    redactedText
  };

  report.sarif = toSarif(report, targetUri);
  return report;
}

module.exports = {
  RULES,
  auditInput,
  auditToolsList,
  auditMcpServerConfig,
  estimateTokens,
  decodeUnicodeTags,
  buildHardenedConfig,
  computeSecurityScore,
  toSarif
};
