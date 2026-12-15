'use strict';

/**
 * MCPShield Secret Redactor
 * Zero-dependency secret detection and redaction for tokens, keys, PEM blocks,
 * .env entries, DB URLs, and space/equals-delimited CLI flags.
 */

const TOKEN_PATTERNS = [
  {
    id: 'REDACT-PEM-KEY',
    label: 'PEM_PRIVATE_KEY',
    regex: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g
  },
  {
    id: 'REDACT-PGP-KEY',
    label: 'PGP_PRIVATE_KEY',
    regex: /-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----/g
  },
  {
    id: 'REDACT-GITHUB-PAT',
    label: 'GITHUB_PAT',
    regex: /\bgithub_pat_[A-Za-z0-9_]{16,255}\b/g
  },
  {
    id: 'REDACT-GITHUB-TOKEN',
    label: 'GITHUB_TOKEN',
    regex: /\bgh[pousr]_[A-Za-z0-9_]{12,255}\b/g
  },
  {
    id: 'REDACT-AWS-ACCESS-KEY',
    label: 'AWS_ACCESS_KEY',
    regex: /\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b/g
  },
  {
    id: 'REDACT-STRIPE-SECRET',
    label: 'STRIPE_SECRET',
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{12,99}\b/g
  },
  {
    id: 'REDACT-STRIPE-WEBHOOK',
    label: 'STRIPE_WEBHOOK_SECRET',
    regex: /\bwhsec_[0-9A-Za-z]{16,99}\b/g
  },
  {
    id: 'REDACT-POLAR-TOKEN',
    label: 'POLAR_TOKEN',
    regex: /\bpolar_(?:oat|pat|at|sec|whs)_[A-Za-z0-9_-]{12,255}\b/g
  },
  {
    id: 'REDACT-SLACK-WEBHOOK',
    label: 'SLACK_WEBHOOK',
    regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]+/g
  },
  {
    id: 'REDACT-SLACK-TOKEN',
    label: 'SLACK_TOKEN',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,255}\b/g
  },
  {
    id: 'REDACT-ANTHROPIC-KEY',
    label: 'ANTHROPIC_KEY',
    regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,255}\b/g
  },
  {
    id: 'REDACT-OPENAI-KEY',
    label: 'OPENAI_KEY',
    regex: /\bsk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{16,255}|[A-Za-z0-9]{20,255})\b/g
  },
  {
    id: 'REDACT-GOOGLE-API-KEY',
    label: 'GOOGLE_API_KEY',
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g
  },
  {
    id: 'REDACT-NPM-TOKEN',
    label: 'NPM_TOKEN',
    regex: /\bnpm_[A-Za-z0-9]{20,255}\b/g
  },
  {
    id: 'REDACT-PYPI-TOKEN',
    label: 'PYPI_TOKEN',
    regex: /\bpypi-[A-Za-z0-9_-]{20,255}\b/g
  },
  {
    id: 'REDACT-HF-TOKEN',
    label: 'HUGGINGFACE_TOKEN',
    regex: /\bhf_[A-Za-z0-9]{20,255}\b/g
  },
  {
    id: 'REDACT-GROQ-KEY',
    label: 'GROQ_KEY',
    regex: /\bgsk_[A-Za-z0-9]{20,255}\b/g
  },
  {
    id: 'REDACT-JWT',
    label: 'JWT',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g
  }
];

const CLI_NON_SECRET_SUFFIX = /(?:^|[-_])(?:tokens|limit|count|length|size|budget|type|mode|format|algo|algorithm|header|name|file|path|dir|url|uri|endpoint|host|port|expiry|ttl|timeout|enabled|disabled|required|version|public[-_]?key|key[-_]?id)$/;
const CLI_SECRET_SUFFIX = /(?:^|[-_])(?:password|passwd|pwd|passphrase|secret|token|apikey|api[-_]?key|access[-_]?key|secret[-_]?key|private[-_]?key|signing[-_]?key|master[-_]?key|encryption[-_]?key|auth[-_]?key|client[-_]?secret|webhook[-_]?secret|pat|jwt|bearer|credential|credentials|dsn|connection[-_]?string)$/;

const ENV_NON_SECRET_SUFFIX = /(?:^|_)(?:TOKENS|MAX_TOKENS|MIN_TOKENS|PROMPT_TOKENS|COMPLETION_TOKENS|TOTAL_TOKENS|TOKEN_LIMIT|TOKEN_COUNT|TOKEN_BUDGET|PUBLIC_KEY|KEY_ID|SECRET_NAME|TOKEN_URL|TOKEN_URI|AUTH_URL|PASSWORD_FILE|SECRET_FILE|TOKEN_FILE|ENABLED|DISABLED|TIMEOUT|PORT|HOST|MODE|TYPE|FORMAT)$/;
const ENV_SECRET_SUFFIX = /(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|PWD|PASSPHRASE|API_KEY|APIKEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|SIGNING_KEY|ENCRYPTION_KEY|MASTER_KEY|CLIENT_SECRET|WEBHOOK_SECRET|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|SESSION_SECRET|JWT_SECRET|JWT|BEARER|CREDENTIAL|CREDENTIALS|CONNECTION_STRING|DATABASE_URL|DSN)$/;

function isAlreadyRedactedOrRef(val) {
  if (typeof val !== 'string') return false;
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (/^\[REDACTED:[A-Z0-9_]+\]$/.test(trimmed)) return true;
  if (/^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(trimmed)) return true;
  if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(trimmed)) return true;
  return false;
}

function isSecretFlag(flagName) {
  if (typeof flagName !== 'string') return false;
  if (!flagName.startsWith('--')) return false;
  const normalized = flagName.replace(/^-+/, '').toLowerCase();
  if (!normalized) return false;
  if (CLI_NON_SECRET_SUFFIX.test(normalized)) return false;
  return CLI_SECRET_SUFFIX.test(normalized);
}

function isSecretEnvKey(keyName) {
  if (typeof keyName !== 'string') return false;
  const normalized = keyName.trim().toUpperCase();
  if (!normalized || !/^[A-Z_][A-Z0-9_]*$/.test(normalized)) return false;
  if (ENV_NON_SECRET_SUFFIX.test(normalized)) return false;
  return ENV_SECRET_SUFFIX.test(normalized);
}

function maskPreview(secret) {
  const str = String(secret || '');
  if (str.length <= 8) return '***';
  return `${str.slice(0, 4)}...${str.slice(-2)}`;
}

function redactText(input, options = {}) {
  if (typeof input !== 'string') {
    return { redacted: String(input == null ? '' : input), count: 0, findings: [] };
  }

  let output = input;
  const findings = [];
  const contextPrefix = options.context ? `${options.context}: ` : '';

  const recordFinding = (ruleId, label, rawSecret, index) => {
    findings.push({
      ruleId,
      type: label,
      preview: maskPreview(rawSecret),
      index,
      detail: `${contextPrefix}Redacted ${label}`
    });
  };

  // 1. Direct token / key / PEM / JWT patterns
  for (const pattern of TOKEN_PATTERNS) {
    pattern.regex.lastIndex = 0;
    output = output.replace(pattern.regex, (match, offset) => {
      recordFinding(pattern.id, pattern.label, match, offset);
      return `[REDACTED:${pattern.label}]`;
    });
  }

  // 2. Database URLs with embedded passwords
  output = output.replace(
    /((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s/@"']+:)(?!\[REDACTED:)([^@\s"']+)(@)/gi,
    (match, prefix, secret, at, offset) => {
      if (isAlreadyRedactedOrRef(secret)) return match;
      recordFinding('REDACT-DB-URL', 'DB_PASSWORD', secret, offset);
      return `${prefix}[REDACTED:DB_PASSWORD]${at}`;
    }
  );

  // 3. Authorization Bearer headers
  output = output.replace(
    /((?:Authorization|Proxy-Authorization)\s*[:=]\s*Bearer\s+)(?!\[REDACTED:)([A-Za-z0-9._~+/=-]{12,})/gi,
    (match, prefix, secret, offset) => {
      if (isAlreadyRedactedOrRef(secret)) return match;
      recordFinding('REDACT-BEARER', 'BEARER_TOKEN', secret, offset);
      return `${prefix}[REDACTED:BEARER_TOKEN]`;
    }
  );

  // 4. Space-separated and equals-prefixed CLI flags (--github-token SECRET, --db-password=SECRET)
  output = output.replace(
    /(^|[\s"'(\[{,])(--[a-zA-Z0-9][a-zA-Z0-9_-]*)(=|[ \t]+)(?:(\$\{[A-Za-z_][A-Za-z0-9_]*\}|\[REDACTED:[A-Z0-9_]+\])|"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"'`;|&<>)\]}]+))/g,
    (match, lead, flag, sep, refVal, dqVal, sqVal, bareVal, offset) => {
      if (!isSecretFlag(flag)) return match;
      if (refVal !== undefined) return match;
      const val = dqVal !== undefined ? dqVal : sqVal !== undefined ? sqVal : bareVal;
      if (val === undefined || isAlreadyRedactedOrRef(val)) return match;
      // If space-separated unquoted value looks like another CLI flag, do not consume it
      if (bareVal !== undefined && sep !== '=' && /^--?[a-zA-Z]/.test(bareVal)) {
        return match;
      }
      recordFinding('REDACT-CLI-FLAG', 'CLI_SECRET', val, offset);
      const quoteChar = dqVal !== undefined ? '"' : sqVal !== undefined ? "'" : '';
      return `${lead}${flag}${sep}${quoteChar}[REDACTED:CLI_SECRET]${quoteChar}`;
    }
  );

  // 5. JSON string-array CLI flag pairs (e.g. ["--github-token", "SECRET"])
  output = output.replace(
    /("(--[a-zA-Z0-9][a-zA-Z0-9_-]*)"\s*,\s*")([^"\r\n]+)(")/g,
    (match, prefix, flag, val, suffix, offset) => {
      if (!isSecretFlag(flag)) return match;
      if (!val || isAlreadyRedactedOrRef(val) || /^--?[a-zA-Z]/.test(val.trim())) return match;
      recordFinding('REDACT-CLI-FLAG', 'CLI_SECRET', val, offset);
      return `${prefix}[REDACTED:CLI_SECRET]${suffix}`;
    }
  );

  // 6. .env assignments (KEY=VALUE or export KEY="VALUE")
  output = output.replace(
    /(^|\r?\n)([ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]{1,63})[ \t]*=[ \t]*)(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\r\n#]+))/g,
    (match, newline, prefix, keyName, dqVal, sqVal, bareVal, offset) => {
      if (!isSecretEnvKey(keyName)) return match;
      const rawVal = dqVal !== undefined ? dqVal : sqVal !== undefined ? sqVal : bareVal;
      const trimmed = String(rawVal || '').trim();
      if (!trimmed || isAlreadyRedactedOrRef(trimmed)) return match;
      recordFinding('REDACT-ENV-ASSIGNMENT', 'ENV_SECRET', trimmed, offset);
      const quoteChar = dqVal !== undefined ? '"' : sqVal !== undefined ? "'" : '';
      const trailingSpace = bareVal !== undefined ? (bareVal.match(/[ \t]*$/) || [''])[0] : '';
      return `${newline}${prefix}${quoteChar}[REDACTED:ENV_SECRET]${quoteChar}${trailingSpace}`;
    }
  );

  // 7. JSON key-value secret properties ("DB_PASSWORD": "mysecret")
  output = output.replace(
    /("([A-Za-z_][A-Za-z0-9_]{1,63})"\s*:\s*")([^"\r\n]+)(")/g,
    (match, prefix, keyName, val, suffix, offset) => {
      if (!isSecretEnvKey(keyName)) return match;
      if (!val || isAlreadyRedactedOrRef(val)) return match;
      recordFinding('REDACT-JSON-SECRET', 'ENV_SECRET', val, offset);
      return `${prefix}[REDACTED:ENV_SECRET]${suffix}`;
    }
  );

  return {
    redacted: output,
    count: findings.length,
    findings
  };
}

function redactArgsArray(args, findings, pathPrefix = 'args') {
  const out = args.map((item) => item);
  for (let i = 0; i < out.length; i++) {
    const cur = out[i];
    if (typeof cur === 'string') {
      // Check equals-prefixed or inline tokens
      const res = redactText(cur, { context: `${pathPrefix}[${i}]` });
      out[i] = res.redacted;
      findings.push(...res.findings);

      // Check space-separated flag across consecutive array elements: ["--github-token", "SECRET"]
      const trimmedFlag = cur.trim();
      if (isSecretFlag(trimmedFlag) && !trimmedFlag.includes('=') && i + 1 < out.length) {
        const nextVal = out[i + 1];
        if (typeof nextVal === 'string' && !isAlreadyRedactedOrRef(nextVal) && !/^--?[a-zA-Z]/.test(nextVal.trim())) {
          findings.push({
            ruleId: 'REDACT-CLI-FLAG',
            type: 'CLI_SECRET',
            preview: maskPreview(nextVal),
            index: i + 1,
            detail: `${pathPrefix}[${i + 1}]: Redacted CLI_SECRET for ${trimmedFlag}`
          });
          out[i + 1] = '[REDACTED:CLI_SECRET]';
          i++; // skip consumed secret element
        }
      }
    } else if (cur && typeof cur === 'object') {
      const nested = redactObjectInternal(cur, findings, `${pathPrefix}[${i}]`);
      out[i] = nested;
    }
  }
  return out;
}

function redactObjectInternal(value, findings, pathPrefix = 'root', parentKey = '') {
  if (typeof value === 'string') {
    const res = redactText(value, { context: pathPrefix });
    findings.push(...res.findings);
    return res.redacted;
  }
  if (Array.isArray(value)) {
    if (parentKey === 'args') {
      return redactArgsArray(value, findings, pathPrefix);
    }
    return value.map((item, idx) => redactObjectInternal(item, findings, `${pathPrefix}[${idx}]`, ''));
  }
  if (value && typeof value === 'object') {
    const cloned = {};
    for (const [k, v] of Object.entries(value)) {
      const childPath = pathPrefix ? `${pathPrefix}.${k}` : k;
      if (typeof v === 'string' && isSecretEnvKey(k) && !isAlreadyRedactedOrRef(v)) {
        // First check if a more specific token pattern catches it (for accurate label)
        const tokenRes = redactText(v, { context: childPath });
        if (tokenRes.count > 0) {
          findings.push(...tokenRes.findings);
          cloned[k] = tokenRes.redacted;
        } else {
          findings.push({
            ruleId: 'REDACT-OBJECT-SECRET',
            type: 'ENV_SECRET',
            preview: maskPreview(v),
            index: 0,
            detail: `${childPath}: Redacted plaintext secret for key ${k}`
          });
          cloned[k] = '[REDACTED:ENV_SECRET]';
        }
      } else {
        cloned[k] = redactObjectInternal(v, findings, childPath, k);
      }
    }
    return cloned;
  }
  return value;
}

function redactObject(value) {
  const findings = [];
  const redacted = redactObjectInternal(value, findings, '');
  return {
    redacted,
    count: findings.length,
    findings
  };
}

module.exports = {
  redactText,
  redactObject,
  isSecretFlag,
  isSecretEnvKey,
  isAlreadyRedactedOrRef
};
