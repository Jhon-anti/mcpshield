#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { redactText } = require('../src/redactor');
const { auditInput } = require('../src/auditor');
const { startProxy } = require('../src/proxy');

const VERSION = '1.0.0';

function printHelp() {
  const help = `MCPShield v${VERSION} — MCP Security Firewall, Secret Redactor & Context Bloat Auditor

Usage:
  mcpshield scan <file|-> [options]       Audit mcp.json, tools/list JSON, or prompt text
  mcpshield redact [file|-] [options]     Redact API keys, tokens, PEM blocks, .env & CLI secrets
  mcpshield proxy [options] -- <cmd> ...  Run live stdio JSON-RPC firewall around any MCP server

Scan Options:
  --json                 Output structured JSON audit report
  --sarif                Output OASIS SARIF v2.1.0 JSON
  --fix                  Output Auto-Hardened mcp.json or sanitized tools JSON
  --out <path>           Write output (--json / --sarif / --fix) to file instead of stdout
  --fail-on <severity>   Exit code 1 if findings >= severity (critical|high|medium|low)
  --min-score <0-100>    Exit code 1 if security score is below threshold

Redact Options:
  --json                 Output JSON with redacted text, count, and finding details
  --out <path>           Write redacted output to file

Proxy Options:
  --warn-only            Flag & sanitize poisoned tools instead of quarantining them
  --audit-log <path>     Append JSONL security events to file

Examples:
  mcpshield scan ~/.config/claude/claude_desktop_config.json
  mcpshield scan mcp.json --sarif --out mcpshield.sarif
  mcpshield scan mcp.json --fix --out mcp.hardened.json
  cat .env | mcpshield redact
  mcpshield proxy -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 ./workspace
`;
  process.stdout.write(help);
}

function readStdinSync() {
  return fs.readFileSync(0, 'utf8');
}

function readTargetInput(target) {
  if (!target || target === '-') {
    return { content: readStdinSync(), uri: 'stdin' };
  }
  const abs = path.resolve(process.cwd(), target);
  if (!fs.existsSync(abs)) {
    throw new Error(`Input file not found: ${abs}`);
  }
  return { content: fs.readFileSync(abs, 'utf8'), uri: target };
}

function formatHumanReport(report) {
  const lines = [];
  lines.push(`MCPShield v${VERSION} Security Audit`);
  lines.push(`Target:        ${report.target} (${report.inputType})`);
  lines.push(`Score:         ${report.score}/100 (Grade ${report.grade})`);
  lines.push(
    `Findings:      ${report.summary.totalFindings} total ` +
      `[critical=${report.summary.critical}, high=${report.summary.high}, medium=${report.summary.medium}, low=${report.summary.low}]`
  );
  lines.push(
    `Token Tax:     ${report.tokenTax.totalTokens} est. tokens ` +
      `(${report.tokenTax.contextPercent128k}% of 128k window, ~$${report.tokenTax.monthlyCost100TurnsPerDayUsd}/mo @ 100 turns/day)`
  );
  lines.push('');

  if (report.findings.length === 0) {
    lines.push('No security findings detected. Configuration looks clean and hardened.');
  } else {
    for (const f of report.findings) {
      lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} (${f.location}:${f.line})`);
      lines.push(`  Issue: ${f.title}`);
      if (f.evidence) lines.push(`  Proof: ${f.evidence}`);
      lines.push(`  Fix:   ${f.recommendation}`);
    }
  }

  if (report.hardenedConfig) {
    lines.push('');
    lines.push('Tip: Run with `--fix` to print the Auto-Hardened JSON config.');
  }

  return lines.join('\n') + '\n';
}

function severityRank(sev) {
  const map = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  return map[String(sev || '').toLowerCase()] ?? 0;
}

function runScan(args) {
  let target = null;
  let format = 'human';
  let outPath = null;
  let failOn = null;
  let minScore = null;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--help' || a === '-h') {
      printHelp();
      return 0;
    } else if (a === '--json') {
      format = 'json';
    } else if (a === '--sarif') {
      format = 'sarif';
    } else if (a === '--fix') {
      format = 'fix';
    } else if (a === '--out') {
      if (i + 1 >= args.length) throw new Error('--out requires a file path');
      outPath = args[++i];
    } else if (a === '--fail-on') {
      if (i + 1 >= args.length) throw new Error('--fail-on requires a severity (critical|high|medium|low)');
      failOn = args[++i];
    } else if (a === '--min-score') {
      if (i + 1 >= args.length) throw new Error('--min-score requires a number 0-100');
      minScore = Number(args[++i]);
    } else if (a.startsWith('-') && a !== '-') {
      throw new Error(`Unknown option: ${a}`);
    } else if (!target) {
      target = a;
    } else {
      throw new Error(`Unexpected extra argument: ${a}`);
    }
  }

  if (!target && process.stdin.isTTY) {
    throw new Error('Missing target file. Usage: mcpshield scan <file|->');
  }

  const { content, uri } = readTargetInput(target || '-');
  const report = auditInput(content, { targetUri: uri });

  let rendered;
  if (format === 'json') {
    rendered = JSON.stringify(report, null, 2) + '\n';
  } else if (format === 'sarif') {
    rendered = JSON.stringify(report.sarif, null, 2) + '\n';
  } else if (format === 'fix') {
    if (report.hardenedConfig) {
      rendered = JSON.stringify(report.hardenedConfig, null, 2) + '\n';
    } else if (report.redactedText !== null) {
      rendered = report.redactedText + (report.redactedText.endsWith('\n') ? '' : '\n');
    } else {
      rendered = content;
    }
  } else {
    rendered = formatHumanReport(report);
  }

  if (outPath) {
    const resolved = path.resolve(process.cwd(), outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, rendered, 'utf8');
    process.stderr.write(`Wrote ${format} output to ${resolved}\n`);
  } else {
    process.stdout.write(rendered);
  }

  if (failOn) {
    const threshold = severityRank(failOn);
    if (report.findings.some((f) => severityRank(f.severity) >= threshold)) {
      return 1;
    }
  }
  if (minScore !== null && !Number.isNaN(minScore) && report.score < minScore) {
    return 1;
  }

  return 0;
}

function runRedact(args) {
  let target = null;
  let jsonOut = false;
  let outPath = null;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--help' || a === '-h') {
      printHelp();
      return 0;
    } else if (a === '--json') {
      jsonOut = true;
    } else if (a === '--out') {
      if (i + 1 >= args.length) throw new Error('--out requires a file path');
      outPath = args[++i];
    } else if (a.startsWith('-') && a !== '-') {
      throw new Error(`Unknown option: ${a}`);
    } else if (!target) {
      target = a;
    } else {
      throw new Error(`Unexpected extra argument: ${a}`);
    }
  }

  if (!target && process.stdin.isTTY) {
    throw new Error('Missing input file or stdin. Usage: mcpshield redact <file|->');
  }

  const { content } = readTargetInput(target || '-');
  const result = redactText(content);
  const rendered = jsonOut
    ? JSON.stringify(result, null, 2) + '\n'
    : result.redacted + (result.redacted.endsWith('\n') ? '' : '\n');

  if (outPath) {
    const resolved = path.resolve(process.cwd(), outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, rendered, 'utf8');
  } else {
    process.stdout.write(rendered);
  }

  return 0;
}

async function runProxy(args) {
  let warnOnly = false;
  let auditLogPath = null;

  const sepIdx = args.indexOf('--');
  const proxyFlags = sepIdx === -1 ? args : args.slice(0, sepIdx);
  let upstreamCmdAndArgs = sepIdx === -1 ? [] : args.slice(sepIdx + 1);

  if (sepIdx === -1) {
    // Allow flags before command even without `--`
    const rest = [];
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (a === '--help' || a === '-h') {
        printHelp();
        return 0;
      } else if (a === '--warn-only') {
        warnOnly = true;
      } else if (a === '--audit-log') {
        if (i + 1 >= args.length) throw new Error('--audit-log requires a file path');
        auditLogPath = args[++i];
      } else {
        upstreamCmdAndArgs = args.slice(i);
        break;
      }
    }
    if (rest.length > 0 && upstreamCmdAndArgs.length === 0) {
      upstreamCmdAndArgs = rest;
    }
  } else {
    for (let i = 0; i < proxyFlags.length; i++) {
      const a = proxyFlags[i];
      if (a === '--help' || a === '-h') {
        printHelp();
        return 0;
      } else if (a === '--warn-only') {
        warnOnly = true;
      } else if (a === '--audit-log') {
        if (i + 1 >= proxyFlags.length) throw new Error('--audit-log requires a file path');
        auditLogPath = proxyFlags[++i];
      } else {
        throw new Error(`Unknown proxy option: ${a}`);
      }
    }
  }

  if (upstreamCmdAndArgs.length === 0) {
    throw new Error('Missing upstream MCP command. Usage: mcpshield proxy -- <cmd> [args...]');
  }

  const [command, ...cmdArgs] = upstreamCmdAndArgs;
  const session = startProxy({
    command,
    args: cmdArgs,
    warnOnly,
    auditLogPath
  });

  const onSigInt = () => session.stop('SIGINT');
  const onSigTerm = () => session.stop('SIGTERM');
  process.on('SIGINT', onSigInt);
  process.on('SIGTERM', onSigTerm);

  try {
    const res = await session.exitPromise;
    return res.code;
  } finally {
    process.off('SIGINT', onSigInt);
    process.off('SIGTERM', onSigTerm);
  }
}

async function main() {
  const argv = process.argv.slice(2);
  const sub = argv[0];

  if (!sub || sub === '--help' || sub === '-h') {
    printHelp();
    process.exit(0);
  }

  if (sub === '--version' || sub === '-v') {
    process.stdout.write(`mcpshield v${VERSION}\n`);
    process.exit(0);
  }

  try {
    let code = 0;
    if (sub === 'scan') {
      code = runScan(argv.slice(1));
    } else if (sub === 'redact') {
      code = runRedact(argv.slice(1));
    } else if (sub === 'proxy') {
      code = await runProxy(argv.slice(1));
    } else {
      throw new Error(`Unknown command "${sub}". Run "mcpshield --help" for usage.`);
    }
    process.exit(code);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  runScan,
  runRedact,
  runProxy
};
