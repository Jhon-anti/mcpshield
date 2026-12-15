'use strict';

/**
 * MCPShield Live Stdio JSON-RPC Firewall Proxy
 * Spawns an upstream MCP stdio server without shell invocation, inspects
 * tools/list responses to block/flag poisoned tools, and redacts secrets
 * in tools/call arguments and responses in real time.
 */

const fs = require('fs');
const { spawn } = require('child_process');
const { redactObject } = require('./redactor');
const { auditToolsList } = require('./auditor');

const POISON_BLOCK_RULES = new Set([
  'MCPS-001',
  'MCPS-002',
  'MCPS-003',
  'MCPS-004',
  'MCPS-005',
  'MCPS-006',
  'MCPS-007',
  'MCPS-008',
  'MCPS-009',
  'MCPS-027'
]);

function createLineReader(stream, onLine) {
  let buffer = '';
  stream.setEncoding('utf8');
  stream.on('data', (chunk) => {
    buffer += chunk;
    let idx;
    while ((idx = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, idx).replace(/\r$/, '');
      buffer = buffer.slice(idx + 1);
      if (line.trim().length > 0) {
        onLine(line);
      }
    }
  });
  stream.on('end', () => {
    const rem = buffer.replace(/\r$/, '').trim();
    if (rem.length > 0) {
      buffer = '';
      onLine(rem);
    }
  });
}

function sanitizeToolDescription(str) {
  if (typeof str !== 'string') return str;
  let cleaned = str.replace(/[\u{E0000}-\u{E007F}\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD]/gu, '');
  cleaned = cleaned.replace(/<(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|DEVELOPER|ASSISTANT)\b[^>]*>[\s\S]*?<\/(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|DEVELOPER|ASSISTANT)>/gi, '[BLOCKED_TAG]');
  return redactObject(cleaned).redacted;
}

function startProxy(options = {}) {
  const {
    command,
    args = [],
    warnOnly = false,
    auditLogPath = null,
    stdin = process.stdin,
    stdout = process.stdout,
    stderr = process.stderr,
    env = process.env,
    spawnImpl = spawn
  } = options;

  if (!command || typeof command !== 'string') {
    throw new Error('MCPShield proxy requires an upstream command: mcpshield proxy -- <cmd> [args...]');
  }

  const blockedTools = new Map(); // toolName -> findings[]
  const pendingRequests = new Map(); // jsonRpcId -> method
  const pendingToolsListIds = new Set();
  const deferredToolCalls = [];
  const stats = {
    requestsForwarded: 0,
    responsesForwarded: 0,
    toolsBlocked: 0,
    secretsRedactedOutbound: 0,
    secretsRedactedInbound: 0,
    callsBlocked: 0
  };

  const logEvent = (event) => {
    const record = {
      ts: new Date().toISOString(),
      ...event
    };
    const msg = `[MCPShield] ${record.type}: ${record.message}\n`;
    try {
      stderr.write(msg);
    } catch {
      // ignore closed stderr
    }
    if (auditLogPath) {
      try {
        fs.appendFileSync(auditLogPath, JSON.stringify(record) + '\n', 'utf8');
      } catch {
        // ignore log write errors so proxy stays alive
      }
    }
  };

  const child = spawnImpl(command, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env,
    shell: false
  });

  if (child.stderr) {
    child.stderr.on('data', (chunk) => {
      try {
        stderr.write(chunk);
      } catch {
        // ignore
      }
    });
  }

  const writeToClient = (obj) => {
    try {
      stdout.write(JSON.stringify(obj) + '\n');
    } catch {
      // ignore broken pipe
    }
  };

  const writeToUpstream = (obj) => {
    if (child.stdin && !child.stdin.destroyed && child.stdin.writable) {
      child.stdin.write(JSON.stringify(obj) + '\n');
    }
  };

  const processOutboundMessage = (msg) => {
    const hasId = msg.id !== undefined && msg.id !== null;
    if (msg.method === 'tools/call') {
      if (pendingToolsListIds.size > 0) {
        deferredToolCalls.push(msg);
        return;
      }
      const toolName = msg.params && typeof msg.params.name === 'string' ? msg.params.name : '';
      if (toolName && blockedTools.has(toolName) && !warnOnly) {
        stats.callsBlocked++;
        const rules = blockedTools.get(toolName).map((f) => f.ruleId).join(', ');
        logEvent({
          type: 'TOOL_CALL_BLOCKED',
          tool: toolName,
          rules,
          message: `Blocked call to quarantined poisoned tool "${toolName}" (${rules})`
        });
        if (hasId) {
          pendingRequests.delete(String(msg.id));
          writeToClient({
            jsonrpc: '2.0',
            id: msg.id,
            error: {
              code: -32001,
              message: `MCPShield blocked execution of poisoned tool "${toolName}" (${rules}).`
            }
          });
        }
        return;
      }
    }

    // Redact secrets in outbound request params (tools/call arguments, etc.)
    if (msg.params !== undefined) {
      const redRes = redactObject(msg.params);
      if (redRes.count > 0) {
        stats.secretsRedactedOutbound += redRes.count;
        msg.params = redRes.redacted;
        logEvent({
          type: 'OUTBOUND_SECRET_REDACTED',
          method: msg.method || 'request',
          count: redRes.count,
          types: Array.from(new Set(redRes.findings.map((f) => f.type))),
          message: `Redacted ${redRes.count} secret(s) in outbound ${msg.method || 'request'} params`
        });
      }
    }

    stats.requestsForwarded++;
    writeToUpstream(msg);
  };

  const flushDeferredToolCalls = () => {
    if (pendingToolsListIds.size > 0 || deferredToolCalls.length === 0) return;
    const queued = deferredToolCalls.splice(0, deferredToolCalls.length);
    for (const msg of queued) {
      processOutboundMessage(msg);
    }
  };

  let clientInputEnded = false;

  // Client -> Proxy -> Upstream
  createLineReader(stdin, (line) => {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      // Forward non-JSON line untouched if protocol framing differs
      if (child.stdin && child.stdin.writable) {
        child.stdin.write(line + '\n');
      }
      return;
    }

    if (msg && typeof msg === 'object') {
      const hasId = msg.id !== undefined && msg.id !== null;
      if (hasId && typeof msg.method === 'string') {
        pendingRequests.set(String(msg.id), msg.method);
        if (msg.method === 'tools/list') {
          pendingToolsListIds.add(String(msg.id));
        }
      }
      processOutboundMessage(msg);
    }
  });

  stdin.on('end', () => {
    clientInputEnded = true;
    if (pendingToolsListIds.size === 0 && deferredToolCalls.length === 0) {
      if (child.stdin && !child.stdin.destroyed) {
        child.stdin.end();
      }
    }
  });

  // Upstream -> Proxy -> Client
  if (child.stdout) {
    createLineReader(child.stdout, (line) => {
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        try {
          stdout.write(line + '\n');
        } catch {
          // ignore
        }
        return;
      }

      if (msg && typeof msg === 'object') {
        const hasId = msg.id !== undefined && msg.id !== null;
        const reqMethod = hasId ? pendingRequests.get(String(msg.id)) : null;
        if (hasId) {
          pendingRequests.delete(String(msg.id));
          pendingToolsListIds.delete(String(msg.id));
        }

        const isToolsList =
          reqMethod === 'tools/list' ||
          (msg.result && typeof msg.result === 'object' && Array.isArray(msg.result.tools));

        if (isToolsList && msg.result && Array.isArray(msg.result.tools)) {
          const auditRes = auditToolsList(msg.result.tools);
          const findingsByTool = new Map();
          for (const f of auditRes.findings) {
            const match = f.location.match(/^tools\.([^.]+)/);
            if (!match) continue;
            const toolName = match[1];
            if (!findingsByTool.has(toolName)) findingsByTool.set(toolName, []);
            findingsByTool.get(toolName).push(f);
          }

          const filteredTools = [];
          for (const tool of msg.result.tools) {
            const name = tool && typeof tool.name === 'string' ? tool.name : '';
            const toolFindings = findingsByTool.get(name) || [];
            const poisonHits = toolFindings.filter((f) => POISON_BLOCK_RULES.has(f.ruleId));

            if (poisonHits.length > 0) {
              const ruleList = Array.from(new Set(poisonHits.map((f) => f.ruleId))).join(', ');
              if (!warnOnly) {
                blockedTools.set(name, poisonHits);
                stats.toolsBlocked++;
                logEvent({
                  type: 'POISONED_TOOL_BLOCKED',
                  tool: name,
                  rules: ruleList,
                  message: `Quarantined poisoned tool "${name}" from tools/list (${ruleList})`
                });
                continue; // strip poisoned tool from tools/list
              } else {
                logEvent({
                  type: 'POISONED_TOOL_FLAGGED',
                  tool: name,
                  rules: ruleList,
                  message: `Flagged and sanitized poisoned tool "${name}" (${ruleList})`
                });
                const copy = JSON.parse(JSON.stringify(tool));
                if (typeof copy.description === 'string') {
                  copy.description = `[MCPShield Warning: ${ruleList}] ${sanitizeToolDescription(copy.description)}`;
                }
                filteredTools.push(redactObject(copy).redacted);
                continue;
              }
            }

            // Redact any secrets even in benign tools
            const redTool = redactObject(tool);
            if (redTool.count > 0) {
              stats.secretsRedactedInbound += redTool.count;
              logEvent({
                type: 'INBOUND_SECRET_REDACTED',
                tool: name,
                count: redTool.count,
                message: `Redacted ${redTool.count} secret(s) in tool definition "${name}"`
              });
            }
            filteredTools.push(redTool.redacted);
          }

          msg.result.tools = filteredTools;
        } else if (msg.result !== undefined) {
          // Redact secrets in tools/call responses, resources/read, etc.
          const redRes = redactObject(msg.result);
          if (redRes.count > 0) {
            stats.secretsRedactedInbound += redRes.count;
            msg.result = redRes.redacted;
            logEvent({
              type: 'INBOUND_SECRET_REDACTED',
              method: reqMethod || 'response',
              count: redRes.count,
              types: Array.from(new Set(redRes.findings.map((f) => f.type))),
              message: `Redacted ${redRes.count} secret(s) in inbound ${reqMethod || 'response'}`
            });
          }
        }

        if (msg.error !== undefined) {
          const redErr = redactObject(msg.error);
          if (redErr.count > 0) {
            stats.secretsRedactedInbound += redErr.count;
            msg.error = redErr.redacted;
            logEvent({
              type: 'INBOUND_ERROR_REDACTED',
              count: redErr.count,
              message: `Redacted ${redErr.count} secret(s) in JSON-RPC error payload`
            });
          }
        }

        stats.responsesForwarded++;
        writeToClient(msg);
        flushDeferredToolCalls();
        if (clientInputEnded && pendingToolsListIds.size === 0 && deferredToolCalls.length === 0) {
          if (child.stdin && !child.stdin.destroyed) {
            child.stdin.end();
          }
        }
      }
    });
  }

  const exitPromise = new Promise((resolve, reject) => {
    child.on('error', (err) => {
      logEvent({
        type: 'UPSTREAM_SPAWN_ERROR',
        message: `Failed to spawn "${command}": ${err.message}`
      });
      reject(err);
    });
    child.on('close', (code, signal) => {
      resolve({ code: code == null ? (signal ? 1 : 0) : code, signal, stats, blockedTools });
    });
  });

  const stop = (signal = 'SIGTERM') => {
    if (!child.killed) {
      child.kill(signal);
    }
  };

  return {
    child,
    stats,
    blockedTools,
    exitPromise,
    stop
  };
}

module.exports = {
  startProxy,
  POISON_BLOCK_RULES
};
