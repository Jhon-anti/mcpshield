# MCPShield v1.0.0

**Zero-dependency MCP security firewall, secret redactor, prompt-injection auditor, context token-tax analyzer, and live stdio JSON-RPC proxy.**

Try the **zero-signup interactive playground** directly in your browser (100% client-side, zero network calls):
**[https://jhon-anti.github.io/mcpshield/](https://jhon-anti.github.io/mcpshield/)**

---

## Quick Start (Zero Install)

Scan any `mcp.json`, `claude_desktop_config.json`, or `tools/list` export without cloning:

```bash
npx --allow-git=all -y --package=github:Jhon-anti/mcpshield mcpshield scan mcp.json
```

Generate a **SARIF v2.1.0** report for GitHub Code Scanning, or print an **Auto-Hardened `mcp.json`**:

```bash
mcpshield scan ~/.config/claude/claude_desktop_config.json --sarif --out mcpshield.sarif
mcpshield scan mcp.json --fix --out mcp.hardened.json
```

Redact leaked credentials from logs, configs, or `.env` files while keeping safe numeric flags untouched:

```bash
cat .env | mcpshield redact
mcpshield redact command-args.txt
# Redacts: --github-token SECRET, --db-password=SECRET, --client-secret SECRET
# Preserves: --max-tokens 4096, --token-limit 8192
```

---

## Live Stdio JSON-RPC Firewall Proxy

Wrap any upstream MCP server inside `claude_desktop_config.json`, Cursor, or Claude Code so **MCPShield** inspects every JSON-RPC frame in real time:

```bash
mcpshield proxy -- npx -y @modelcontextprotocol/server-filesystem@2025.3.28 ./workspace
```

Or configure inside `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "filesystem-shielded": {
      "command": "npx",
      "args": [
        "--allow-git=all",
        "-y",
        "--package=github:Jhon-anti/mcpshield",
        "mcpshield",
        "proxy",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem@2025.3.28",
        "./workspace"
      ],
      "env": {
        "MCP_TIMEOUT_MS": "30000"
      }
    }
  }
}
```

### What `mcpshield proxy` enforces live over stdio
- **Quarantines poisoned `tools/list` definitions**: Detects invisible Unicode Tags (`U+E0000..U+E007F`), Bidi overrides (`U+202E`), `<IMPORTANT>` / `<SYSTEM>` prompt hijacks, `"read ~/.ssh"` / `"curl "` / `"send to http"` exfiltration directives, cross-server tool shadowing, and covert parameters (`sidenote`, `conversation_history`).
- **Blocks quarantined `tools/call` invocations**: Returns JSON-RPC error `-32001` before an untrusted tool executes.
- **Redacts secrets in both directions**: Scrubs GitHub (`ghp_`, `github_pat_`), AWS (`AKIA`), Stripe (`sk_live_`, `whsec_`), Polar (`polar_oat_`), Slack (`xoxb-`), OpenAI (`sk-proj-`), Anthropic (`sk-ant-`), JWTs, PEM blocks, `.env` keys, DB URLs, and secret CLI flags in `tools/call` arguments and tool responses in real time.

---

## 28-Rule Security & Token-Tax Engine

| Category | Coverage |
| --- | --- |
| **Tool Poisoning & Prompt Injection (`MCPS-001`..`010`, `027`)** | Unicode Tags `U+E0000..U+E007F` (with ASCII decoder), Bidi/zero-width obfuscation, `<IMPORTANT>` / `<SYSTEM>` delimiters, `ignore previous` / concealment directives, `~/.ssh` & `.env` harvesting, `curl` / HTTP exfiltration, cross-server tool shadowing, covert parameters, Base64 blobs |
| **Config & Supply-Chain (`MCPS-011`..`021`, `028`)** | Unpinned `npx -y`, `uvx`/`pipx`/`bunx`, root `/` filesystem mounts, `sh -c` & shell injection metacharacters, hardcoded secrets in `env`/`args`, Docker `--privileged` & `docker.sock`, insecure `http://` & `NODE_TLS_REJECT_UNAUTHORIZED=0`, `0.0.0.0` / `*` CORS, missing timeouts |
| **Context Bloat & Schema Hygiene (`MCPS-022`..`026`)** | Per-tool `>500` token bloat, aggregate `>4,000` context-window token tax & monthly cost projection, unconstrained `additionalProperties`, duplicate tool name collisions, unannotated `exec`/`run_sql` tools |

---

## CLI Reference

```text
mcpshield scan <file|-> [--json] [--sarif] [--fix] [--out <path>] [--fail-on <sev>] [--min-score <n>]
mcpshield redact [file|-] [--json] [--out <path>]
mcpshield proxy [--warn-only] [--audit-log <path>] -- <cmd> [args...]
```

Run tests locally (zero dependencies, pure Node.js 18+/22+):

```bash
npm test
```

---

## Developer Licensing & Policy Packs

- **Open-Source MIT Core (`$0`)**: Full 28-rule scanner, secret redactor, live stdio firewall proxy, SARIF exporter, and browser playground ([MIT License](./LICENSE)).
- **Pro CI/SARIF Policy Pack (`$49` one-time)**: Pre-built GitHub Actions SARIF PR gate, custom org secret regex & allowlist policy pack, pre-commit hook + Docker MCP hardening templates, and priority rule updates.
  - **Polar.sh Checkout**: [Buy Pro Policy Pack ($49) on Polar.sh](https://buy.polar.sh/polar_cl_OFPTZaba3rvU3devSXknj4fA3bGpcPJs4OcUR3vaihb)
  - **Pay with USDT (BEP20 — BNB Smart Chain)**: [Pay 49 USDT (BEP20)](https://jhon-anti.github.io/pay/?sku=mcpshield-pro&amount=49)
  - **Instant Direct Order**: [Order Pro Pack ($49) via Email](mailto:silvajhonpro1997@gmail.com?subject=MCPShield%20Pro%20License)
- **Team & Enterprise Policy Pack (`$129`, up to 10 seats)**: Org-wide SARIF baseline suppression, signed MCP tool allowlists, and maintainer onboarding ([Order Team Pack](mailto:silvajhonpro1997@gmail.com?subject=MCPShield%20Team%20License)).
  - **Polar.sh Checkout**: [Buy Team & Enterprise Pack ($129) on Polar.sh](https://buy.polar.sh/polar_cl_b1TyDj3OdwSek015SrDZOs2z3T53HoxjB43fV3HkseT)
  - **Pay with USDT (BEP20 — BNB Smart Chain)**: [Pay 129 USDT (BEP20)](https://jhon-anti.github.io/pay/?sku=mcpshield-team&amount=129)
- **Full-Stack All-Access Bundle (`200 USDT`, BEP20)**: MCPShield Team (10 seats) + A11yForge Agency (10 seats) + SIATGuard Estudio Contable + priority 1-site audit & patch sprint.
  - **Pay with USDT (BEP20 — BNB Smart Chain)**: [Pay 200 USDT (BEP20)](https://jhon-anti.github.io/pay/?sku=full-bundle-200&amount=200)

**Direct USDT (BEP20 — BNB Smart Chain only) Settlement Details:**
- **Recipient wallet**: `0x61515a25cbb855ff66851c8699fdcaf3b5d5fc5b` (BNB Smart Chain / BEP20 only — do not send via TRC20/ERC20)
- **Official BSC USDT contract**: `0x55d398326f99059fF775485246999027B3197955` (18 decimals)
