#!/usr/bin/env bash
# Guard the AI agent wiring (MCP surface, hook chain, doc layout) against accidental drift.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$ROOT"
failures=0

ok() { printf 'ok - %s\n' "$*"; }
bad() { printf 'not ok - %s\n' "$*" >&2; failures=$((failures + 1)); }

require_literal() {
  local path="$1" text="$2" label="$3"
  if grep -Fq -- "$text" "$path"; then ok "$label"; else bad "$label"; fi
}

forbid_regex() {
  local path="$1" pattern="$2" label="$3"
  if grep -Eq -- "$pattern" "$path"; then bad "$label"; else ok "$label"; fi
}

require_literal AGENTS.md 'This `AGENTS.md` is the only stable repository' \
  "AGENTS.md remains the sole stable prefix"
require_literal AGENTS.md 'Serena is a preference, not a mandatory gate.' \
  "Serena stays preferred without becoming mandatory"
if jq -e '.mcpServers | keys == ["serena"] and .serena.command == "serena" and .serena.args == ["start-mcp-server"]' .mcp.json >/dev/null; then
  ok "MCP surface is Serena only"
else
  bad "MCP surface drifted; expected Serena only"
fi
forbid_regex .mcp.json 'ast_grep|codegraph|ripgrep|mcp-ripgrep' \
  "retired/redundant source-navigation MCPs stay disabled"

# Claude keeps Serena lifecycle/approval compatibility without forcing ordinary
# reads/searches through a reminder hook or spawning auto-approve for every tool.
forbid_regex .claude/settings.json 'serena-hooks remind' \
  "Claude does not inject Serena reminders into ordinary exploration"
require_literal .claude/settings.json '"matcher": "mcp__serena__.*"' \
  "Claude auto-approve is scoped to Serena calls"
require_literal .claude/settings.json 'serena-hooks auto-approve --client=claude-code' \
  "Claude retains Serena approval integration"
forbid_regex .claude/settings.json '"matcher":[[:space:]]*"\*"' \
  "Claude has no all-tools Serena hook"
forbid_regex .claude/settings.json '"timeout":[[:space:]]*75' \
  "Claude post-edit wrapper has no stale 75s timeout"

require_literal .agents/hooks/lib.sh 'tail -n 8' "failure tail remains <= 8 lines"
require_literal .agents/hooks/lib.sh 'head -c 2048' "failure payload remains <= 2048 bytes"
forbid_regex .claude/settings.json 'PostToolUse' \
  "no per-edit hook runs after a file edit"
forbid_regex .claude/hooks/pre_bash_destructive.sh 'cargo[[:space:]]+(xtask|fmt)' \
  "commit gate runs no compile or format check"
forbid_regex .github/workflows/agent-tools-bootstrap.yml '\.claude/hooks/\*\*|\.agents/hooks/\*\*|tools/check-dev-environment\.sh' \
  "Serena bootstrap is not retriggered by unrelated hook/environment checks"

# Stale policies that previously caused context/tool inflation must not reappear.
stale_paths=(AGENTS.md .serena .agents/skills docs/ai docs/ai-map.md .claude/settings.json)
stale_log="$(mktemp)"
trap 'rm -f "$stale_log"' EXIT
if git grep -n -E 'mcp-ripgrep|mcp_servers\.ripgrep|GPT-5\.4 mini' -- \
    "${stale_paths[@]}" ':(exclude)tools/agent/check-ai-context-contract.sh' >"$stale_log" 2>/dev/null; then
  bad "stale token-heavy AI policy reappeared"
  head -n 8 "$stale_log" >&2
else
  ok "no stale ripgrep-MCP or old sub-agent policy"
fi

# Enforcement chain.
require_literal .claude/hooks/selftest.sh 'tools/agent/check-ai-context-contract.sh' \
  "hook selftest invokes context contract"
require_literal .claude/hooks/pre_bash_destructive.sh '.serena/' \
  "commit gate covers Serena AI infrastructure"
require_literal .claude/hooks/pre_bash_destructive.sh 'docs/ai-map\.md' \
  "commit gate covers the root AI map"
require_literal .github/workflows/remote-agent.yml 'tools/agent/check-ai-context-contract.sh' \
  "remote agent validates context contract before commit"
require_literal .github/workflows/ai-context-contract.yml 'tools/agent/check-ai-context-contract.sh' \
  "CI validates context contract"

if python3 tools/agent/check-doc-layout.py --selftest >/dev/null && \
   python3 tools/agent/check-doc-layout.py; then
  ok "owner documentation budgets and local references"
else
  bad "owner documentation layout validation failed"
fi

if (( failures != 0 )); then
  printf 'ai-context-contract: %d failure(s)\n' "$failures" >&2
  exit 1
fi
printf 'ai-context-contract: passed\n'
