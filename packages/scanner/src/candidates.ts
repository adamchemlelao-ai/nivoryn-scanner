import type { SourceKind } from "@nivoryn/shared";

export interface Candidate {
  relPath: string;
  kind: SourceKind;
  label: string;
}

export const PROJECT_CANDIDATES: Candidate[] = [
  {
    relPath: ".claude/settings.json",
    kind: "claude-code-settings",
    label: "Claude Code project settings",
  },
  {
    relPath: ".claude/settings.local.json",
    kind: "claude-code-settings",
    label: "Claude Code local project settings",
  },
  { relPath: ".mcp.json", kind: "claude-code-mcp", label: "Claude Code project MCP servers" },
  { relPath: "mcp.json", kind: "generic-mcp", label: "Generic MCP configuration" },
  { relPath: ".cursor/mcp.json", kind: "generic-mcp", label: "Cursor project MCP configuration" },
  { relPath: ".vscode/mcp.json", kind: "generic-mcp", label: "VS Code MCP configuration" },
  {
    relPath: ".gemini/settings.json",
    kind: "generic-mcp",
    label: "Gemini CLI project settings (MCP)",
  },
  { relPath: ".roo/mcp.json", kind: "generic-mcp", label: "Roo Code project MCP configuration" },
  {
    relPath: ".kiro/settings/mcp.json",
    kind: "generic-mcp",
    label: "Kiro project MCP configuration",
  },
  {
    relPath: "claude_desktop_config.json",
    kind: "claude-desktop",
    label: "Claude Desktop configuration (project copy)",
  },
];

export const SUPPORTED_SOURCES_DESCRIPTION = [
  "Claude Code: .claude/settings.json, .claude/settings.local.json, .mcp.json, .claude/agents/*.md",
  "Claude Code (user, opt-in): ~/.claude/settings.json, ~/.claude.json, ~/.claude/agents/*.md",
  "Claude Desktop: claude_desktop_config.json (project copy; OS location with --include-user-config)",
  "Generic MCP: mcp.json, .cursor/mcp.json, .vscode/mcp.json, .gemini/settings.json, .roo/mcp.json, .kiro/settings/mcp.json (user, opt-in: ~/.cursor/mcp.json, ~/.gemini/settings.json, ~/.codeium/windsurf/mcp_config.json)",
  "n8n: exported workflow JSON in the project root, workflows/, n8n/, .n8n/ (one level), or files passed with --file",
];
