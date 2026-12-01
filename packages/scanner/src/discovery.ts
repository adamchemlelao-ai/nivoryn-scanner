import { readdir, stat } from "node:fs/promises";
import { homedir, platform } from "node:os";
import { join, relative, sep } from "node:path";
import type { ConfigSource, SourceKind } from "@nivoryn/shared";
import { PROJECT_CANDIDATES } from "./candidates";

export { PROJECT_CANDIDATES, SUPPORTED_SOURCES_DESCRIPTION } from "./candidates";

/**
 * Explicit list of supported configuration files.
 * NIVORYN never walks the filesystem recursively: it only checks these exact paths
 * (plus one directory listing of agent definition folders).
 */
export const AGENT_DIRS_PROJECT = [".claude/agents"];

/**
 * Directories probed (one level, *.json only) for exported n8n workflows. A file is only treated
 * as a source if its content has the n8n workflow shape; other JSON files are ignored silently.
 */
export const N8N_DIRS = ["", "workflows", "n8n", ".n8n", ".n8n/workflows"];
const N8N_SKIP =
  /^(package(-lock)?|tsconfig.*|jsconfig|composer|bun|deno|vercel|turbo|lerna|nx|renovate|\.?eslintrc|\.?prettierrc|mcp|\.mcp|claude_desktop_config|settings(\.local)?)\.json$/i;

export interface DiscoveredFile {
  absPath: string;
  source: ConfigSource;
  /** True for files that are only included if their content matches the expected shape. */
  probe?: boolean;
}

export interface DiscoveryOptions {
  root: string;
  includeUserConfig: boolean;
  home?: string;
  /** Files passed explicitly with --file (treated as n8n workflow exports). */
  extraFiles?: string[];
  os?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
}

export function userCandidates(
  home: string,
  os: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
): { absPath: string; kind: SourceKind; label: string }[] {
  const list: { absPath: string; kind: SourceKind; label: string }[] = [
    {
      absPath: join(home, ".claude", "settings.json"),
      kind: "claude-code-user",
      label: "Claude Code user settings",
    },
    {
      absPath: join(home, ".claude.json"),
      kind: "claude-code-user",
      label: "Claude Code user state (MCP servers)",
    },
    {
      absPath: join(home, ".gemini", "settings.json"),
      kind: "generic-mcp",
      label: "Gemini CLI user settings (MCP)",
    },
    {
      absPath: join(home, ".codeium", "windsurf", "mcp_config.json"),
      kind: "generic-mcp",
      label: "Windsurf user MCP configuration",
    },
    {
      absPath: join(home, ".cursor", "mcp.json"),
      kind: "generic-mcp",
      label: "Cursor user MCP configuration",
    },
  ];
  if (os === "darwin") {
    list.push({
      absPath: join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
      kind: "claude-desktop",
      label: "Claude Desktop configuration",
    });
  } else if (os === "win32") {
    const appData = env.APPDATA ?? join(home, "AppData", "Roaming");
    list.push({
      absPath: join(appData, "Claude", "claude_desktop_config.json"),
      kind: "claude-desktop",
      label: "Claude Desktop configuration",
    });
  } else {
    const xdg = env.XDG_CONFIG_HOME ?? join(home, ".config");
    list.push({
      absPath: join(xdg, "Claude", "claude_desktop_config.json"),
      kind: "claude-desktop",
      label: "Claude Desktop configuration",
    });
  }
  return list;
}

export function displayPath(absPath: string, root: string, home: string): string {
  const rel = relative(root, absPath);
  if (rel && !rel.startsWith("..") && !rel.startsWith(sep) && !/^[A-Za-z]:/.test(rel))
    return rel.split(sep).join("/");
  if (home && absPath.startsWith(home))
    return "~" + absPath.slice(home.length).split(sep).join("/");
  return absPath;
}

async function isFile(p: string): Promise<boolean> {
  try {
    return (await stat(p)).isFile();
  } catch {
    return false;
  }
}

async function listFiles(dir: string, ext: string): Promise<string[]> {
  try {
    const entries = await readdir(dir, { withFileTypes: true });
    return entries
      .filter((e) => e.isFile() && e.name.endsWith(ext))
      .map((e) => join(dir, e.name))
      .sort();
  } catch {
    return [];
  }
}

export async function discover(opts: DiscoveryOptions): Promise<DiscoveredFile[]> {
  const home = opts.home ?? homedir();
  const out: DiscoveredFile[] = [];
  const add = (absPath: string, kind: SourceKind, label: string, scope: "project" | "user") => {
    if (out.some((f) => f.absPath === absPath)) return;
    out.push({
      absPath,
      source: { displayPath: displayPath(absPath, opts.root, home), kind, label, scope },
    });
  };
  for (const c of PROJECT_CANDIDATES) {
    const p = join(opts.root, c.relPath);
    if (await isFile(p)) add(p, c.kind, c.label, "project");
  }
  for (const d of AGENT_DIRS_PROJECT) {
    for (const p of await listFiles(join(opts.root, d), ".md"))
      add(p, "claude-code-agent", "Claude Code subagent definition", "project");
  }
  for (const d of N8N_DIRS) {
    for (const p of await listFiles(join(opts.root, d), ".json")) {
      const name = p.split(/[\\/]/).pop() ?? "";
      if (N8N_SKIP.test(name) || out.some((f) => f.absPath === p)) continue;
      add(p, "n8n-workflow", "n8n workflow export", "project");
      out[out.length - 1]!.probe = true;
    }
  }
  for (const extra of opts.extraFiles ?? []) {
    if (await isFile(extra)) {
      const existing = out.find((f) => f.absPath === extra);
      if (existing) existing.probe = false;
      else add(extra, "n8n-workflow", "n8n workflow export (explicit)", "project");
    }
  }
  if (opts.includeUserConfig) {
    for (const c of userCandidates(home, opts.os ?? platform(), opts.env ?? process.env)) {
      if (await isFile(c.absPath)) add(c.absPath, c.kind, c.label, "user");
    }
    for (const p of await listFiles(join(home, ".claude", "agents"), ".md"))
      add(p, "claude-code-agent", "Claude Code user subagent definition", "user");
  }
  return out;
}
