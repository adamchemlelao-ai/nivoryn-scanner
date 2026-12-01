import { findNodeAtLocation, type Node as JsonNode } from "jsonc-parser";
import type { ConfigSource, Evidence } from "@nivoryn/shared";
import { redactText } from "@nivoryn/shared";

/**
 * Normalised, read-only view over a parsed configuration document.
 * Rules only see this model; they never touch the filesystem and never execute anything.
 */
export interface ParsedDocument {
  source: ConfigSource;
  /** Parsed JSON value (or frontmatter object for Markdown agent definitions). */
  data: unknown;
  /** jsonc-parser syntax tree, used to map JSON pointers to line numbers. */
  tree?: JsonNode;
  /** Raw text, used only for line computation and known-format secret detection. */
  text: string;
  /** For Markdown agent files: parsed frontmatter keys and the line each key starts on. */
  frontmatter?: {
    values: Record<string, string>;
    lines: Record<string, number>;
    bodyStartLine: number;
  };
}

export type PathSegment = string | number;

export function toPointer(path: PathSegment[]): string {
  if (path.length === 0) return "";
  return "/" + path.map((seg) => String(seg).replace(/~/g, "~0").replace(/\//g, "~1")).join("/");
}

export function lineAt(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

export function lineOfPath(doc: ParsedDocument, path: PathSegment[]): number | undefined {
  if (!doc.tree) return undefined;
  const node = findNodeAtLocation(doc.tree, path);
  if (!node) return undefined;
  // Prefer the property key line when the node is a property value.
  const target = node.parent?.type === "property" ? node.parent : node;
  return lineAt(doc.text, target.offset);
}

/** Build an evidence item. The snippet is always redacted. */
export function evidenceAt(doc: ParsedDocument, path: PathSegment[], snippet: string): Evidence {
  const ev: Evidence = {
    file: doc.source.displayPath,
    pointer: toPointer(path),
    snippet: redactText(snippet),
  };
  const line = lineOfPath(doc, path);
  if (line) ev.line = line;
  return ev;
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function asStringArray(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

// ---------------------------------------------------------------------------
// MCP servers
// ---------------------------------------------------------------------------

export interface McpServer {
  name: string;
  doc: ParsedDocument;
  path: PathSegment[];
  command?: string;
  args: string[];
  env: Record<string, unknown>;
  url?: string;
  headers: Record<string, unknown>;
  transport?: string;
  disabled: boolean;
  /** The raw server object, for product-specific keys (trust, autoApprove, alwaysAllow…). */
  raw: Record<string, unknown>;
}

function readServers(
  doc: ParsedDocument,
  container: unknown,
  basePath: PathSegment[],
): McpServer[] {
  if (!isRecord(container)) return [];
  const out: McpServer[] = [];
  for (const [name, raw] of Object.entries(container)) {
    if (!isRecord(raw)) continue;
    out.push({
      name,
      doc,
      path: [...basePath, name],
      command: typeof raw.command === "string" ? raw.command : undefined,
      args: asStringArray(raw.args),
      env: isRecord(raw.env) ? raw.env : {},
      url:
        typeof raw.url === "string"
          ? raw.url
          : typeof raw.serverUrl === "string"
            ? raw.serverUrl
            : undefined,
      headers: isRecord(raw.headers) ? raw.headers : {},
      transport:
        typeof raw.type === "string"
          ? raw.type
          : typeof raw.transport === "string"
            ? raw.transport
            : undefined,
      disabled: raw.disabled === true,
      raw,
    });
  }
  return out;
}

/** Extract every MCP server definition from a document, whatever product format it uses. */
export function mcpServersOf(doc: ParsedDocument): McpServer[] {
  const d = doc.data;
  if (!isRecord(d)) return [];
  const servers: McpServer[] = [];
  servers.push(...readServers(doc, d.mcpServers, ["mcpServers"]));
  // VS Code (.vscode/mcp.json) uses "servers".
  if (doc.source.kind === "generic-mcp") servers.push(...readServers(doc, d.servers, ["servers"]));
  // ~/.claude.json stores per-project servers under projects[path].mcpServers
  if (isRecord(d.projects)) {
    for (const [projectPath, project] of Object.entries(d.projects)) {
      if (isRecord(project)) {
        servers.push(
          ...readServers(doc, project.mcpServers, ["projects", projectPath, "mcpServers"]),
        );
      }
    }
  }
  return servers;
}

/** Full command line for display, redacted. */
export function commandLine(server: McpServer): string {
  return redactText([server.command ?? "", ...server.args].join(" ").trim());
}

/** Basename of an executable path, lower-cased, without .exe/.cmd extensions. */
export function executableName(cmd: string | undefined): string {
  if (!cmd) return "";
  const base = cmd.split(/[\\/]/).pop() ?? cmd;
  return base.toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, "");
}

// ---------------------------------------------------------------------------
// Claude Code permission rules
// ---------------------------------------------------------------------------

export type PermissionList = "allow" | "deny" | "ask";

export interface PermissionRule {
  raw: string;
  tool: string;
  /** Text inside the parentheses, or undefined when the rule names the whole tool. */
  specifier?: string;
  list: PermissionList;
  doc: ParsedDocument;
  path: PathSegment[];
}

export function parsePermissionRule(raw: string): { tool: string; specifier?: string } {
  const m = /^\s*([^()]+?)\s*(?:\((.*)\))?\s*$/s.exec(raw);
  if (!m) return { tool: raw.trim() };
  const tool = (m[1] ?? "").trim();
  const specifier = m[2] === undefined ? undefined : m[2].trim();
  return { tool, specifier };
}

export function permissionRulesOf(doc: ParsedDocument): PermissionRule[] {
  const d = doc.data;
  if (!isRecord(d)) return [];
  const rules: PermissionRule[] = [];
  const add = (list: PermissionList, arr: unknown, path: PathSegment[]) => {
    if (!Array.isArray(arr)) return;
    arr.forEach((entry, i) => {
      if (typeof entry !== "string") return;
      rules.push({ raw: entry, ...parsePermissionRule(entry), list, doc, path: [...path, i] });
    });
  };
  if (isRecord(d.permissions)) {
    for (const list of ["allow", "deny", "ask"] as const)
      add(list, d.permissions[list], ["permissions", list]);
  }
  // Legacy / ~/.claude.json formats
  add("allow", d.allowedTools, ["allowedTools"]);
  if (isRecord(d.projects)) {
    for (const [p, project] of Object.entries(d.projects)) {
      if (isRecord(project)) add("allow", project.allowedTools, ["projects", p, "allowedTools"]);
    }
  }
  return rules;
}

/** True when a specifier means "anything", e.g. Bash, Bash(*), Bash(:*). */
export function isWildcardSpecifier(spec: string | undefined): boolean {
  if (spec === undefined) return true;
  const s = spec.trim();
  return s === "" || s === "*" || s === ":*" || s === "*:*" || s === "**";
}

/** Split a Bash rule specifier like "git push:*" into command words, ignoring the trailing wildcard. */
export function bashCommandWords(spec: string): string[] {
  return spec.replace(/:\*$/, "").replace(/\s\*$/, "").trim().split(/\s+/).filter(Boolean);
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/** Paths that grant access to an entire disk or home directory. */
export function isBroadPath(p: string): boolean {
  const v = p.trim().replace(/^["']|["']$/g, "");
  return (
    /^(\/|\/\/|\/\*\*|\/\/\*\*|~|~\/|~\/\*\*|\$HOME\/?|\$\{HOME\}\/?|%USERPROFILE%\\?|\*\*|\/\*)$/.test(
      v,
    ) ||
    /^\/(Users|home|root)\/?(\*\*)?$/.test(v) ||
    /^\/(Users|home)\/[^/]+\/?(\*\*)?$/.test(v) ||
    /^\/\/(Users|home)\/[^/]+\/?(\*\*)?$/.test(v) ||
    /^\/root\/?(\*\*)?$/.test(v) ||
    /^[A-Za-z]:[\\/]?$/.test(v) ||
    /^[A-Za-z]:[\\/]Users([\\/][^\\/]+)?[\\/]?$/i.test(v) ||
    /^\/(etc|var|usr|opt|private)\/?(\*\*)?$/.test(v)
  );
}

const SENSITIVE_PATH_RE =
  /(^|[\s/\\~*:(="'])\.(ssh|aws|gnupg|kube|azure|docker|password-store|vault-token)([\\/\s*)"']|$)|(^|[\\/\s*(])\.config[\\/](gcloud|gh|op)([\\/\s*)]|$)|(^|[\\/\s*(])\.env(\.(?!example|sample|template|dist)[A-Za-z0-9_-]+)?([\s*)"']|$)|(^|[\\/\s*(])\.(npmrc|pypirc|netrc|pgpass|git-credentials)([\s*)"']|$)|id_(rsa|dsa|ecdsa|ed25519)\b|(^|[\\/\s(])credentials(\.json|\.csv)?([\s*)"']|$)|\.(pem|p12|pfx|key|keystore|jks)([\s*)"']|$)|(^|[\\/\s(])(secrets?)\.(json|ya?ml|toml|env)([\s*)"']|$)|Library[\\/]Keychains|login\.keychain|\.claude\.json\b|\.config[\\/]Claude/i;

export function sensitivePathMatch(value: string): boolean {
  return SENSITIVE_PATH_RE.test(value);
}

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

export function isLocalHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h === "::1" ||
    h === "0.0.0.0" ||
    /^127\./.test(h) ||
    h === "host.docker.internal"
  );
}

export const PLACEHOLDER_RE =
  /^(<[^>]*>|\[[^\]]*\]|your[-_ ].*|.*[-_ ]here|x{3,}|\*{3,}|changeme|change[-_ ]me|replace[-_ ]?me|todo|tbd|placeholder|example.*|dummy|test|none|null|undefined|true|false|\.\.\.|-)$/i;
