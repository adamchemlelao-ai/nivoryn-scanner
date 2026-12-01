import {
  detectSecretFormats,
  isSecretLikeKey,
  isVariableReference,
  looksLikeCredential,
  REDACTED,
  SECRET_PATTERNS,
} from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import { evidenceAt, isRecord, lineAt, PLACEHOLDER_RE, type ParsedDocument } from "../model";
import { allServers } from "./mcp";

interface Classified {
  severity: "HIGH" | "MEDIUM";
  confidence: "high" | "medium";
  method: "static" | "heuristic";
  reason: string;
}

/**
 * True for documentation placeholders written in the many ways templates use: "Bearer <token>",
 * "\"your_api_key\"", "bot[your-telegram-bot-token]", "Key api_key", "DUBLAB_API_KEY",
 * "add tavily token". Only applied to values found under secret-like keys or auth headers.
 */
export function isPlaceholderSecret(value: string): boolean {
  const v = value
    .trim()
    .replace(/^["'`]+|["'`]+$/g, "")
    .replace(/^(bearer|basic|key|api-key|apikey|token|bot)\s*/i, "")
    .trim();
  return (
    !v ||
    PLACEHOLDER_RE.test(v) ||
    /[<[{]|your|_here\b|placeholder|replace|insert|x{4,}/i.test(v) || // <token>, [token], {TOKEN}
    /^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$/.test(v) || // an environment-variable name, not a value
    /^(api[_-]?key|token|secret|password|pat|access[_-]?token)$/i.test(v) || // the field's own name
    /^__\w+__$/.test(v) || // a marker such as "__schema_init__"
    /\s/.test(v) // prose ("add tavily token"), not a credential
  );
}

/** Classify a literal value found under a key. Returns undefined if it is not a likely secret. */
export function classifySecret(key: string, value: unknown): Classified | undefined {
  if (typeof value !== "string") return undefined;
  const v = value.trim();
  if (!v || isVariableReference(v) || PLACEHOLDER_RE.test(v)) return undefined;
  // Values that embed a variable reference (e.g. "Bearer ${TOKEN}") are references, not literals.
  if (/\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*/.test(v) && !detectSecretFormats(v).length) return undefined;
  const formats = detectSecretFormats(v);
  if (formats.length) {
    return {
      severity: "HIGH",
      confidence: "high",
      method: "static",
      reason: `matches known format: ${formats.join(", ")}`,
    };
  }
  if (
    isSecretLikeKey(key) &&
    v.length >= 12 &&
    !isPlaceholderSecret(v) &&
    !/^(https?:\/\/|\/|\.\/|~\/)/.test(v) &&
    !/^(true|false|\d+)$/i.test(v)
  ) {
    return {
      severity: "MEDIUM",
      confidence: looksLikeCredential(v) ? "high" : "medium",
      method: "heuristic",
      reason: "literal value under a secret-like key name",
    };
  }
  return undefined;
}

export function exposedSecrets(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];

  for (const s of allServers(docs)) {
    for (const [key, value] of Object.entries(s.env)) {
      const c = classifySecret(key, value);
      if (c) {
        out.push({
          title: `Literal credential in MCP server "${s.name}" environment (${key})`,
          severity: c.severity,
          confidence: c.confidence,
          method: c.method,
          server: s.name,
          detail: `Value not shown: ${c.reason}.`,
          evidence: [
            evidenceAt(s.doc, [...s.path, "env", key], `${s.name} env.${key} = ${REDACTED}`),
          ],
        });
      }
    }
    for (const [key, value] of Object.entries(s.headers)) {
      const c =
        classifySecret(key, value) ??
        (/^(authorization|x-api-key|api-key|cookie)$/i.test(key)
          ? classifySecret("token", value)
          : undefined);
      if (c) {
        out.push({
          title: `Literal credential in MCP server "${s.name}" headers (${key})`,
          severity: "HIGH",
          confidence: c.confidence,
          method: c.method,
          server: s.name,
          detail: `Value not shown: ${c.reason}.`,
          evidence: [
            evidenceAt(
              s.doc,
              [...s.path, "headers", key],
              `${s.name} headers.${key} = ${REDACTED}`,
            ),
          ],
        });
      }
    }
    s.args.forEach((arg, i) => {
      const prev = s.args[i - 1] ?? "";
      // --flag=value, or KEY=value (docker -e, env wrappers)
      const inline =
        /^--?([A-Za-z0-9_-]+)=(.+)$/.exec(arg) ?? /^([A-Za-z_][A-Za-z0-9_]*)=(.+)$/.exec(arg);
      const c = inline
        ? classifySecret(inline[1]!, inline[2]!)
        : /^--?[A-Za-z0-9_-]+$/.test(prev) && !arg.startsWith("-")
          ? classifySecret(prev.replace(/^-+/, ""), arg)
          : detectSecretFormats(arg).length
            ? classifySecret("", arg)
            : undefined;
      if (c) {
        out.push({
          title: `Literal credential in MCP server "${s.name}" command-line arguments`,
          severity: c.severity,
          confidence: c.confidence,
          method: c.method,
          server: s.name,
          detail: `Value not shown: ${c.reason}. Command-line arguments are also visible to other local processes.`,
          evidence: [
            evidenceAt(s.doc, [...s.path, "args", i], `${s.name} args[${i}] = ${REDACTED}`),
          ],
        });
      }
    });
    if (s.url) {
      let flagged = false;
      try {
        const u = new URL(s.url);
        if (u.password) flagged = true;
        for (const [k, v] of u.searchParams) if (classifySecret(k, v)) flagged = true;
      } catch {
        flagged = detectSecretFormats(s.url).length > 0;
      }
      if (flagged) {
        out.push({
          title: `Credential embedded in MCP server "${s.name}" URL`,
          severity: "HIGH",
          confidence: "high",
          method: "static",
          server: s.name,
          evidence: [
            evidenceAt(
              s.doc,
              [...s.path, "url"],
              `${s.name} url contains credentials (${REDACTED})`,
            ),
          ],
        });
      }
    }
  }

  // Claude Code settings "env" blocks
  for (const doc of docs) {
    if (!["claude-code-settings", "claude-code-user"].includes(doc.source.kind)) continue;
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.env)) continue;
    for (const [key, value] of Object.entries(d.env)) {
      const c = classifySecret(key, value);
      if (c) {
        out.push({
          title: `Literal credential in Claude Code settings env (${key})`,
          severity: c.severity,
          confidence: c.confidence,
          method: c.method,
          detail: `Value not shown: ${c.reason}.`,
          evidence: [evidenceAt(doc, ["env", key], `env.${key} = ${REDACTED}`)],
        });
      }
    }
  }

  // Claude Code permission rules: a credential typed into an allowed/denied command, e.g.
  // Bash(curl -H "Authorization: Bearer <literal token>" …). Known formats only; placeholders skipped.
  for (const doc of docs) {
    if (!["claude-code-settings", "claude-code-user"].includes(doc.source.kind)) continue;
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.permissions)) continue;
    for (const list of ["allow", "ask", "deny"] as const) {
      const rules = d.permissions[list];
      if (!Array.isArray(rules)) continue;
      rules.forEach((rule, i) => {
        if (typeof rule !== "string") return;
        const formats = detectSecretFormats(rule).filter((f) => {
          // ignore "Bearer <placeholder>" style examples
          const m = /Bearer\s+(\S+)/i.exec(rule);
          return !(
            f === "Bearer token" &&
            m &&
            (PLACEHOLDER_RE.test(m[1]!.replace(/["')]+$/, "")) || isVariableReference(m[1]!))
          );
        });
        if (!formats.length) return;
        out.push({
          title: `Credential embedded in a permission rule (${formats.join(", ")})`,
          severity: "HIGH",
          confidence: "high",
          method: "static",
          detail:
            "Value not shown. A credential written into a permission rule is stored in plain text in the settings file and is visible to the agent and anyone who can read the repository.",
          evidence: [
            evidenceAt(
              doc,
              ["permissions", list, i],
              `permissions.${list}[${i}] contains ${formats.join(", ")}: ${REDACTED}`,
            ),
          ],
        });
      });
    }
  }

  // Agent definitions (Markdown): known formats only, anywhere in the file.
  for (const doc of docs) {
    if (doc.source.kind !== "claude-code-agent") continue;
    for (const { name, pattern } of SECRET_PATTERNS) {
      pattern.lastIndex = 0;
      const m = pattern.exec(doc.text);
      pattern.lastIndex = 0;
      if (m) {
        out.push({
          title: `Credential found in agent definition (${name})`,
          severity: "HIGH",
          confidence: "high",
          method: "static",
          evidence: [
            {
              file: doc.source.displayPath,
              line: lineAt(doc.text, m.index),
              snippet: `${name}: ${REDACTED}`,
            },
          ],
        });
      }
    }
  }
  return out;
}
