import type { RawFinding } from "../rule";
import type { ParsedDocument } from "../model";

/** Claude Code subagents (.claude/agents/*.md) without a `tools:` key inherit every tool, including MCP tools. */
export function agentsWithoutToolRestrictions(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "claude-code-agent" || !doc.frontmatter) continue;
    const tools = doc.frontmatter.values.tools;
    const name = doc.frontmatter.values.name ?? doc.source.displayPath;
    if (tools === undefined || tools.trim() === "") {
      out.push({
        title: `Subagent "${name}" has no tool restrictions`,
        severity: "LOW",
        confidence: "high",
        detail:
          "Without a tools: list the subagent inherits every tool available to the main session, including shell and all MCP tools.",
        evidence: [
          {
            file: doc.source.displayPath,
            pointer: "frontmatter:tools",
            line: 1,
            snippet: 'frontmatter has no "tools:" key',
          },
        ],
      });
    } else if (/(^|,)\s*\*\s*(,|$)/.test(tools)) {
      out.push({
        title: `Subagent "${name}" is granted all tools ("*")`,
        severity: "MEDIUM",
        confidence: "high",
        evidence: [
          {
            file: doc.source.displayPath,
            pointer: "frontmatter:tools",
            line: doc.frontmatter.lines.tools,
            snippet: `tools: ${tools}`,
          },
        ],
      });
    }
  }
  return out;
}
