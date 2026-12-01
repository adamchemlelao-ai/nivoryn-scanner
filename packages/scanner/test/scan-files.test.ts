import { describe, expect, it } from "vitest";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { classifyVirtualPath, scanFiles, ScanError, MAX_VIRTUAL_FILES } from "../src/scan";

const FIX = join(__dirname, "../../../tests/fixtures");

describe("scanFiles (in-memory)", () => {
  it("produces the same findings as a disk scan for the same files", async () => {
    const files = await Promise.all(
      [
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".mcp.json",
        ".claude/agents/support-triage.md",
      ].map(async (p) => ({
        path: p,
        content: await readFile(join(FIX, "projects/risky-agency-project", p), "utf8"),
      })),
    );
    const result = scanFiles(files);
    expect(result.complete).toBe(true);
    expect(result.summary.counts.CRITICAL).toBe(3);
    expect(result.project.root).toBe("(uploaded files)");
  });

  it("scans n8n exports and reports unsupported files as not evaluated", async () => {
    const wf = await readFile(
      join(FIX, "rules/NIV-015-n8n-exec/positive/workflows/support-agent.json"),
      "utf8",
    );
    const result = scanFiles([
      { path: "support-agent.json", content: wf },
      { path: "notes.txt", content: "hello" },
    ]);
    expect(result.findings.some((f) => f.ruleId === "NIV-015")).toBe(true);
    expect(result.sources.find((s) => s.displayPath === "notes.txt")?.status).toBe("skipped");
    expect(result.complete).toBe(false);
  });

  it("classifies virtual paths like disk discovery", () => {
    expect(classifyVirtualPath(".mcp.json")?.kind).toBe("claude-code-mcp");
    expect(classifyVirtualPath("client/.claude/settings.json")?.kind).toBe("claude-code-settings");
    expect(classifyVirtualPath(".claude/agents/a.md")?.kind).toBe("claude-code-agent");
    expect(classifyVirtualPath("claude_desktop_config.json")?.kind).toBe("claude-desktop");
    expect(classifyVirtualPath("workflow.json")?.kind).toBe("n8n-workflow");
    expect(classifyVirtualPath("readme.md")).toBeNull();
  });

  it("limits the number of files", () => {
    const many = Array.from({ length: MAX_VIRTUAL_FILES + 1 }, (_, i) => ({
      path: `${i}.json`,
      content: "{}",
    }));
    expect(() => scanFiles(many)).toThrow(ScanError);
  });

  it("never echoes secrets from uploaded content", () => {
    const result = scanFiles([
      {
        path: ".mcp.json",
        content: JSON.stringify({
          mcpServers: {
            g: { command: "x", env: { GITHUB_TOKEN: "ghp_EXAMPLEexampleEXAMPLEexample22222222" } },
          },
        }),
      },
    ]);
    expect(JSON.stringify(result)).not.toContain("ghp_EXAMPLE");
    expect(result.findings.some((f) => f.ruleId === "NIV-011")).toBe(true);
  });
});
