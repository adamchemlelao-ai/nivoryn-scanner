import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";
import {
  buildReportModel,
  escapeHtml,
  renderHtml,
  renderJson,
  renderPdf,
  PdfUnavailableError,
} from "../src";

const PROJECTS = join(__dirname, "../../../tests/fixtures/projects");

describe("report engine", () => {
  it("renders every required section", async () => {
    const result = await scan({ path: join(PROJECTS, "risky-agency-project"), home: "/x" });
    const html = renderHtml(result);
    for (const s of [
      "NIVORYN",
      "Assessment ID",
      result.assessmentId,
      "Executive summary",
      "Scope",
      "Findings by severity",
      "Findings in detail",
      "Evidence",
      "Remediation",
      "Not checked / unknown",
      "Rule coverage",
      "Limitations",
      "Retest status",
      "not a certification",
    ]) {
      expect(html, s).toContain(s);
    }
    // Every finding is traceable to its rule
    for (const f of result.findings) expect(html).toContain(`${f.ruleId} · ${f.ruleName}`);
  });

  it("escapes HTML from configuration content", () => {
    expect(escapeHtml(`<script>alert("x")</script>`)).toBe(
      "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;",
    );
  });

  it("does not leak injected markup from server names", async () => {
    const result = await scan({ path: join(PROJECTS, "risky-agency-project"), home: "/x" });
    result.findings[0]!.title = `<img src=x onerror=alert(1)>`;
    const html = renderHtml(result);
    expect(html).not.toContain("<img src=x");
  });

  it("shows an incomplete banner when files were not evaluated", async () => {
    const result = await scan({ path: join(PROJECTS, "malformed-project"), home: "/x" });
    const html = renderHtml(result);
    expect(html).toContain("Incomplete scan");
  });

  it("says plainly when nothing was evaluated", async () => {
    const result = await scan({ path: join(PROJECTS, "no-config-project"), home: "/x" });
    const html = renderHtml(result);
    expect(html).toContain("No supported agent configuration files were found");
    expect(html).toContain("Nothing was evaluated");
  });

  it("merges review annotations without mutating the scan", async () => {
    const result = await scan({ path: join(PROJECTS, "risky-agency-project"), home: "/x" });
    const model = buildReportModel(result, {
      findings: {
        "F-001": { verification: "manually_verified", severity: "HIGH" },
        "F-002": { verification: "false_positive" },
      },
    });
    expect(model.findings[0]!.verification).toBe("manually_verified");
    expect(model.findings[0]!.severity).toBe("HIGH");
    expect(result.findings[0]!.verification).toBe("automated");
    expect(model.total).toBe(result.summary.total - 1);
    const json = JSON.parse(renderJson(result, { review: { reviewer: "R" } }));
    expect(json.review.reviewer).toBe("R");
  });

  it("exports PDF when a Chromium is available, otherwise explains how to enable it", async () => {
    const result = await scan({ path: join(PROJECTS, "safe-project"), home: "/x" });
    try {
      const pdf = await renderPdf(renderHtml(result));
      expect(Buffer.from(pdf).subarray(0, 5).toString()).toBe("%PDF-");
    } catch (err) {
      expect(err).toBeInstanceOf(PdfUnavailableError);
    }
  });
});
