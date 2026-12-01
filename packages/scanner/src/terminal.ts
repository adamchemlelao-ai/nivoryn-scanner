import pc from "picocolors";
import type { ScanResult, Severity } from "@nivoryn/shared";
import { BRAND, SEVERITIES } from "@nivoryn/shared";

type Colors = ReturnType<typeof pc.createColors>;

export function renderTerminal(
  scan: ScanResult,
  opts: { color?: boolean; verbose?: boolean } = {},
): string {
  const c: Colors = pc.createColors(opts.color ?? pc.isColorSupported);
  const sev = (s: Severity) => {
    const label = s.padEnd(8);
    switch (s) {
      case "CRITICAL":
        return c.bold(c.red(label));
      case "HIGH":
        return c.red(label);
      case "MEDIUM":
        return c.yellow(label);
      case "LOW":
        return c.blue(label);
      default:
        return c.gray(label);
    }
  };
  const lines: string[] = [];
  lines.push("");
  lines.push(
    `  ${c.bold("[") + c.blue("■") + c.bold("]")} ${c.bold("N I V O R Y N")}  ${c.gray(`scanner ${scan.tool.version}`)}`,
  );
  lines.push(`  ${c.gray(BRAND.tagline)}`);
  lines.push("");
  lines.push(`  ${c.gray("Assessment")}  ${scan.assessmentId}`);
  lines.push(`  ${c.gray("Project   ")}  ${scan.project.name} ${c.gray(`(${scan.project.root})`)}`);
  lines.push(
    `  ${c.gray("Scope     ")}  ${scan.scope.includeUserConfig ? "project + user configuration" : "project configuration only"}`,
  );
  lines.push("");

  if (scan.sources.length === 0) {
    lines.push(`  ${c.yellow("No supported agent configuration files were found.")}`);
    lines.push(
      `  ${c.gray("Nothing was evaluated. Run `nivoryn rules` to see supported files, or use --include-user-config.")}`,
    );
    lines.push("");
    return lines.join("\n");
  }

  lines.push(`  ${c.bold("Files")}`);
  for (const s of scan.sources) {
    const mark = s.status === "parsed" ? c.green("✓") : c.red("✗");
    lines.push(`   ${mark} ${s.displayPath} ${c.gray(`— ${s.label}`)}`);
    if (s.detail) lines.push(`     ${c.red(s.detail)}`);
  }
  lines.push("");

  const findings = scan.findings.filter((f) => f.ruleId !== "NIV-000");
  if (findings.length === 0) {
    lines.push(
      `  ${c.green("No supported rule matched.")} ${c.gray("This does not mean the agent is secure — see `nivoryn rules` for what is checked.")}`,
    );
  } else {
    lines.push(`  ${c.bold("Findings")}`);
    for (const f of findings) {
      const tag =
        f.method === "heuristic"
          ? c.gray(" [heuristic]")
          : f.method === "manual_review"
            ? c.gray(" [manual review]")
            : "";
      lines.push(`   ${sev(f.severity)} ${c.gray(f.id)} ${f.title}${tag}`);
      const e = f.evidence[0];
      if (e)
        lines.push(`            ${c.gray(`${f.ruleId} · ${e.file}${e.line ? `:${e.line}` : ""}`)}`);
      if (opts.verbose) {
        for (const ev of f.evidence) lines.push(`            ${c.dim(ev.snippet)}`);
        lines.push(`            ${c.cyan("Fix:")} ${f.remediation}`);
      }
    }
  }
  lines.push("");
  const counts = SEVERITIES.map((s) => `${s} ${scan.summary.counts[s]}`).join(c.gray("  ·  "));
  lines.push(`  ${c.bold("Summary")}  ${counts}`);
  if (!scan.complete) {
    lines.push(
      `  ${c.red(c.bold("INCOMPLETE SCAN"))} ${c.red("— some files could not be evaluated. Their contents are unknown, not safe.")}`,
    );
  }
  lines.push(
    `  ${c.gray("Static configuration review only; not a certification or guarantee. Use --format html for the full report.")}`,
  );
  lines.push("");
  return lines.join("\n");
}
