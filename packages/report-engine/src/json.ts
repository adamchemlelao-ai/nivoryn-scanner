import type { ReviewAnnotations, ScanResult } from "@nivoryn/shared";
import { buildReportModel } from "./model";

/** Stable JSON export. When review annotations are supplied they are merged into findings. */
export function renderJson(scan: ScanResult, opts: { review?: ReviewAnnotations } = {}): string {
  if (!opts.review) return JSON.stringify(scan, null, 2) + "\n";
  const model = buildReportModel(scan, opts.review);
  const out = {
    ...scan,
    findings: [...model.findings, ...model.diagnostics],
    summary: {
      counts: model.counts,
      total: model.total,
      highestSeverity: scan.summary.highestSeverity,
    },
    review: {
      reviewer: opts.review.reviewer,
      clientName: opts.review.clientName,
      workflowName: opts.review.workflowName,
      retest: opts.review.retest ?? { status: "not_requested" },
      additionalRecommendations: opts.review.additionalRecommendations ?? [],
    },
  };
  return JSON.stringify(out, null, 2) + "\n";
}
