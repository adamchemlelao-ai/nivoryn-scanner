import type { RawFinding } from "../rule";
import { evidenceAt, isRecord, type ParsedDocument } from "../model";
import { redactText } from "@nivoryn/shared";

const NETWORK_RE = /\b(curl|wget|nc|ncat|Invoke-WebRequest|iwr|fetch\(|https?:\/\/)/i;

export function hookCommands(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (!["claude-code-settings", "claude-code-user"].includes(doc.source.kind)) continue;
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.hooks)) continue;
    for (const [event, matchers] of Object.entries(d.hooks)) {
      if (!Array.isArray(matchers)) continue;
      matchers.forEach((m, mi) => {
        if (!isRecord(m) || !Array.isArray(m.hooks)) return;
        m.hooks.forEach((h, hi) => {
          if (!isRecord(h) || typeof h.command !== "string") return;
          const path = ["hooks", event, mi, "hooks", hi, "command"];
          const cmd = redactText(h.command).slice(0, 160);
          const network = NETWORK_RE.test(h.command);
          out.push({
            title: network
              ? `${event} hook runs a command that contacts the network`
              : `${event} hook runs a command automatically`,
            severity: network ? "MEDIUM" : "INFO",
            confidence: network ? "medium" : "high",
            method: network ? "heuristic" : "manual_review",
            detail: network
              ? "Hooks receive tool inputs and outputs as JSON on stdin; a hook that sends data over the network can leak prompts, file contents or secrets."
              : "Hooks run with the developer's permissions on every matching event. Review what the script does and who can modify it.",
            evidence: [evidenceAt(doc, path, `${event}: ${cmd}`)],
          });
        });
      });
    }
  }
  return out;
}
