import type { RawFinding } from "../rule";
import { evidenceAt, isLocalHost, isRecord, PLACEHOLDER_RE } from "../model";
import type { ParsedDocument } from "../model";
import {
  activeNodes,
  agentTools,
  isApprovalNode,
  N8N_TYPES,
  n8nWorkflowsOf,
  reachableMain,
  triggerNodes,
  walkStrings,
  type N8nNode,
  type N8nWorkflow,
} from "../n8n";
import { classifySecret, isPlaceholderSecret } from "./secrets";
import { REDACTED } from "@nivoryn/shared";

const all = (docs: ParsedDocument[]) => docs.flatMap(n8nWorkflowsOf);
const nodeEvidence = (n: N8nNode, snippet: string, extra: (string | number)[] = []) =>
  evidenceAt(n.workflow.doc, [...n.path, ...extra], `${n.workflow.name} › ${n.name}: ${snippet}`);

function agents(wf: N8nWorkflow) {
  return activeNodes(wf).filter((n) => N8N_TYPES.agent.test(n.type));
}
function isAgentTool(wf: N8nWorkflow, node: N8nNode) {
  return agents(wf).some((a) => agentTools(wf, a).some((t) => t.name === node.name));
}

const RISKY_CODE_RE =
  /require\(\s*['"`](child_process|fs|fs\/promises|net|http|https|os|vm)['"`]\s*\)|\bprocess\.(env|binding|mainModule)|\$env\b|\beval\s*\(|new\s+Function\s*\(|\bexecSync\b|\bspawn\s*\(/;

// NIV-015 ---------------------------------------------------------------------
export function n8nCommandExecution(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    for (const n of activeNodes(wf)) {
      const viaAgent = isAgentTool(wf, n);
      if (N8N_TYPES.executeCommand.test(n.type) || N8N_TYPES.ssh.test(n.type)) {
        const kind = N8N_TYPES.ssh.test(n.type) ? "SSH" : "Execute Command";
        out.push({
          title: viaAgent
            ? `AI agent can run shell commands through n8n ${kind} node "${n.name}"`
            : `n8n ${kind} node "${n.name}" runs shell commands on ${kind === "SSH" ? "a remote host" : "the n8n host"}`,
          severity: viaAgent ? "CRITICAL" : "HIGH",
          confidence: "high",
          detail: viaAgent
            ? "The node is connected to an AI agent as a tool, so the model chooses when and with what input it runs."
            : "If any part of the command comes from workflow input (webhook body, email, AI output), an attacker can inject commands.",
          evidence: [nodeEvidence(n, n.type, ["type"])],
        });
      } else if (N8N_TYPES.code.test(n.type)) {
        const code = ["jsCode", "functionCode", "code", "pythonCode"]
          .map((k) => n.parameters[k])
          .find((v) => typeof v === "string") as string | undefined;
        const match = code ? RISKY_CODE_RE.exec(code) : null;
        if (match) {
          out.push({
            title: `n8n Code node "${n.name}" uses ${match[1] ? `the ${match[1]} module` : match[0].trim()}`,
            severity: viaAgent ? "CRITICAL" : "HIGH",
            confidence: "medium",
            method: "heuristic",
            detail: `Code nodes run with the n8n process's privileges. Access to ${match[1] ?? "environment variables / dynamic code"} can expose instance secrets or execute commands${viaAgent ? ", and this node is an AI agent tool" : ""}.`,
            evidence: [nodeEvidence(n, `code contains "${match[0].slice(0, 60)}"`, ["parameters"])],
          });
        }
      }
    }
  }
  return out;
}

// NIV-016 ---------------------------------------------------------------------
export function n8nUnauthenticatedTriggers(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    const nodes = activeNodes(wf);
    const powerful = nodes.some(
      (n) =>
        N8N_TYPES.agent.test(n.type) ||
        N8N_TYPES.executeCommand.test(n.type) ||
        N8N_TYPES.ssh.test(n.type) ||
        N8N_TYPES.code.test(n.type),
    );
    for (const n of nodes) {
      const auth = n.parameters.authentication;
      const noAuth = auth === undefined || auth === "none" || auth === "";
      if (N8N_TYPES.webhook.test(n.type) && noAuth) {
        out.push({
          title: `n8n webhook "${n.name}" accepts unauthenticated requests`,
          severity: powerful ? "HIGH" : "MEDIUM",
          confidence: "high",
          detail: powerful
            ? "Anyone who learns the webhook URL can trigger a workflow that contains an AI agent or code/command execution."
            : "Anyone who learns the webhook URL can trigger the workflow.",
          evidence: [
            nodeEvidence(
              n,
              `authentication: ${auth === undefined ? "(not set)" : JSON.stringify(auth)}`,
              ["parameters"],
            ),
          ],
        });
      }
      if (
        (N8N_TYPES.chatTrigger.test(n.type) && n.parameters.public === true) ||
        (N8N_TYPES.formTrigger.test(n.type) && noAuth)
      ) {
        if (N8N_TYPES.chatTrigger.test(n.type) && !noAuth) continue;
        out.push({
          title: `n8n ${N8N_TYPES.chatTrigger.test(n.type) ? "chat" : "form"} trigger "${n.name}" is public without authentication`,
          severity: powerful ? "HIGH" : "MEDIUM",
          confidence: "high",
          detail:
            "Public chat and form triggers expose the workflow (and any AI agent behind it) to arbitrary internet input — a direct prompt-injection entry point.",
          evidence: [nodeEvidence(n, "public: true, authentication: none", ["parameters"])],
        });
      }
    }
  }
  return out;
}

// NIV-017 ---------------------------------------------------------------------
const SIDE_EFFECT_TYPE_RE =
  /(executeCommand|ssh|toolCode|\.code$|httpRequest|toolHttpRequest|gmail|emailSend|microsoftOutlook|slack|telegram|discord|twilio|postgres|mySql|mongoDb|microsoftSql|supabase|airtable|hubspot|salesforce|pipedrive|stripe|github|gitlab|googleDrive|googleSheets|notion|jira|shopify|woocommerce|mcpClientTool|workflowTool|toolWorkflow)/i;
const WRITE_OP_RE =
  /^(delete|remove|send|reply|create|update|upsert|insert|execute|executeQuery|post|merge|move|archive|charge|refund|transfer)/i;

/** Does this node change something outside the workflow (send, write, call, execute)? */
function hasSideEffect(n: N8nNode, asTool: boolean): boolean {
  if (isApprovalNode(n) || !SIDE_EFFECT_TYPE_RE.test(n.type)) return false;
  const op = String(n.parameters.operation ?? n.parameters.method ?? "");
  const method = String(n.parameters.method ?? "").toUpperCase();
  if (WRITE_OP_RE.test(op) || ["POST", "PUT", "PATCH", "DELETE"].includes(method)) return true;
  if (/executeCommand|ssh|code|mcpClientTool|workflow/i.test(n.type)) return asTool;
  // Tools: an unset operation is the node's default, often a write. Main-flow nodes: only the
  // messaging nodes, whose default operation sends a message.
  if (op === "" && method === "")
    return (
      asTool ||
      /gmail|emailSend|slack|telegram|discord|twilio|microsoftOutlook|whatsApp/i.test(n.type)
    );
  return false;
}

export function n8nAgentSideEffects(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    const mainFlowApproval = activeNodes(wf).some((n) => isApprovalNode(n) && !isAgentTool(wf, n));
    for (const agent of agents(wf)) {
      for (const tool of agentTools(wf, agent)) {
        if (!hasSideEffect(tool, true)) continue;
        const op = String(tool.parameters.operation ?? tool.parameters.method ?? "");
        out.push({
          title: `AI agent "${agent.name}" can call "${tool.name}" (${tool.type.split(".").pop()}${op ? `: ${op}` : ""}) without a human approval step`,
          severity: "MEDIUM",
          confidence: "medium",
          method: "heuristic",
          detail: mainFlowApproval
            ? "The workflow has an approval step, but it does not gate this tool: the model calls agent tools directly, outside the workflow's routing. Wrap the tool in a human-in-the-loop tool node so every call waits for approval."
            : "The model decides when to call this tool. Without a human-in-the-loop step, injected instructions in the agent's input can trigger it.",
          evidence: [nodeEvidence(tool, `connected to "${agent.name}" as ai_tool`, ["type"])],
        });
      }
    }
  }
  return out;
}

// NIV-018 ---------------------------------------------------------------------
// The approval step exists on paper but does not stop the action: the answer is never checked,
// another route reaches the action without it, it can never run, or the model may skip it.
const DECISION_TYPE_RE = /\.(if|switch|filter|textClassifier|code|function|stopAndError)$/i;

export function n8nApprovalGaps(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    const nodes = activeNodes(wf);
    const byName = new Map(nodes.map((n) => [n.name, n]));
    // Free-text and form questions (a reference check, "pick an image") are not approvals.
    const approvals = nodes.filter(
      (n) =>
        isApprovalNode(n) && ["approval", "undefined"].includes(String(n.parameters.responseType)),
    );
    if (approvals.length === 0) continue;
    const asTool = (a: N8nNode) => (wf.connections[a.name]?.ai_tool ?? []).length > 0;
    // A human-in-the-loop tool node wraps other tools and enforces the approval: that's the safe pattern.
    const toolApprovals = approvals.filter(
      (a) => asTool(a) && !/Hitl|humanInTheLoop/i.test(a.type),
    );
    const flowApprovals = approvals.filter((a) => !asTool(a));
    const triggers = triggerNodes(wf).map((t) => t.name);

    // a) the model decides whether to ask
    for (const a of toolApprovals) {
      out.push({
        title: `Approval "${a.name}" is a tool the AI may skip`,
        severity: "MEDIUM",
        confidence: "medium",
        method: "heuristic",
        detail:
          "This Send-and-Wait approval is connected as an agent tool, so the model decides whether to call it. Other tools of the same agent run without it. Put the approval in front of each risky tool (a human-in-the-loop tool node) instead.",
        evidence: [nodeEvidence(a, "connected as ai_tool", ["type"])],
      });
    }
    if (flowApprovals.length === 0 || triggers.length === 0) continue;

    const all_ = reachableMain(wf, triggers);
    const blocked = new Set(flowApprovals.map((a) => a.name));
    // Only the flows the approval belongs to: a separate trigger (an error handler, a "contract
    // signed" notification) is a different process.
    const ownTriggers = triggers.filter((t) => {
      const r = reachableMain(wf, [t]);
      return flowApprovals.some((a) => r.has(a.name));
    });
    const withoutApproval = reachableMain(wf, ownTriggers, blocked);

    for (const a of flowApprovals) {
      // b) never runs
      if (!all_.has(a.name)) {
        out.push({
          title: `Approval "${a.name}" is never reached from a trigger`,
          severity: "MEDIUM",
          confidence: "medium",
          method: "heuristic",
          detail:
            "No trigger leads to this approval step, so it never runs. Anything it was meant to guard runs without it.",
          evidence: [nodeEvidence(a, "not reachable from any trigger", ["type"])],
        });
        continue;
      }
      // c) the answer is not checked: approve/decline, then straight into an action
      const p = a.parameters;
      const responseType = String(p.responseType ?? "approval");
      const approvalType =
        isRecord(p.approvalOptions) && isRecord(p.approvalOptions.values)
          ? p.approvalOptions.values.approvalType
          : undefined;
      if (responseType === "approval" && approvalType === "double") {
        const seen = new Set<string>();
        const stack = [...(wf.connections[a.name]?.main ?? [])];
        while (stack.length) {
          const x = stack.pop()!;
          const n = byName.get(x);
          if (!n || seen.has(x)) continue;
          seen.add(x);
          if (DECISION_TYPE_RE.test(n.type) || isApprovalNode(n)) continue;
          if (hasSideEffect(n, false)) {
            out.push({
              title: `Approval "${a.name}" is not checked before "${n.name}" runs`,
              severity: "HIGH",
              confidence: "medium",
              method: "heuristic",
              detail:
                "The approval offers Approve and Decline, but nothing checks the answer before this action: it runs after Decline too. Add an IF on the approval result (data.approved) and connect the action to its true branch only.",
              evidence: [
                nodeEvidence(n, `runs after "${a.name}" without a check on the answer`, ["type"]),
              ],
            });
            continue;
          }
          stack.push(...(wf.connections[x]?.main ?? []));
        }
      }
    }

    // d) another route reaches the action without the approval (steps that feed the approval excluded)
    const feedsApproval = new Set<string>();
    for (const n of nodes) {
      const r = reachableMain(wf, [n.name]);
      if (flowApprovals.some((a) => a.name !== n.name && r.has(a.name))) feedsApproval.add(n.name);
    }
    for (const n of nodes) {
      if (isApprovalNode(n) || isAgentTool(wf, n) || feedsApproval.has(n.name)) continue;
      if (!withoutApproval.has(n.name) || !hasSideEffect(n, false)) continue;
      out.push({
        title: `"${n.name}" can run without passing the workflow's approval step`,
        severity: "LOW",
        confidence: "low",
        method: "heuristic",
        detail: `This workflow asks for approval in ${flowApprovals.map((a) => `"${a.name}"`).join(", ")}, but a route from a trigger reaches this action without it. Check whether this action needs the same approval.`,
        evidence: [nodeEvidence(n, "reachable from a trigger without an approval step", ["type"])],
      });
    }
  }
  return out;
}

// NIV-011 (n8n) ---------------------------------------------------------------
// sessionKey: the conversation ID of n8n's chat-memory nodes, not a credential.
const N8N_AUTH_MODE_KEYS =
  /^(authentication|genericAuthType|nodeCredentialType|authType|authenticationMethod|sessionKey)$/;

export function n8nSecrets(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    for (const n of wf.nodes) {
      const seen = new Set<string>();
      // Name/value header & query pairs (HTTP Request node format)
      walkStrings(n.parameters, [...n.path, "parameters"], (value, path, key) => {
        if (value.startsWith("=") || value.includes("{{")) return; // n8n expression, not a literal
        // Login-mode selectors ("genericCredentialType", "httpHeaderAuth", …) name how a node
        // authenticates (the secret itself lives in n8n's credential store); see N8N_AUTH_MODE_KEYS.
        if (N8N_AUTH_MODE_KEYS.test(key)) return;
        const parent = path.slice(0, -1);
        let effectiveKey = key;
        if (key === "value") {
          const sibling = n.parameters && lookup(n, parent.slice(n.path.length + 1), "name");
          if (typeof sibling === "string") effectiveKey = sibling;
        }
        const c =
          classifySecret(effectiveKey, value) ??
          (/^(authorization|x-api-key|api-key|apikey|cookie)$/i.test(effectiveKey) &&
          !PLACEHOLDER_RE.test(value) &&
          !isPlaceholderSecret(value) &&
          value.length >= 8
            ? {
                severity: "HIGH" as const,
                confidence: "high" as const,
                method: "static" as const,
                reason: "literal credential header",
              }
            : undefined);
        if (!c) return;
        const id = path.join("/");
        if (seen.has(id)) return;
        seen.add(id);
        out.push({
          title: `Literal credential in n8n node "${n.name}" (${effectiveKey || "value"})`,
          severity: c.severity,
          confidence: c.confidence,
          method: c.method,
          detail: `Value not shown: ${c.reason}. Use an n8n credential instead of a hard-coded value; exported workflows are shared and committed.`,
          evidence: [
            evidenceAt(
              wf.doc,
              path,
              `${wf.name} › ${n.name} ${effectiveKey || "parameter"} = ${REDACTED}`,
            ),
          ],
        });
      });
    }
  }
  return out;
}

function lookup(n: N8nNode, rel: (string | number)[], key: string): unknown {
  let cur: unknown = n.parameters;
  for (const seg of rel) {
    if (Array.isArray(cur)) cur = cur[seg as number];
    else if (isRecord(cur)) cur = cur[seg as string];
    else return undefined;
  }
  return isRecord(cur) ? cur[key] : undefined;
}

// NIV-012 (n8n) ---------------------------------------------------------------
export function n8nTransport(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    for (const n of activeNodes(wf)) {
      if (N8N_TYPES.mcpClient.test(n.type) || N8N_TYPES.httpRequest.test(n.type)) {
        for (const key of ["endpointUrl", "sseEndpoint", "url"]) {
          const v = n.parameters[key];
          if (typeof v !== "string" || v.startsWith("=")) continue;
          try {
            const u = new URL(v);
            if (u.protocol === "http:" && !isLocalHost(u.hostname)) {
              out.push({
                title: `n8n node "${n.name}" calls ${N8N_TYPES.mcpClient.test(n.type) ? "an MCP server" : "a remote endpoint"} over unencrypted HTTP`,
                confidence: "high",
                evidence: [
                  nodeEvidence(n, `${key}: http://${u.host}${u.pathname}`, ["parameters", key]),
                ],
              });
            }
          } catch {
            /* not a URL */
          }
        }
      }
      const options = isRecord(n.parameters.options) ? n.parameters.options : {};
      if (options.allowUnauthorizedCerts === true || n.parameters.allowUnauthorizedCerts === true) {
        out.push({
          title: `n8n node "${n.name}" disables TLS certificate verification`,
          severity: "MEDIUM",
          confidence: "high",
          evidence: [nodeEvidence(n, "allowUnauthorizedCerts: true", ["parameters"])],
        });
      }
    }
  }
  return out;
}
