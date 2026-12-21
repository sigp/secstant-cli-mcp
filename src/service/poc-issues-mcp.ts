import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { isAbsolute } from "node:path";
import { z } from "zod";
import { ToolError } from "../kernel/errors";
import { askUser, canAskUser } from "../kernel/mcp";
import { printable } from "../kernel/output";
import { quoted } from "./mcp-install";
import { refuseTracked } from "./poc";
import { draftIssues, listDrafts, postDrafts, type Approval } from "./poc-issues";
import { readTriage } from "./poc-triage";
import type { ServiceSession } from "./mcp";

function triagePathOf(value: string): string {
  if (!isAbsolute(value)) throw new ToolError("invalid_argument", "triage_path must be an absolute path, the one secstant_poc_context returned");
  refuseTracked(value);
  return value;
}

export function approvalQuestion(triagePath: string, approvals: readonly Approval[]): string {
  const drafts = new Map(listDrafts(triagePath).map((entry) => [entry.content.manifest.finding_key, entry]));
  const line = (approval: Approval) => {
    const draft = drafts.get(approval.finding_key);
    if (!draft) return `  ${approval.finding_key}: no draft`;
    const manifest = draft.content.manifest;
    const edited = draft.sha256 !== manifest.rendered_sha256 ? ", edited after rendering" : "";
    return manifest.kind === "comment"
      ? `  ${approval.finding_key}: comment on #${manifest.issue}, sha256 ${approval.sha256.slice(0, 12)}${edited}`
      : `  ${approval.finding_key}: new issue "${manifest.title}" [${(manifest.labels ?? []).join(", ")}], sha256 ${approval.sha256.slice(0, 12)}${edited}`;
  };
  const comments = approvals.filter((approval) => drafts.get(approval.finding_key)?.content.manifest.kind !== "new_issue");
  const issues = approvals.filter((approval) => drafts.get(approval.finding_key)?.content.manifest.kind === "new_issue");
  const repository = readTriage(triagePath).review_repo.repository;
  return printable(
    [
      `Post ${approvals.length} draft${approvals.length === 1 ? "" : "s"} to ${repository}?`,
      ...(comments.length > 0 ? [`Comments on existing issues (${comments.length}):`, ...comments.map(line)] : []),
      ...(issues.length > 0 ? [`New issues (${issues.length}):`, ...issues.map(line)] : []),
    ].join("\n"),
  );
}

export function registerPocIssueTools(server: McpServer, session: ServiceSession, fetchFn: typeof fetch = globalThis.fetch): void {
  session.staffGate.add(server.registerTool(
    "secstant_poc_issue_drafts",
    {
      title: "Render PoC issue drafts",
      description:
        "Render the drafts that post the confirmed PoCs of a batch to the review repository, without posting. A PoC for an existing issue becomes one comment on it. A PoC for a scan finding becomes a new issue from the checkout's issue template with its issue_labels and the write-up as its first comment, or one comment on the issue an attach overlap names. Runs the format checks and returns each draft with its files, status and sha256. Blocked findings come back in problems with the reason, findings with no draft in results, and ratings that differ from the labels in rating_changes. A draft file the user edited is kept and checked again.",
      inputSchema: {
        triage_path: z.string().min(1).describe("Absolute path of the batch's triage.json"),
        template: z.string().optional().describe("Path under .github/ISSUE_TEMPLATE/ of the issue template the user chose for new issues. Needed when the result asks for it"),
      },
    },
    (args) =>
      session.run(async (context) => {
        const report = await draftIssues(triagePathOf(args.triage_path), { fetch: fetchFn, service: () => context.service() }, { template: args.template });
        const ready = report.drafts.filter((draft) => draft.status === "ready");
        return {
          ...report,
          next: [
            ready.length > 0
              ? "Show the user every ready draft, with comments on existing issues and new issues listed apart, and give the path of each draft file. Ask which drafts to post, and never decide for them. The user may edit a draft file first, then call this tool again for its new sha256."
              : "No draft is ready to post. Tell the user.",
            report.problems.some((problem) => problem.problems.some((item) => item.startsWith("no issue template is chosen")))
              ? "No issue template is chosen for new issues. Show the user the templates the problem names, ask which one to use, and call this tool again with template set to its path. Never choose for the user."
              : "",
            report.problems.length > 0 ? "Tell the user each blocked finding and its problems. Fix only what the user agrees to, in the triage file or in the draft file, then call this tool again." : "",
            "Tell the user each result with no post and its reason, and each rating that differs from the issue labels.",
            ready.length > 0 ? "After the user approved, call secstant_poc_issues_post with the finding_key and sha256 of each approved draft." : "",
          ]
            .filter(Boolean)
            .join(" "),
        };
      }),
  ));

  session.staffGate.add(server.registerTool(
    "secstant_poc_issues_post",
    {
      title: "Post approved PoC issue drafts",
      description:
        "Post drafts the user approved to the review repository with SECSTANT_REVIEW_GITHUB_TOKEN, or else the user's gh login, which never leaves this computer. When neither exists the error holds a pre-filled GitHub link that creates a fine-grained token with Issues set to read and write. Hand the user that link or tell them to run gh auth login, and never ask them to paste a token into the conversation. Each approval names a draft by finding_key and the sha256 secstant_poc_issue_drafts returned. A draft whose files changed since then is refused and nothing is posted. The tool asks the user to confirm in a dialog first. A client without dialogs gets the command the user runs in a terminal to post, and nothing is posted. Before each comment it reads the issue and skips a comment already there. Results go to issues-posted.json in the work directory.",
      inputSchema: {
        triage_path: z.string().min(1).describe("Absolute path of the batch's triage.json"),
        approved: z
          .array(z.object({ finding_key: z.string().min(1), sha256: z.string().regex(/^[0-9a-f]{64}$/) }))
          .min(1)
          .describe("The drafts the user approved, each with the sha256 shown to them"),
      },
      annotations: { openWorldHint: true },
    },
    (args, extra) =>
      session.run(async (context) => {
        const triagePath = triagePathOf(args.triage_path);
        const command = `secstant poc issues post --triage ${quoted(triagePath)}`;
        const inTerminal = (reason: string) => ({
          posted: false,
          reason: `${reason} Nothing was posted.`,
          command,
          next: `This client cannot ask the user to approve the drafts, so the user posts them from a terminal. Give the user this command to run themselves: ${command}. It lists the drafts and asks the user to approve them. Do not run it for them.`,
        });
        if (!(session.dialogsWork && canAskUser(server))) return inTerminal("This client cannot show the approval dialog.");
        {
          const answer = await askUser(server, approvalQuestion(triagePath, args.approved), { signal: extra.signal, requestId: extra.requestId, timeoutMs: session.answerMs });
          if (answer === "unavailable") {
            session.dialogsWork = false;
            return inTerminal("This client could not show the approval dialog.");
          }
          if (answer !== "accepted") {
            return {
              posted: false,
              reason: answer === "declined" ? "The user did not approve the drafts. Nothing was posted." : "The confirmation was not answered. Nothing was posted.",
              next: "Tell the user that nothing was posted, and end your turn. Call this tool again only if the user asks for it.",
            };
          }
        }
        extra.signal.throwIfAborted();
        const report = await postDrafts(triagePath, args.approved, { fetch: fetchFn, service: () => context.service() });
        return {
          posted: true,
          ...report,
          next: "Give the user a summary from these outcomes, issues-posted.json, and the not_confirmed and rating_changes of secstant_poc_get: each issue or comment posted with its link, each draft skipped because it was already on the issue, each result with no post and its reason, and each rating that differs from the issue labels.",
        };
      }),
  ));
}
