import { createInterface } from "node:readline/promises";
import { ToolError, UsageError } from "../kernel/errors";
import type { CommandSpec, OptionSpecs } from "../kernel/framework";
import { renderTable } from "../kernel/output";
import type { ServiceContext } from "./context";
import { findTriagePath } from "./poc";
import { draftIssues, listDrafts, postDrafts, type Approval, type DraftReport, type PocIssueDeps } from "./poc-issues";
import { readTriage } from "./poc-triage";

const TRIAGE_OPTION: OptionSpecs = {
  triage: { type: "string", description: "Triage file (default: the latest batch in the checkout)", valueName: "file" },
};

function deps(context: ServiceContext): PocIssueDeps {
  return { fetch, service: () => context.service() };
}

function interactive(context: ServiceContext): boolean {
  return Boolean(process.stdin.isTTY && process.stderr.isTTY && !context.json);
}

async function confirm(context: ServiceContext, question: string): Promise<boolean> {
  context.status.clear();
  const terminal = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return /^y(es)?$/i.test((await terminal.question(`${question} [y/N] `)).trim());
  } finally {
    terminal.close();
  }
}

function target(draft: { kind: string; issue: number | null; title: string | null }): string {
  return draft.kind === "comment" ? `comment on #${draft.issue}` : `new issue "${draft.title}"`;
}

function draftText(report: DraftReport): string {
  const lines: string[] = [];
  if (report.drafts.length > 0) {
    lines.push(
      renderTable(report.drafts, [
        { header: "finding", value: (draft) => draft.finding_key },
        { header: "post", value: (draft) => target(draft), maxWidth: 60 },
        { header: "status", value: (draft) => draft.status },
        { header: "sha256", value: (draft) => draft.sha256 },
        { header: "edited", value: (draft) => (draft.edited ? "yes" : "") },
      ]),
    );
    for (const draft of report.drafts.filter((entry) => entry.status === "too_large")) {
      lines.push(`${draft.finding_key} is too large for a GitHub comment: ${draft.too_large.map((entry) => `${entry.path} (${entry.characters} characters)`).join(", ")}`);
    }
  } else {
    lines.push("No draft.");
  }
  if (report.problems.length > 0) {
    lines.push("", "Blocked:");
    for (const problem of report.problems) {
      lines.push(`- ${problem.finding_key}${problem.directory ? ` (${problem.directory})` : ""}`, ...problem.problems.map((item) => `    ${item}`));
    }
  }
  if (report.results.length > 0) {
    lines.push("", "No post:", renderTable(report.results, [
      { header: "finding", value: (row) => row.finding_key },
      { header: "status", value: (row) => row.status },
      { header: "reason", value: (row) => row.reason, maxWidth: 80 },
    ]));
  }
  if (report.rating_changes.length > 0) {
    lines.push("", "Ratings that differ from the issue labels:", renderTable(report.rating_changes, [
      { header: "finding", value: (row) => row.finding_key },
      { header: "labels", value: (row) => `${row.labels.severity} (${row.labels.impact}, ${row.labels.likelihood})` },
      { header: "in force", value: (row) => `${row.in_force.severity} (${row.in_force.impact}, ${row.in_force.likelihood})` },
      { header: "source", value: (row) => row.rating_source },
    ]));
  }
  return lines.join("\n");
}

function parseApprovals(values: readonly string[]): Approval[] {
  return values.map((value) => {
    const match = /^([a-z0-9][a-z0-9-]{0,62})=([0-9a-f]{64})$/.exec(value.trim());
    if (!match) throw new UsageError(`--approve takes <finding key>=<sha256>, got "${value}"`);
    return { finding_key: match[1], sha256: match[2] };
  });
}

function edited(entry: { sha256: string; content: { manifest: { rendered_sha256: string } } }): string {
  return entry.sha256 !== entry.content.manifest.rendered_sha256 ? "  (edited after rendering)" : "";
}

export const pocIssueCommands: CommandSpec<ServiceContext>[] = [
  {
    path: ["poc", "issues", "draft"],
    summary: "Render comment and new-issue drafts for the confirmed PoCs of a batch",
    details: [
      "A PoC for an existing issue becomes one comment on it. A PoC for a scan finding becomes a new issue from the checkout's issue template with the write-up as its first comment, or a comment on the issue an attach overlap names.",
      "Only confirmed findings of finished jobs get a draft. Drafts go to drafts/<finding key>/ in the work directory. A draft file edited after drafting is kept and checked again while the draft keeps its target. A blocked finding's files stay for editing and cannot be posted.",
      "New issues use the triage file's issue template. It is chosen by itself only when exactly one template in the checkout has the Assets, Description, Recommendation and Resolution headings. Otherwise name it with --template <path>.",
    ].join("\n"),
    staffOnly: true,
    options: {
      ...TRIAGE_OPTION,
      template: { type: "string", description: "Issue template for new issues, a path under .github/ISSUE_TEMPLATE/ (recorded in the triage file)", valueName: "path" },
    },
    positionals: { max: 0 },
    async run(context, input) {
      const triagePath = findTriagePath(process.cwd(), input.string("triage"));
      const report = await context.busy("Rendering the issue drafts", () => draftIssues(triagePath, deps(context), { template: input.string("template") }));
      context.output(report, () => draftText(report));
      return report.problems.length > 0 ? 1 : 0;
    },
  },
  {
    path: ["poc", "issues", "post"],
    summary: "Post approved drafts to the review repository",
    details: [
      "Asks to approve the drafts, with comments on existing issues and new issues listed apart. --yes approves every ready draft as it is now. --approve <finding key>=<sha256> approves one draft at that hash.",
      "A draft whose files changed after approval is refused. Before each comment it reads the issue and skips a comment already there. Results go to issues-posted.json in the work directory.",
      "SECSTANT_REVIEW_GITHUB_TOKEN writes the issues and comments and never leaves this computer. Without it the command uses the gh login (gh auth token), and with neither it prints a pre-filled link that creates a fine-grained token. SECSTANT_GH_LOGIN=off stops it using gh.",
    ].join("\n"),
    staffOnly: true,
    options: {
      ...TRIAGE_OPTION,
      approve: { type: "string", multiple: true, description: "Approve one draft at its sha256 (repeatable)", valueName: "key=sha256" },
      yes: { type: "boolean", description: "Approve every ready draft without asking" },
    },
    positionals: { max: 0 },
    async run(context, input) {
      const triagePath = findTriagePath(process.cwd(), input.string("triage"));
      let approvals = parseApprovals(input.rawList("approve"));
      if (approvals.length === 0) {
        const drafts = listDrafts(triagePath).filter((entry) => entry.content.manifest.too_large.length === 0 && entry.content.manifest.problems.length === 0);
        if (drafts.length === 0) throw new ToolError("no_drafts", "no draft to post, run: secstant poc issues draft");
        const comments = drafts.filter((entry) => entry.content.manifest.kind === "comment");
        const issues = drafts.filter((entry) => entry.content.manifest.kind === "new_issue");
        if (!input.flag("yes")) {
          if (!interactive(context)) throw new ToolError("confirmation_required", "run in a terminal to approve the drafts, or pass --yes or --approve <finding key>=<sha256>");
          context.print(
            [
              ...(comments.length > 0 ? [`Comments on existing issues (${comments.length}):`, ...comments.map((entry) => `  ${entry.content.manifest.finding_key}  #${entry.content.manifest.issue}  ${entry.sha256}  ${entry.directory}${edited(entry)}`)] : []),
              ...(issues.length > 0 ? [`New issues (${issues.length}):`, ...issues.map((entry) => `  ${entry.content.manifest.finding_key}  "${entry.content.manifest.title}"  [${(entry.content.manifest.labels ?? []).join(", ")}]  ${entry.sha256}  ${entry.directory}${edited(entry)}`)] : []),
            ].join("\n"),
          );
          if (!(await confirm(context, `Post these ${drafts.length} drafts to ${readTriage(triagePath).review_repo.repository}?`))) {
            context.output({ triage_path: triagePath, posted: false }, () => "Nothing was posted.");
            return 1;
          }
        }
        approvals = drafts.map((entry) => ({ finding_key: entry.content.manifest.finding_key, sha256: entry.sha256 }));
      }
      const report = await context.busy("Posting the approved drafts", () => postDrafts(triagePath, approvals, { fetch, service: () => context.service() }));
      context.output(report, () =>
        [
          renderTable(report.outcomes, [
            { header: "finding", value: (row) => row.finding_key },
            { header: "status", value: (row) => row.status },
            { header: "issue", value: (row) => row.issue_url ?? (row.issue ? `#${row.issue}` : null), maxWidth: 70 },
            { header: "sent", value: (row) => row.sent },
            { header: "note", value: (row) => row.skipped.join(", "), maxWidth: 60 },
          ]),
          `Recorded in ${report.posted_path}`,
        ].join("\n"),
      );
    },
  },
];
