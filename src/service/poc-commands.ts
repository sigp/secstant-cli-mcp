import { dirname, resolve } from "node:path";
import { checkedToken } from "./github-token";
import { createInterface } from "node:readline/promises";
import { ToolError, UsageError, errorText } from "../kernel/errors";
import type { CommandInput, CommandSpec, OptionSpecs } from "../kernel/framework";
import { SecstantApiError, SecstantConnectionError, delay } from "../kernel/http";
import { formatDuration, formatTimestamp, renderKeyValues, renderTable } from "../kernel/output";
import { WAIT_OUTAGE_LIMIT_MS } from "./jobs";
import { POC_JOB_STATUSES_DONE, withTargetAccessHint, type PocJob, type ServiceClient } from "./api";
import { serviceUrlFor, type ServiceContext } from "./context";
import { accessFlagsOf, pocAccess, readSignIn, writeAccessFlags } from "./credentials";
import {
  confirmMajorityDefaults,
  coveredFindings,
  disagreeingFindings,
  majorityFindings,
  allStarted,
  pinCommits,
  refreshExisting,
  lockBatch,
  resolveDisagreement,
  type DisagreementChoice,
  fetchJobFiles,
  findTriagePath,
  findWorkDirOfJob,
  gather,
  includeCovered as includeCoveredFindings,
  minimumSeverity,
  notReadyCode,
  planJobs,
  seedFindings,
  selectedFindings,
  submitJobs,
  triageProblems,
  writeContext,
  abandonPending,
  pendingRequestNotes,
  removePending,
  type Candidate,
  type Gathered,
  type PocDeps,
} from "./poc";
import { readTriage, writeTriage, type TriageFile } from "./poc-triage";

const SHOW_POLL_MS = 15_000;

export async function refreshAccessFlags(context: ServiceContext): Promise<boolean> {
  const service = await context.service();
  const signedIn = readSignIn(service.baseUrl);
  if (!signedIn) return false;
  const flags = accessFlagsOf(await service.me()) ?? { staff: false };
  await writeAccessFlags(service.baseUrl, signedIn, flags);
  return flags.poc ?? flags.staff;
}

export function pocFlag(argv: readonly string[]): boolean {
  const index = argv.findIndex((token) => token === "--service" || token.startsWith("--service="));
  const option = index < 0 ? undefined : argv[index].includes("=") ? argv[index].slice("--service=".length) : argv[index + 1];
  return pocAccess(readSignIn(serviceUrlFor(option)));
}

function deps(context: ServiceContext): PocDeps {
  return { fetch, service: () => context.service() };
}

async function abandonRequest(context: ServiceContext, triagePath: string, codebase: string, yes: boolean): Promise<void> {
  const entry = abandonPending(triagePath, codebase);
  const check = `check secstant poc list --repository ${entry.repository} for a job of ${codebase} that may already exist under the idempotency key ${entry.idempotency_key}`;
  if (yes) context.info(`Removing the pending request of ${codebase}. First ${check}, and cancel it there if it exists.`);
  else if (!interactive(context)) throw new ToolError("confirmation_required", `nothing was removed: ${check}, then run poc start --abandon ${codebase} in a terminal or pass --yes`);
  else if (!/^y(?:es)?$/i.test(await ask(context, `Before you remove the pending request of ${codebase}, ${check}. Remove it? [y/N] `))) {
    throw new ToolError("cancelled", `the pending request of ${codebase} stays`);
  }
  removePending(triagePath, codebase, entry.idempotency_key);
  context.output({ triage_path: triagePath, abandoned: codebase, idempotency_key: entry.idempotency_key }, () => `Removed the pending request of ${codebase}. poc start sends a new request for it under a new idempotency key.`);
}

async function startBatch(context: ServiceContext, input: CommandInput, triagePath: string): Promise<void> {
  const includeCovered = input.flag("include-covered");
  pinCommits(triagePath, commitOptions(input));
  const load = () => context.busy("Checking the triage file", () => gather(triagePath, deps(context), { includeCovered }));
  let gathered = await load();
  const refreshed = refreshExisting(gathered);
  for (const note of refreshed.notes) context.info(note);
  if (refreshed.changed.length > 0) {
    writeTriage(triagePath, gathered.triage);
    gathered = await load();
  }
  if (allStarted(gathered)) {
    throw new ToolError("batch_started", `the batch has started its jobs: ${gathered.triage.jobs.map((job) => `${job.codebase} ${job.poc_job_id}`).join(", ")}`);
  }
  const minSeverity = minimumSeverity(input.string("min-severity"), gathered.triage);
  if (input.flag("include-covered") && includeCoveredFindings(gathered, minSeverity).length > 0) {
    writeTriage(triagePath, gathered.triage);
    gathered = await load();
  }
  if (await settleDecisions(gathered, { yes: input.flag("yes"), ask: interactive(context) ? (question) => ask(context, question) : null, print: (text) => context.print(text) })) {
    writeTriage(triagePath, gathered.triage);
    gathered = await load();
  }
  if (unconfirmedInputs(gathered.triage) && interactive(context)) {
    await confirmInputs(context, triagePath, gathered.triage);
    writeTriage(triagePath, gathered.triage);
    gathered = await load();
  }
  let problems = triageProblems(gathered, { minSeverity });
  if (problems.blocking.length > 0) {
    const terminal = unconfirmedInputs(gathered.triage) ? "\nRun poc start in a terminal to confirm the review repository, the codebases and the threat model." : "";
    throw new ToolError(notReadyCode(problems.blocking), `the triage file is not ready, nothing was started:\n- ${problems.blocking.join("\n- ")}${terminal}`, null, { problems: problems.blocking });
  }
  if (input.flag("yes")) {
    gathered.triage.selection = { regenerate_existing_confirmed_by_user: true, list_confirmed_by_user: true };
  } else if (interactive(context)) {
    await selectionDialog(context, gathered, triagePath);
  } else {
    throw new ToolError("confirmation_required", "nothing was started, start asks the user to confirm the list: run it in a terminal or pass --yes to confirm the current selection");
  }
  writeTriage(triagePath, gathered.triage);
  gathered = await load();
  problems = triageProblems(gathered, { minSeverity });
  const remaining = [...problems.blocking, ...problems.selection];
  if (remaining.length > 0) throw new ToolError(notReadyCode(remaining), `nothing was started:\n- ${remaining.join("\n- ")}`, null, { problems: remaining });
  const planned = await context.busy("Checking access to the targets", () => planJobs(triagePath, gathered, { minSeverity, targetToken: targetToken(input), fetch }));
  if (planned.length === 0) throw new ToolError("nothing_selected", "no finding is selected, nothing was started");
  const service = await context.service();
  const results = await context.busy("Submitting the PoC jobs", () => submitJobs(triagePath, planned, service));
  context.output({ triage_path: triagePath, jobs: results, selection_changes: refreshed.notes }, () =>
    [
      renderTable(results, [
        { header: "codebase", value: (row) => row.codebase },
        { header: "poc job", value: (row) => row.poc_job_id },
        { header: "findings", value: (row) => row.finding_count },
        { header: "instances", value: (row) => row.instances },
        { header: "note", value: (row) => (!row.submitted ? "started earlier" : row.replayed ? "already existed" : row.resent ? "sent again" : "") },
      ]),
      "",
      ...results.map((row) => `Follow it with: secstant poc show ${row.poc_job_id} --wait`),
    ].join("\n"),
  );
}

export const terminal = {
  interactive(context: ServiceContext): boolean {
    return Boolean(process.stdin.isTTY && process.stderr.isTTY && !context.json);
  },
  async ask(context: ServiceContext, question: string): Promise<string> {
    context.status.clear();
    const prompt = createInterface({ input: process.stdin, output: process.stderr });
    try {
      return (await prompt.question(question)).trim();
    } finally {
      prompt.close();
    }
  },
};

function interactive(context: ServiceContext): boolean {
  return terminal.interactive(context);
}

function ask(context: ServiceContext, question: string): Promise<string> {
  return terminal.ask(context, question);
}

async function confirm(context: ServiceContext, question: string): Promise<boolean> {
  return /^y(es)?$/i.test(await ask(context, `${question} [y/N] `));
}

function targetToken(input: CommandInput): string | null {
  const flag = input.string("token");
  if (flag !== undefined) return checkedToken(flag, "--token") ?? null;
  return checkedToken(process.env.SECSTANT_GITHUB_TOKEN, "SECSTANT_GITHUB_TOKEN") ?? null;
}

function candidateRows(candidates: readonly Candidate[], gathered: Gathered) {
  const recorded = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
  return candidates.map((candidate) => {
    const finding = recorded.get(candidate.finding_key);
    return {
      ...candidate,
      selected: finding ? finding.selected : !candidate.excluded && candidate.existing_poc.length === 0,
      triaged: finding !== undefined && finding.validity !== null,
    };
  });
}

function summaryLine(rows: ReturnType<typeof candidateRows>): string {
  const excluded = rows.filter((row) => row.excluded).length;
  const questions = rows.filter((row) => !row.excluded && (row.mapping_questions.length > 0 || row.quotes_match_commit === false)).length;
  return `${rows.length} candidate${rows.length === 1 ? "" : "s"}, ${excluded} skipped for an existing PoC, ${questions} with an open question`;
}

const COMMIT_OPTION: OptionSpecs = {
  commit: { type: "string", multiple: true, description: "Commit a codebase runs on, as <codebase-key>=<sha> (repeatable, default: the submodule commit recorded at HEAD)", valueName: "key=sha" },
};

function commitOptions(input: CommandInput): Record<string, string> {
  const commits: Record<string, string> = {};
  for (const value of input.rawList("commit")) {
    const match = /^([^=\s]+)=([0-9a-f]{40})$/.exec(value.trim());
    if (!match) throw new UsageError(`--commit takes <codebase-key>=<40-character sha>, got "${value}"`);
    if (match[1] in commits) throw new UsageError(`--commit names ${match[1]} twice`);
    commits[match[1]] = match[2];
  }
  return commits;
}

export async function settleDecisions(
  gathered: Gathered,
  options: { yes: boolean; ask: ((question: string) => Promise<string>) | null; print: (text: string) => void },
): Promise<boolean> {
  const nothing = "nothing was started";
  let changed = false;
  const majority = majorityFindings(gathered);
  if (majority.length > 0 && (options.yes || options.ask)) {
    let accepted = options.yes;
    if (!accepted) {
      options.print(["These findings name two codebases and default to the one most of their Assets paths name:", ...majority.map((finding) => `  ${finding.finding_key}  ${finding.codebase}`)].join("\n"));
      accepted = /^y(es)?$/i.test(await options.ask!("Use these default codebases? [y/N] "));
    }
    if (!accepted) {
      throw new ToolError("codebase_defaults_declined", `${nothing}, set codebase and codebase_source user in the triage file for each finding to move: ${majority.map((finding) => finding.finding_key).join(", ")}`);
    }
    confirmMajorityDefaults(majority);
    changed = true;
  }
  const disagreeing = disagreeingFindings(gathered);
  if (disagreeing.length === 0) return changed;
  if (!options.ask) {
    throw new ToolError(
      "label_disagreement",
      `${nothing}, the triage differs from the labels for ${disagreeing.map((finding) => finding.finding_key).join(", ")}, run poc start in a terminal to choose for each, or set rating_source user in the triage file with the rating the user chose`,
      null,
      { findings: disagreeing.map((finding) => finding.finding_key) },
    );
  }
  for (const finding of disagreeing) {
    const labels = finding.label_rating!;
    options.print(
      `${finding.finding_key}: the labels rate it ${labels.severity} (impact ${labels.impact}, likelihood ${labels.likelihood}), the triage finds it ${finding.validity} and rates it ${finding.severity} (impact ${finding.impact}, likelihood ${finding.likelihood}). ${finding.rationale ?? ""}`,
    );
    const answer = (await options.ask(`Keep the labels, take the triage rating or drop the finding? [l/t/d] `)).toLowerCase();
    const choice: DisagreementChoice | null = /^l/.test(answer) ? "labels" : /^t/.test(answer) ? "triage" : /^d/.test(answer) ? "drop" : null;
    if (!choice) throw new UsageError(`answer l, t or d for ${finding.finding_key}, got "${answer}"`);
    resolveDisagreement(finding, choice);
  }
  return true;
}

const TRIAGE_OPTION: OptionSpecs = {
  triage: { type: "string", description: "Triage file (default: the latest batch in the checkout)", valueName: "file" },
};

const REASON_WIDTH = 60;

function findingReason(finding: PocJob["findings"][number]): string | null | undefined {
  return finding.error ? `${finding.error.code}: ${finding.error.message}` : finding.verdict_reason;
}

function reasonCell(reason: string | null | undefined): string {
  return reason === null || reason === undefined ? "-" : String(reason).replace(/\s+/g, " ");
}

function jobText(job: PocJob): string {
  const counts = Object.entries(job.counts)
    .filter(([, count]) => count > 0)
    .map(([status, count]) => `${count} ${status}`)
    .join(", ");
  const cut = job.findings.flatMap((finding) => {
    const reason = reasonCell(findingReason(finding));
    return Bun.stringWidth(reason) > REASON_WIDTH ? [`${finding.finding_key}: ${reason}`] : [];
  });
  return [
    renderKeyValues([
      ["poc job", job.id],
      ["status", job.status],
      ["target", `${job.target.repository} @ ${job.target.commit_sha.slice(0, 12)}`],
      ["created", `${formatTimestamp(job.created_date)} by ${job.created_by.user_id}`],
      ["model", job.model ? `${job.model.provider} ${job.model.model} (${job.model.harness})` : null],
      ["findings", `${job.findings.length}${counts ? `: ${counts}` : ""}`],
      ["cost", typeof job.cost_usd === "number" ? `$${job.cost_usd.toFixed(2)}` : null],
      ["error", job.error ? `${withTargetAccessHint(job.error, job.target.repository).message} (${job.error.code})` : null],
    ]),
    "",
    renderTable(job.findings, [
      { header: "finding", value: (finding) => finding.finding_key },
      { header: "status", value: (finding) => finding.status },
      { header: "severity", value: (finding) => finding.severity },
      { header: "title", value: (finding) => finding.title, maxWidth: 60 },
      { header: "reason", value: (finding) => findingReason(finding), maxWidth: REASON_WIDTH },
    ]),
    ...(cut.length > 0 ? ["", ...cut] : []),
  ].join("\n");
}

function transient(error: unknown): boolean {
  return error instanceof SecstantConnectionError || (error instanceof SecstantApiError && error.status >= 500);
}

async function settledJob(context: ServiceContext, service: ServiceClient, id: string, wait: boolean): Promise<PocJob> {
  let job = await service.getPocJob(id);
  let failingSince: number | null = null;
  while (wait && !POC_JOB_STATUSES_DONE.has(job.status)) {
    context.status.busy(`poc job ${id}: ${job.status}`);
    await delay(SHOW_POLL_MS);
    try {
      job = await service.getPocJob(id);
      failingSince = null;
    } catch (error) {
      failingSince ??= Date.now();
      if (!transient(error) || Date.now() - failingSince > WAIT_OUTAGE_LIMIT_MS) throw error;
      context.warn(`reading poc job ${id} failed (${errorText(error)}), the job keeps running, retrying for up to ${formatDuration(WAIT_OUTAGE_LIMIT_MS)}`);
    }
  }
  return job;
}

export const pocCommands: CommandSpec<ServiceContext>[] = [
  {
    path: ["poc", "context"],
    summary: "Read a review checkout and write the work directory of a PoC batch",
    details: [
      "Run it in a local checkout of the review repository. Each submodule is a candidate codebase, and the ones named by Assets paths of open issues are chosen by default.",
      "Copies docs/trust-boundaries.md, docs/impact.md and docs/testing-configuration.md at HEAD into the work directory as the threat model.",
      "Asks to confirm the review repository, the codebases and the threat model. --yes confirms all three.",
      "SECSTANT_REVIEW_GITHUB_TOKEN reads the review repository's issues and never leaves this computer. Without it the command uses the gh login (gh auth token), and with neither it prints a pre-filled link that creates a fine-grained token. SECSTANT_GH_LOGIN=off stops it using gh.",
    ].join("\n"),
    pocOnly: true,
    options: {
      checkout: { type: "string", description: "Review checkout (default: the current directory)", valueName: "path" },
      codebase: { type: "string", multiple: true, description: "Codebase key to use (repeatable, default: the submodules named by Assets paths)", valueName: "key" },
      scan: { type: "string", description: "Add the findings of a completed scan as input", valueName: "scan-id" },
      "testing-configuration": { type: "string", description: "Testing configuration to use when docs/testing-configuration.md is missing", valueName: "file" },
      "with-scan-guidance": { type: "boolean", description: "Add the scan's guidance to the threat model as scan-guidance.md" },
      dir: { type: "string", description: "Work directory (default: secstant-poc/<batch> in the checkout)", valueName: "path" },
      ...COMMIT_OPTION,
      yes: { type: "boolean", description: "Confirm the review repository, the codebases and the threat model" },
    },
    positionals: { max: 0 },
    async run(context, input) {
      const yes = input.flag("yes");
      const ask = interactive(context) && !yes;
      const report = await context.busy("Reading the checkout and its open issues", () =>
        writeContext(
          {
            checkout: input.string("checkout") ?? process.cwd(),
            codebases: input.list("codebase"),
            scanId: input.string("scan"),
            testingConfiguration: input.string("testing-configuration"),
            withScanGuidance: input.flag("with-scan-guidance"),
            dir: input.string("dir"),
            commits: commitOptions(input),
            confirm: { reviewRepo: yes, codebases: yes, threatModel: yes },
          },
          deps(context),
        ),
      );
      const lines = contextLines(report);
      if (ask) {
        context.print(lines.join("\n"));
        const triage = readTriage(report.triage_path);
        triage.review_repo.confirmed_by_user = await confirm(context, `Use ${report.review_repo.repository} at ${report.review_repo.ref} (${report.review_repo.commit_sha.slice(0, 12)})?`);
        const codebasesConfirmed = await confirm(context, `Use the codebases ${report.selected_codebases.join(", ")} at the commits shown?`);
        for (const codebase of triage.codebases) codebase.confirmed_by_user = codebasesConfirmed;
        triage.threat_model.confirmed_by_user = await confirm(context, `Are ${report.documents.map((document) => `${document.name} (${document.source})`).join(", ")} the threat model?`);
        writeTriage(report.triage_path, triage);
        report.confirmed = {
          review_repo: triage.review_repo.confirmed_by_user,
          codebases: codebasesConfirmed,
          threat_model: triage.threat_model.confirmed_by_user,
        };
        context.output(report, () => `Wrote ${report.triage_path}`);
        return;
      }
      context.output(report, () => lines.join("\n"));
    },
  },
  {
    path: ["poc", "findings"],
    summary: "List the candidate findings of a PoC batch and add new ones to its triage file",
    details: [
      "Candidates are the open issues of the review repository that pass the filters, and the findings of the batch's scan.",
      "An issue with a pocs/<number>-* directory or an earlier PoC comment is skipped unless --include-covered is given.",
      "--issues and --label change the batch's issue filter. --json prints the full text of each candidate.",
    ].join("\n"),
    pocOnly: true,
    options: {
      ...TRIAGE_OPTION,
      issues: { type: "string", multiple: true, description: "Only these issue numbers (repeatable or comma-separated)", valueName: "n" },
      label: { type: "string", multiple: true, description: "Only issues with this label (repeatable)", valueName: "name" },
      "include-covered": { type: "boolean", description: "Include issues that already have a PoC" },
    },
    positionals: { max: 0 },
    async run(context, input) {
      const triagePath = findTriagePath(process.cwd(), input.string("triage"));
      const pending: string[] = [];
      if (input.has("issues") || input.has("label")) {
        const triage = readTriage(triagePath);
        pending.push(...pendingRequestNotes(triage));
        const numbers = input.list("issues").map((value) => {
          if (!/^\d+$/.test(value)) throw new UsageError(`--issues takes issue numbers, got "${value}"`);
          return Number(value);
        });
        triage.inputs.issues = { state: "open", numbers: numbers.length > 0 ? numbers : null, labels: input.rawList("label") };
        writeTriage(triagePath, triage);
      }
      const includeCovered = input.flag("include-covered");
      const load = () => context.busy("Reading the candidates", () => gather(triagePath, deps(context), { includeCovered }));
      let gathered = await load();
      const refreshed = refreshExisting(gathered);
      const changes = [...refreshed.notes];
      const added = seedFindings(gathered, changes);
      for (const note of [...pending, ...changes]) context.info(note);
      if (added > 0 || refreshed.changed.length > 0) writeTriage(triagePath, gathered.triage);
      if (refreshed.changed.length > 0) gathered = await load();
      const rows = candidateRows(gathered.candidates, gathered);
      context.output({ triage_path: triagePath, added_to_triage: added, selection_changes: changes, pending_requests: pending, candidates: rows }, () =>
        [
          `${summaryLine(rows)}. ${added} added to ${triagePath}.`,
          renderTable(rows, [
            { header: "key", value: (row) => row.finding_key },
            { header: "codebase", value: (row) => row.codebase ? `${row.codebase} (${row.codebase_source})` : "?" },
            { header: "existing poc", value: (row) => row.existing_poc.map((entry) => entry.path ?? entry.kind).join(", ") },
            { header: "selected", value: (row) => (row.selected ? "yes" : "no") },
            { header: "triaged", value: (row) => (row.triaged ? "yes" : "no") },
            { header: "question", value: (row) => [...row.mapping_questions.map((question) => question.code), ...(row.quotes_match_commit === false ? ["quotes"] : [])].join(", ") },
            { header: "title", value: (row) => row.title, maxWidth: 60 },
          ]),
        ].join("\n"),
      );
    },
  },
  {
    path: ["poc", "triage", "check"],
    summary: "Check a triage file against the checkout, the issues and the scan",
    usage: "<triage.json>",
    details: "Lists every problem `poc start` would refuse on. Exit code: 0 when there is none, 1 otherwise.",
    pocOnly: true,
    options: {
      "min-severity": { type: "string", description: "Lowest severity to start (default: the triage file's min_severity)", valueName: "level" },
      "include-covered": { type: "boolean", description: "Treat issues that already have a PoC as candidates" },
    },
    positionals: { min: 1, max: 1 },
    async run(context, input) {
      const triagePath = resolve(input.positional(0, "triage file"));
      const includeCovered = input.flag("include-covered");
      const gathered = await context.busy("Checking the triage file", () => gather(triagePath, deps(context), { includeCovered }));
      const refreshed = refreshExisting(gathered);
      const minSeverity = minimumSeverity(input.string("min-severity"), gathered.triage);
      const problems = triageProblems(gathered, { minSeverity });
      const all = [...problems.blocking, ...problems.selection];
      const selected = selectedFindings(gathered);
      const changes = refreshed.changed.length > 0 ? [`existing_poc changed for ${refreshed.changed.join(", ")}, poc findings or poc start records it`] : [];
      context.output({ triage_path: triagePath, ok: all.length === 0, problems: all, selection_changes: refreshed.notes, changes, selected: selected.map(({ finding }) => finding.finding_key) }, () =>
        [
          ...changes,
          ...refreshed.notes,
          all.length === 0 ? `No problems. ${selected.length} finding${selected.length === 1 ? "" : "s"} selected.` : [`${all.length} problem${all.length === 1 ? "" : "s"}:`, ...all.map((problem) => `- ${problem}`)].join("\n"),
        ].join("\n"),
      );
      return all.length === 0 ? 0 : 1;
    },
  },
  {
    path: ["poc", "start"],
    summary: "Start PoC jobs for the selected findings of a triage file, one job per codebase",
    details: [
      "Refuses while a candidate is not triaged, a question is open, an overlap is undecided or a selected finding has no reference in its codebase.",
      "Takes Rust, Go, TypeScript, Python and Solidity findings. In-target .rs or .go files decide the language first. Otherwise test references are dropped when the finding has product code in TypeScript, Python or Solidity; the remaining references with a snippet decide when they name one new language, then all remaining references; a finding naming none of the five or more than one new language is refused with poc_language_unclear.",
      "Asks which issues with an existing PoC to regenerate, then confirms the full list. --yes confirms both with the current selection. Without a terminal it starts only with --yes.",
      "--include-covered selects every issue with an existing PoC rated at or above the minimum severity for regeneration.",
      "In a terminal it asks for one confirmation of the default codebases chosen by the majority of Assets paths, and per issue whose triage differs from its labels whether to keep the labels, take the triage rating or drop it. --yes accepts the default codebases and resolves no label difference.",
      "SECSTANT_GITHUB_TOKEN or --token goes to the service for a private target and is never taken from gh. SECSTANT_REVIEW_GITHUB_TOKEN, or else the gh login, never leaves this computer.",
      "Running it again after an interruption resends the same requests and starts no second job.",
      "--abandon <codebase> removes a pending request that keeps failing, after it asks, or at once with --yes. It never removes an entry with a PoC job ID.",
    ].join("\n"),
    pocOnly: true,
    options: {
      ...TRIAGE_OPTION,
      "min-severity": { type: "string", description: "Lowest severity to start (default: the triage file's min_severity)", valueName: "level" },
      "include-covered": { type: "boolean", description: "Regenerate every issue with an existing PoC rated at or above the minimum severity" },
      token: { type: "string", description: "GitHub token for a private target (default: SECSTANT_GITHUB_TOKEN)", valueName: "token" },
      ...COMMIT_OPTION,
      yes: { type: "boolean", description: "Start without asking, and accept the default codebases chosen by the majority of Assets paths" },
      abandon: { type: "string", description: "Remove the pending PoC job request of this codebase, after you check secstant poc list for a job it may have started", valueName: "codebase" },
    },
    positionals: { max: 0 },
    async run(context, input) {
      const triagePath = findTriagePath(process.cwd(), input.string("triage"));
      const abandon = input.string("abandon");
      const release = lockBatch(triagePath, "poc start");
      try {
        if (abandon !== undefined) return await abandonRequest(context, triagePath, abandon, input.flag("yes"));
        await startBatch(context, input, triagePath);
      } finally {
        release();
      }
    },
  },
  {
    path: ["poc", "list"],
    summary: "List PoC jobs",
    pocOnly: true,
    options: {
      all: { type: "boolean", description: "Every job this sign-in can read (default: your own)" },
      repository: { type: "string", description: "Only jobs on this repository (owner/name)", valueName: "repo" },
      limit: { type: "string", description: "Number of rows (default 20, at most 100)", valueName: "n" },
      offset: { type: "string", description: "Skip this many rows", valueName: "n" },
    },
    positionals: { max: 0 },
    async run(context, input) {
      const service = await context.service();
      const list = await service.listPocJobs({
        createdBy: input.flag("all") ? "any" : "me",
        repository: input.string("repository"),
        limit: input.integer("limit", { min: 1, max: 100 }) ?? 20,
        offset: input.integer("offset", { min: 0 }) ?? 0,
      });
      context.output(list, () =>
        renderTable(list.poc_jobs, [
          { header: "poc job", value: (job) => job.id },
          { header: "status", value: (job) => job.status },
          { header: "created", value: (job) => formatTimestamp(job.created_date) },
          { header: "target", value: (job) => `${job.target.repository} @ ${job.target.commit_sha.slice(0, 12)}`, maxWidth: 60 },
          { header: "findings", value: (job) => job.finding_count },
          { header: "confirmed", value: (job) => job.counts.confirmed },
          { header: "by", value: (job) => job.created_by.user_id },
        ]),
      );
    },
  },
  {
    path: ["poc", "show"],
    summary: "Show a PoC job: status and the verdict of each finding",
    usage: "<poc-id>",
    pocOnly: true,
    options: { wait: { type: "boolean", description: "Wait until the job ends" } },
    positionals: { min: 1, max: 1 },
    async run(context, input) {
      const service = await context.service();
      const job = await settledJob(context, service, input.positional(0, "poc job id"), input.flag("wait"));
      context.output(job, () => jobText(job));
      return job.status === "failed" ? 1 : 0;
    },
  },
  {
    path: ["poc", "cancel"],
    summary: "Cancel a PoC job",
    usage: "<poc-id>",
    pocOnly: true,
    positionals: { min: 1, max: 1 },
    async run(context, input) {
      const service = await context.service();
      const result = await service.cancelPocJob(input.positional(0, "poc job id"));
      context.output(result, () => `PoC job ${result.id} is ${result.status}.`);
    },
  },
  {
    path: ["poc", "fetch"],
    summary: "Save the PoC files of a job to its work directory",
    usage: "<poc-id>",
    details: "Writes pocs/<finding key>/ under the work directory of the batch that started the job, or under --dir.",
    pocOnly: true,
    options: { dir: { type: "string", description: "Work directory to write pocs/ into", valueName: "path" } },
    positionals: { min: 1, max: 1 },
    async run(context, input) {
      const id = input.positional(0, "poc job id");
      const given = input.string("dir");
      const workDir = given ? resolve(given) : findWorkDirOfJob(process.cwd(), id);
      if (!workDir) throw new ToolError("work_dir_unknown", `no batch in this checkout started ${id}, give --dir <path>`);
      const service = await context.service();
      const { job, findings } = await context.busy("Saving the PoC files", () => fetchJobFiles(service, id, workDir));
      context.output({ poc_job_id: job.id, status: job.status, work_dir: workDir, findings }, () =>
        [
          `PoC job ${job.id} is ${job.status}.`,
          renderTable(findings, [
            { header: "finding", value: (row) => row.finding_key },
            { header: "status", value: (row) => row.status },
            { header: "saved", value: (row) => row.directory ?? row.skipped, maxWidth: 80 },
          ]),
          ...findings.flatMap((row) => (row.environment_note === undefined ? [] : [`Environment note: ${row.environment_note}`])),
        ].join("\n"),
      );
    },
  },
];

function unconfirmedInputs(triage: TriageFile): boolean {
  return !triage.review_repo.confirmed_by_user || triage.codebases.some((codebase) => !codebase.confirmed_by_user) || !triage.threat_model.confirmed_by_user;
}

async function confirmInputs(context: ServiceContext, triagePath: string, triage: TriageFile): Promise<void> {
  context.print(`Batch: ${dirname(triagePath)}`);
  if (!triage.review_repo.confirmed_by_user || triage.codebases.some((codebase) => !codebase.confirmed_by_user)) {
    context.print(["Codebases:", ...triage.codebases.map((codebase) => `  ${codebase.key}  ${codebase.repository} @ ${codebase.commit_sha.slice(0, 12)}`)].join("\n"));
    const confirmed = await confirm(
      context,
      `Use the review repository ${triage.review_repo.repository} at ${triage.review_repo.ref} (${triage.review_repo.commit_sha.slice(0, 12)}) with these codebases?`,
    );
    triage.review_repo.confirmed_by_user = confirmed;
    for (const codebase of triage.codebases) codebase.confirmed_by_user = confirmed;
  }
  if (!triage.threat_model.confirmed_by_user) {
    context.print(["Threat model:", ...triage.threat_model.documents.map((document) => `  ${document.name}  (${document.source})`)].join("\n"));
    triage.threat_model.confirmed_by_user = await confirm(context, "Use these files as the threat model of the PoC batch?");
  }
}

async function selectionDialog(context: ServiceContext, gathered: Gathered, triagePath: string): Promise<void> {
  context.print(`Batch: ${dirname(triagePath)}`);
  const covered = coveredFindings(gathered);
  const recorded = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
  if (covered.length > 0) {
    context.print(
      [
        "These issues already have a PoC:",
        ...covered.map((candidate) => `  ${candidate.finding_key}  ${candidate.title}  (${candidate.existing_poc.map((entry) => entry.path ?? entry.kind).join(", ")})`),
      ].join("\n"),
    );
    const answer = await ask(context, "Keys to regenerate, comma-separated (Enter for none): ");
    const chosen = answer.split(",").map((value) => value.trim()).filter(Boolean);
    for (const key of chosen) {
      const finding = recorded.get(key);
      if (!finding || !covered.some((candidate) => candidate.finding_key === key)) throw new UsageError(`${key} is not an issue with an existing PoC`);
      finding.regenerate = true;
      finding.selected = true;
      finding.deselected_by = null;
    }
  }
  gathered.triage.selection.regenerate_existing_confirmed_by_user = true;
  const selected = gathered.triage.findings.filter((finding) => finding.selected);
  context.print(
    [
      `PoCs to generate (${selected.length}):`,
      ...selected.map((finding) => {
        const notes = [
          ...(finding.regenerate ? ["regenerate"] : []),
          ...(finding.rating_source === "user" ? [`rating set by the user: impact ${finding.impact}, likelihood ${finding.likelihood}, severity ${finding.severity}`] : []),
        ];
        return `  ${finding.finding_key}  ${finding.codebase ?? "?"}  ${finding.severity ?? "?"}  ${gathered.candidates.find((candidate) => candidate.finding_key === finding.finding_key)?.title ?? ""}${notes.length > 0 ? `  (${notes.join("; ")})` : ""}`;
      }),
    ].join("\n"),
  );
  gathered.triage.selection.list_confirmed_by_user = await confirm(context, "Generate these PoCs?");
}

function contextLines(report: Awaited<ReturnType<typeof writeContext>>): string[] {
  return [
    renderKeyValues([
      ["review repo", `${report.review_repo.repository} at ${report.review_repo.ref} (${report.review_repo.commit_sha.slice(0, 12)})`],
      ["work dir", `${report.work_dir}${report.work_dir_ignored ? "" : " (not ignored by git, add it to .gitignore)"}`],
      ["threat model", report.documents.map((document) => document.name).join(", ") || "none"],
      ["missing docs", report.missing_documents.join(", ") || null],
      ["templates", report.issue_templates.join(", ") || null],
      ["not codebases", report.skipped_submodules.length ? `${report.skipped_submodules.join(", ")} (in .gitmodules, but no submodule at HEAD)` : null],
      ["scan", report.scan ? `${report.scan.scan_id} of ${report.scan.repository} @ ${report.scan.commit_sha.slice(0, 12)}${report.scan.commit_differs ? ", a different commit from the codebase" : ""}` : null],
    ]),
    "",
    renderTable(report.codebases, [
      { header: "key", value: (row) => row.key },
      { header: "chosen", value: (row) => (report.selected_codebases.includes(row.key) ? "yes" : "no") },
      { header: "repository", value: (row) => row.repository ?? row.path },
      { header: "recorded commit", value: (row) => row.commit_sha.slice(0, 12) },
      { header: "checked out", value: (row) => (row.worktree_commit_sha === null ? "not checked out" : row.worktree_differs ? `${row.worktree_commit_sha.slice(0, 12)}, differs` : "same") },
    ]),
  ];
}
