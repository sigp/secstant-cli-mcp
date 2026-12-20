import { serviceArguments } from "./context";
import { repositoryLabel } from "./github";
import type { RememberedJob, ResolvedJob } from "./jobs";

export function commandArgument(value: string): string {
  if (/^[a-z0-9_./:=-]+$/i.test(value)) return value;
  return `'${value.replaceAll("'", "'\\''")}'`;
}

export function scanCommand(baseUrl: string, job: ResolvedJob | (RememberedJob & { accountId: string }), estimateId?: string, idempotencyKey?: string, guidanceFile?: string): string {
  const args = ["secstant", "scan", "start"];
  // Guidance stored without its file (an estimate made through MCP) reaches the scan only through --estimate alone.
  const targetFromEstimate = Boolean(job.guidance && !guidanceFile && estimateId);
  if (!targetFromEstimate) {
    args.push(typeof job.repository === "string" ? job.repository : repositoryLabel(job.repository), "--ref", job.commitSha);
    if (job.baseSha) args.push("--base", job.baseSha);
    for (const path of job.scope) args.push(`--scope=${path}`);
    if (guidanceFile) args.push("--guidance-file", guidanceFile);
  }
  const accountId = "account" in job ? job.account.company.id : job.accountId;
  args.push("--account-id", accountId);
  if (job.teamId && !targetFromEstimate) args.push("--team", job.teamId);
  args.push("--pin-team");
  if (estimateId) args.push("--estimate", estimateId);
  if (idempotencyKey) args.push("--idempotency-key", idempotencyKey, "--recover");
  args.push(...serviceArguments(baseUrl));
  return args.map(commandArgument).join(" ");
}

export function answerCommandLine(baseUrl: string, answer: "accept" | "decline", scanId: string): string {
  return ["secstant", "scan", answer, scanId, ...serviceArguments(baseUrl)].map(commandArgument).join(" ");
}
