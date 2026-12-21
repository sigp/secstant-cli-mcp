import { ToolError } from "../kernel/errors";
import { jobFailureSentence, type Scan, type ScanFinding } from "./api";

export interface NumberedFinding {
  number: number;
  finding: ScanFinding;
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational", "info"];
const CONFIDENCE_ORDER = ["high", "medium", "low"];

function rank(order: readonly string[], value: string | null | undefined): number {
  const position = order.indexOf((value ?? "").toLowerCase());
  return position < 0 ? order.length : position;
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function numberedFindings(scan: Scan): NumberedFinding[] {
  return (scan.findings ?? [])
    .map((finding, position) => ({ finding, position }))
    .sort(
      (a, b) =>
        rank(SEVERITY_ORDER, a.finding.severity) - rank(SEVERITY_ORDER, b.finding.severity) ||
        rank(CONFIDENCE_ORDER, a.finding.confidence) - rank(CONFIDENCE_ORDER, b.finding.confidence) ||
        compareText(a.finding.title ?? "", b.finding.title ?? "") ||
        compareText(a.finding.details?.[0]?.file_path ?? "", b.finding.details?.[0]?.file_path ?? "") ||
        a.position - b.position,
    )
    .map(({ finding }, index) => ({ number: index + 1, finding }));
}

export function selectFindings(findings: NumberedFinding[], severities: readonly string[] = []): NumberedFinding[] {
  const wanted = new Set(severities.map((severity) => severity.toLowerCase()));
  return wanted.size === 0 ? findings : findings.filter(({ finding }) => wanted.has((finding.severity ?? "").toLowerCase()));
}

export function findingByNumber(scanId: string, findings: readonly NumberedFinding[], number: number): NumberedFinding {
  const found = findings[number - 1];
  if (!found) throw new ToolError("unknown_id", `${scanId} has no finding ${number}, its findings are numbered 1 to ${findings.length}`);
  return found;
}

export function severityCounts(findings: readonly NumberedFinding[]): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const { finding } of findings) {
    const severity = (finding.severity ?? "unknown").toLowerCase();
    counts[severity] = (counts[severity] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(counts).sort(([a], [b]) => rank(SEVERITY_ORDER, a) - rank(SEVERITY_ORDER, b)));
}

export function countsText(counts: Record<string, number>): string {
  return Object.entries(counts)
    .map(([severity, count]) => `${count} ${severity}`)
    .join(", ");
}

export function findingFiles(finding: ScanFinding): string[] {
  return [...new Set((finding.details ?? []).map((detail) => detail.file_path).filter(Boolean))];
}

export function repositoriesText(scan: Pick<Scan, "repositories">): string {
  return (scan.repositories ?? [])
    .map((repository) => {
      const commit = repository.commit_sha ? ` @ ${repository.commit_sha.slice(0, 12)}` : "";
      const base = repository.base_commit_sha ? ` (changes since ${repository.base_commit_sha.slice(0, 12)})` : "";
      return `${repository.name}${commit}${base}`;
    })
    .join(", ");
}

function findingsDocument(scan: Scan, severities: readonly string[] = []): Record<string, unknown> {
  const all = numberedFindings(scan);
  const selected = selectFindings(all, severities);
  return {
    scan_id: scan.id,
    status: scan.status,
    repositories: scan.repositories ?? [],
    finding_count: all.length,
    severity_counts: severityCounts(all),
    findings: selected.map(({ number, finding }) => ({
      number,
      severity: finding.severity,
      confidence: finding.confidence ?? null,
      title: finding.title,
      description: finding.description,
      recommendation: finding.recommendation ?? null,
      details: finding.details ?? [],
    })),
  };
}

function fenced(text: string): string {
  const longest = Math.max(2, ...[...text.matchAll(/`+/g)].map((match) => match[0].length));
  const fence = "`".repeat(longest + 1);
  return `${fence}\n${text.replace(/\s+$/, "")}\n${fence}`;
}

function distinct(values: readonly (string | null | undefined)[]): string[] {
  return [...new Set(values.map((value) => value?.trim() ?? "").filter(Boolean))];
}

function findingMarkdown({ number, finding }: NumberedFinding): string {
  const details = finding.details ?? [];
  const recommendation = finding.recommendation?.trim() ?? "";
  const impacts = distinct(details.map((detail) => detail.explanation));
  const fixes = distinct(details.map((detail) => detail.fix)).filter((fix) => fix !== recommendation);
  const files = findingFiles(finding);
  const sections = [
    `## ${number}. ${finding.title}`,
    [
      `- Severity: ${finding.severity}`,
      ...(finding.confidence ? [`- Confidence: ${finding.confidence}`] : []),
      ...(files.length > 0 ? [`- Files: ${files.map((file) => `\`${file}\``).join(", ")}`] : []),
    ].join("\n"),
    finding.description?.trim() ?? "",
    ...(impacts.length > 0 ? [`### Impact\n\n${impacts.join("\n\n")}`] : []),
    ...(recommendation ? [`### Recommendation\n\n${recommendation}`] : []),
    ...(fixes.length > 0 ? [`### Fix\n\n${fixes.join("\n\n")}`] : []),
    ...details
      .filter((detail) => detail.snippet?.trim())
      .map((detail) => `### \`${detail.file_path}\`\n\n${fenced(detail.snippet ?? "")}`),
  ];
  return sections.filter(Boolean).join("\n\n");
}

function findingsMarkdown(scan: Scan, severities: readonly string[] = []): string {
  const all = numberedFindings(scan);
  const selected = selectFindings(all, severities);
  const counts = countsText(severityCounts(all));
  const summary = [
    `Scan \`${scan.id}\``,
    `${all.length} finding${all.length === 1 ? "" : "s"}${counts ? ` (${counts})` : ""}`,
    ...(selected.length !== all.length ? [`${selected.length} shown`] : []),
  ].join(" · ");
  const sections = [`# Secstant findings: ${repositoriesText(scan) || scan.id}`, summary, ...selected.map(findingMarkdown)];
  return `${sections.join("\n\n")}\n`;
}

export function findingText({ number, finding }: NumberedFinding): string {
  const details = finding.details ?? [];
  const recommendation = finding.recommendation?.trim() ?? "";
  const impacts = distinct(details.map((detail) => detail.explanation));
  const fixes = distinct(details.map((detail) => detail.fix)).filter((fix) => fix !== recommendation);
  const sections = [
    `#${number} ${finding.title}`,
    [`severity    ${finding.severity}`, ...(finding.confidence ? [`confidence  ${finding.confidence}`] : [])].join("\n"),
    finding.description?.trim() ?? "",
    ...(impacts.length > 0 ? [`Impact\n${impacts.join("\n\n")}`] : []),
    ...(recommendation ? [`Recommendation\n${recommendation}`] : []),
    ...(fixes.length > 0 ? [`Fix\n${fixes.join("\n\n")}`] : []),
    ...details.map((detail) => [detail.file_path, detail.snippet?.replace(/\s+$/, "")].filter(Boolean).join("\n")),
  ];
  return sections.filter(Boolean).join("\n\n");
}

export function completedScan(scan: Scan, waitCommand: string, decisionHint: string): Scan {
  if (scan.status === "completed" && Array.isArray(scan.findings)) return scan;
  if (scan.status === "failed") {
    throw new ToolError(scan.error?.code ?? "scan_failed", `${scan.id} failed, so it has no findings: ${scan.error ? jobFailureSentence(scan.error, (scan.repositories ?? []).map((entry) => entry.clone_url ?? entry.name)) : "no reason was given"}`);
  }
  // Waiting does not end this state: only an answer to the revised estimate does.
  if (scan.status === "awaiting_approval" && scan.requote?.answer_pending !== true) {
    throw new ToolError("scan_awaiting_approval", `${scan.id} is paused for a decision on its revised estimate and has no findings yet, ${decisionHint}`);
  }
  throw new ToolError("scan_not_completed", `${scan.id} has not completed yet, wait for it with: ${waitCommand}`);
}

export function findingsFileText(scan: Scan, format: "json" | "md", severities: readonly string[] = []): string {
  return format === "json" ? `${JSON.stringify(findingsDocument(scan, severities), null, 2)}\n` : findingsMarkdown(scan, severities);
}
