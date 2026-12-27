import { ToolError } from "../kernel/errors";
import type { PocCodeReference, PocLanguage, PocSource, PocScanFinding, PocScanFindings } from "./api";
import { githubApi, githubRateLimited } from "./github";
import { invalidateGhToken, rejectedGhNote, rememberRejectedGhToken, refusedMessage, resolveReviewToken, reviewTokenMissingMessage } from "./github-token";
import { readSourceAt, type Checkout, type Submodule } from "./review-repo";

export const FINDING_KEY = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const MARKER = /^<!--\s*secstant-poc\s+([a-z0-9][a-z0-9-]{0,62})\s+([0-9a-f]{64})\s*-->\s*$/;

export interface IssueFence {
  path: string;
  symbol: string | null;
  snippet: string;
}

export interface ParsedIssue {
  hasAssets: boolean;
  assets: string[];
  fences: IssueFence[];
}

export type QuestionCode = "no_assets" | "unknown_key" | "tie";

export interface MappingQuestion {
  code: QuestionCode;
  message: string;
}

export interface IssueMapping {
  codebase: string | null;
  codebaseSource: "assets" | "assets_majority" | null;
  keys: string[];
  questions: MappingQuestion[];
}

export interface Issue {
  number: number;
  title: string;
  body: string;
  labels: string[];
  htmlUrl: string;
}

export interface IssueComment {
  body: string;
}

export interface FenceCheck {
  path: string;
  codebase: string;
  file: string;
  found: boolean;
  missingLines: string[];
}

const GITHUB_API = "https://api.github.com";
const ELLIPSIS = /^(?:\.\.\.|…|\/\/\s*\.\.\.|#\s*\.\.\.|\/\*\s*\.\.\.\s*\*\/|--\s*\.\.\.)$/;

function cleanPath(raw: string): string | null {
  let value = raw.trim();
  const link = /^\[([^\]]+)\]\([^)]*\)/.exec(value);
  if (link) value = link[1].trim();
  const code = /`([^`]+)`/.exec(value);
  if (code) value = code[1].trim();
  value = value.split(/\s+/)[0] ?? "";
  value = value.replace(/#L\d+(?:-L\d+)?$/, "").replace(/:\d+(?:-\d+)?$/, "").replace(/[),.;:]+$/, "").replace(/^\.\//, "");
  if (!value || /^[a-z]+:\/\//i.test(value) || value.startsWith("/")) return null;
  if (!value.includes("/") && !value.includes(".")) return null;
  if (value.split("/").some((segment) => segment === "" || segment === "..")) return null;
  return value;
}

function headingOf(line: string): string | null {
  const match = /^##\s+(.+?)\s*#*\s*$/.exec(line);
  return match ? match[1].trim() : null;
}

export function parseIssueBody(body: string): ParsedIssue {
  const lines = body.replace(/\r\n?/g, "\n").split("\n");
  const fences: IssueFence[] = [];
  const assets: string[] = [];
  let hasAssets = false;
  let section: string | null = null;
  let fence: { marker: string; title: string | null; lines: string[] } | null = null;
  for (const line of lines) {
    if (fence) {
      const close = /^ {0,3}(`{3,}|~{3,})\s*$/.exec(line);
      if (close && close[1][0] === fence.marker[0] && close[1].length >= fence.marker.length) {
        if (fence.title !== null) {
          const separator = fence.title.indexOf("::");
          const path = cleanPath(separator >= 0 ? fence.title.slice(0, separator) : fence.title);
          if (path) {
            const symbol = separator >= 0 ? fence.title.slice(separator + 2).trim() || null : null;
            fences.push({ path, symbol, snippet: fence.lines.join("\n") });
          }
        }
        fence = null;
      } else {
        fence.lines.push(line);
      }
      continue;
    }
    const open = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
    if (open) {
      const title = /\btitle=(?:"([^"]*)"|'([^']*)')/.exec(open[2]);
      fence = { marker: open[1], title: title ? (title[1] ?? title[2]).trim() : null, lines: [] };
      continue;
    }
    const heading = headingOf(line);
    if (heading !== null) {
      section = heading.toLowerCase();
      if (section === "assets") hasAssets = true;
      continue;
    }
    if (section === "assets" && line.trim() !== "") {
      const content = /^\s*(?:[-*+]|\d+[.)])\s+(.*)$/.exec(line)?.[1] ?? line;
      for (const part of content.split(",")) {
        const path = cleanPath(part);
        if (path && !assets.includes(path)) assets.push(path);
      }
    }
  }
  return { hasAssets, assets, fences };
}

export function splitKey(path: string): { key: string; rest: string } {
  const slash = path.indexOf("/");
  return slash < 0 ? { key: path, rest: path } : { key: path.slice(0, slash), rest: path.slice(slash + 1) };
}

export function mapIssue(parsed: ParsedIssue, codebaseKeys: readonly string[]): IssueMapping {
  const known = new Set(codebaseKeys);
  const questions: MappingQuestion[] = [];
  if (!parsed.hasAssets || parsed.assets.length === 0) {
    questions.push({ code: "no_assets", message: parsed.hasAssets ? "the Assets section lists no path" : "the issue has no Assets section" });
  }
  const keys = new Set<string>();
  const unknown = new Set<string>();
  for (const path of [...parsed.assets, ...parsed.fences.map((fence) => fence.path)]) {
    const { key } = splitKey(path);
    if (known.has(key)) keys.add(key);
    else unknown.add(path);
  }
  if (unknown.size > 0) {
    questions.push({ code: "unknown_key", message: `these paths name no confirmed codebase: ${[...unknown].join(", ")}` });
  }
  const counts = new Map<string, number>();
  for (const path of parsed.assets) {
    const { key } = splitKey(path);
    if (known.has(key)) counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  const ordered = [...keys].sort();
  let codebase: string | null = null;
  let codebaseSource: IssueMapping["codebaseSource"] = null;
  if (ordered.length === 1) {
    codebase = ordered[0];
    codebaseSource = "assets";
  } else if (ordered.length > 1) {
    const ranked = ordered.map((key) => ({ key, count: counts.get(key) ?? 0 })).sort((a, b) => b.count - a.count);
    if (ranked[0].count > ranked[1].count) {
      codebase = ranked[0].key;
      codebaseSource = "assets_majority";
    } else {
      const tied = ranked.filter((entry) => entry.count === ranked[0].count).map((entry) => entry.key);
      questions.push({ code: "tie", message: `the Assets paths name ${tied.join(" and ")} equally often` });
    }
  }
  if (questions.length > 0) return { codebase: null, codebaseSource: null, keys: ordered, questions };
  return { codebase, codebaseSource, keys: ordered, questions };
}

function referenceFor(path: string, codebase: string, codebaseKeys: ReadonlySet<string>, userMapped: boolean): { file: string; inTarget: boolean } {
  const { key, rest } = splitKey(path);
  if (codebaseKeys.has(key)) return { file: rest, inTarget: key === codebase };
  return { file: path, inTarget: userMapped };
}

export function issueReferences(parsed: ParsedIssue, codebase: string, codebaseKeys: readonly string[], userMapped: boolean): PocCodeReference[] {
  const keys = new Set(codebaseKeys);
  const references: PocCodeReference[] = parsed.fences.map((fence) => {
    const { file, inTarget } = referenceFor(fence.path, codebase, keys, userMapped);
    return { file, symbol: fence.symbol, line: null, snippet: fence.snippet, in_target: inTarget };
  });
  const fenced = new Set(parsed.fences.map((fence) => fence.path));
  for (const path of parsed.assets) {
    if (fenced.has(path)) continue;
    const { file, inTarget } = referenceFor(path, codebase, keys, userMapped);
    references.push({ file, symbol: null, line: null, snippet: null, in_target: inTarget });
  }
  return references;
}

const LANGUAGE_EXTENSIONS: readonly [string, PocLanguage][] = [
  [".rs", "rust"],
  [".go", "go"],
  [".ts", "typescript"],
  [".tsx", "typescript"],
  [".mts", "typescript"],
  [".cts", "typescript"],
  [".py", "python"],
  [".sol", "solidity"],
];

export function newLanguages(files: readonly string[]): Set<PocLanguage> {
  return new Set(
    LANGUAGE_EXTENSIONS.filter(([extension, language]) => language !== "rust" && language !== "go" && files.some((file) => file.endsWith(extension))).map(([, language]) => language),
  );
}

const TEST_DIRECTORIES: ReadonlySet<string> = new Set(["test", "tests", "__tests__", "e2e", "mock", "mocks", "__mocks__", "fixtures"]);

export function isTestReference(file: string): boolean {
  const parts = file.split("/");
  const name = parts[parts.length - 1] ?? "";
  if (parts.slice(0, -1).some((part) => TEST_DIRECTORIES.has(part.toLowerCase()))) return true;
  return (
    /^.*\.test\..*$/.test(name) ||
    /^.*\.spec\..*$/.test(name) ||
    /^test_.*\.py$/.test(name) ||
    /^.*_test\.py$/.test(name) ||
    name === "conftest.py" ||
    /^.*\.t\.sol$/.test(name) ||
    /^.*\.s\.sol$/.test(name)
  );
}

export function findingLanguage(references: readonly PocCodeReference[]): PocLanguage | "both" | null {
  const inTarget = references.filter((reference) => reference.in_target);
  const files = inTarget.map((reference) => reference.file);
  if (files.some((file) => file.endsWith(".rs"))) {
    return files.some((file) => file.endsWith(".go")) ? "both" : "rust";
  }
  if (files.some((file) => file.endsWith(".go"))) return "go";
  const kept = inTarget.some((reference) => !isTestReference(reference.file) && newLanguages([reference.file]).size > 0)
    ? inTarget.filter((reference) => !isTestReference(reference.file))
    : inTarget;
  const quoted = newLanguages(kept.filter((reference) => reference.snippet !== null).map((reference) => reference.file));
  if (quoted.size === 1) return quoted.values().next().value ?? null;
  const found = newLanguages(kept.map((reference) => reference.file));
  if (found.size > 1) return "both";
  return found.values().next().value ?? null;
}

export function languageExtensions(files: readonly string[]): string[] {
  return [...new Set(LANGUAGE_EXTENSIONS.filter(([extension]) => files.some((file) => file.endsWith(extension))).map(([extension]) => extension))];
}

function normalisedLines(text: string): string[] {
  return text
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "");
}

export function checkFences(
  checkout: Checkout,
  parsed: ParsedIssue,
  codebase: string | null,
  codebases: readonly (Pick<Submodule, "key" | "path"> & { commitSha: string })[],
  userMapped: boolean,
): FenceCheck[] {
  const byKey = new Map(codebases.map((entry) => [entry.key, entry]));
  const checks: FenceCheck[] = [];
  for (const fence of parsed.fences) {
    const { key, rest } = splitKey(fence.path);
    const owner = byKey.get(key) ?? (userMapped && codebase ? byKey.get(codebase) : undefined);
    if (!owner) continue;
    const file = byKey.has(key) ? rest : fence.path;
    const source = readSourceAt(checkout, owner, owner.commitSha, file);
    if (!source.found) {
      checks.push({ path: fence.path, codebase: owner.key, file, found: false, missingLines: [] });
      continue;
    }
    const present = new Set(normalisedLines(source.text));
    const missingLines = normalisedLines(fence.snippet).filter((line) => !ELLIPSIS.test(line) && !present.has(line));
    checks.push({ path: fence.path, codebase: owner.key, file, found: true, missingLines });
  }
  return checks;
}

export function quotesMatch(checks: readonly FenceCheck[]): boolean {
  return checks.every((check) => check.found && check.missingLines.length === 0);
}

function nextLink(response: Response): string | null {
  const header = response.headers.get("link");
  if (!header) return null;
  for (const part of header.split(",")) {
    const match = /<([^>]+)>\s*;\s*rel="next"/.exec(part);
    if (match) return match[1];
  }
  return null;
}

export async function githubPages<T>(firstUrl: string, what: string, repository: string, fetchFn: typeof fetch): Promise<T[]> {
  let resolved = await resolveReviewToken();
  const items: T[] = [];
  let url: string | null = firstUrl;
  while (url) {
    if (!url.startsWith(`${GITHUB_API}/`)) throw new ToolError("github_unexpected", `GitHub returned a next page outside its API: ${url}`);
    let response = await githubApi(url, resolved?.token, fetchFn);
    if (response.status === 401 && resolved?.source === "gh") {
      await response.body?.cancel().catch(() => undefined);
      invalidateGhToken();
      response = await githubApi(url, undefined, fetchFn);
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        throw new ToolError("review_token_rejected", refusedMessage("gh"));
      }
      rememberRejectedGhToken(resolved.token);
      resolved = undefined;
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      if (githubRateLimited(response)) throw new ToolError("github_rate_limited", `GitHub rate-limited reading ${what} of ${repository}, try again later.${rejectedGhNote()}`);
      if (response.status === 401) throw new ToolError("review_token_rejected", resolved ? refusedMessage(resolved.source) : `GitHub refused the request to read ${what} of ${repository}. ${reviewTokenMissingMessage(repository)}`);
      if (response.status === 404 || response.status === 403) {
        throw new ToolError(
          "review_repo_not_readable",
          `GitHub answered ${response.status} reading ${what} of ${repository}${resolved ? `, check that the ${resolved.source === "env" ? "SECSTANT_REVIEW_GITHUB_TOKEN" : "gh login"} can read its issues` : `. ${reviewTokenMissingMessage(repository)}`}`,
        );
      }
      throw new ToolError("github_unavailable", `GitHub answered ${response.status} reading ${what} of ${repository}.${rejectedGhNote()}`);
    }
    const page = (await response.json()) as unknown;
    if (!Array.isArray(page)) throw new ToolError("github_unexpected", `GitHub returned no list reading ${what} of ${repository}`);
    items.push(...(page as T[]));
    url = nextLink(response);
  }
  return items;
}

export function repoPath(repository: string): string {
  const [owner, name] = repository.split("/");
  return `${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
}

export async function readIssues(repository: string, state: "open" | "all", fetchFn: typeof fetch = fetch): Promise<Issue[]> {
  const raw = await githubPages<Record<string, unknown>>(`${GITHUB_API}/repos/${repoPath(repository)}/issues?state=${state}&per_page=100`, `the ${state} issues`, repository, fetchFn);
  return raw
    .filter((item) => item.pull_request === undefined)
    .map((item) => {
      if (typeof item.number !== "number" || typeof item.title !== "string") {
        throw new ToolError("github_unexpected", `GitHub returned an issue of ${repository} with no number or title`);
      }
      return {
        number: item.number,
        title: item.title,
        body: typeof item.body === "string" ? item.body : "",
        labels: Array.isArray(item.labels)
          ? item.labels.map((label) => (typeof label === "string" ? label : (label as { name?: unknown })?.name)).filter((name): name is string => typeof name === "string")
          : [],
        htmlUrl: typeof item.html_url === "string" ? item.html_url : "",
      };
    })
    .sort((a, b) => a.number - b.number);
}

export async function readIssueComments(repository: string, number: number, fetchFn: typeof fetch = fetch): Promise<IssueComment[]> {
  const raw = await githubPages<Record<string, unknown>>(
    `${GITHUB_API}/repos/${repoPath(repository)}/issues/${number}/comments?per_page=100`,
    `the comments of issue #${number}`,
    repository,
    fetchFn,
  );
  return raw.map((item) => ({ body: typeof item.body === "string" ? item.body : "" }));
}

export function markerKeys(comments: readonly IssueComment[]): string[] {
  const keys: string[] = [];
  for (const comment of comments) {
    const first = comment.body.replace(/\r\n?/g, "\n").split("\n")[0] ?? "";
    const match = MARKER.exec(first.trim());
    if (match && !keys.includes(match[1])) keys.push(match[1]);
  }
  return keys;
}

const LEVEL_WORDS: Record<string, string> = { high: "high", med: "medium", medium: "medium", low: "low", informational: "informational" };

export function levelWord(value: string): string {
  return LEVEL_WORDS[value.toLowerCase()] ?? value.toLowerCase();
}

const LEVELS = ["high", "medium", "low", "informational"];

export function axisLabel(label: string): { axis: "impact" | "likelihood"; level: string } | null {
  const match = /^(impact|likelihood):(.*)$/i.exec(label);
  return match ? { axis: match[1].toLowerCase() as "impact" | "likelihood", level: levelWord(match[2]) } : null;
}

export function unknownLevelLabels(labels: readonly string[]): string[] {
  return labels.filter((label) => {
    const parsed = axisLabel(label);
    return parsed !== null && !LEVELS.includes(parsed.level);
  });
}

export function labelRatingProblems(labels: readonly string[], rating: { impact: string; likelihood: string; severity: string }): string[] {
  const problems: string[] = [];
  if (labels.some((label) => label.toLowerCase() === "informational") && [rating.impact, rating.likelihood, rating.severity].some((value) => value !== "informational")) {
    problems.push("label_rating is not informational on all three axes, the issue has the informational label");
  }
  for (const label of labels) {
    const parsed = axisLabel(label);
    if (!parsed || !LEVELS.includes(parsed.level)) continue;
    if (parsed.level !== levelWord(rating[parsed.axis])) problems.push(`label_rating ${parsed.axis} ${rating[parsed.axis]} disagrees with the label ${label}`);
  }
  return problems;
}

export function ratingLabel(label: string): boolean {
  return label.toLowerCase() === "informational" || axisLabel(label) !== null;
}

export interface Overlap {
  issue: number;
  title: string;
  files: string[];
}

export function overlappingIssues(issues: readonly Issue[], codebase: string, files: readonly string[]): Overlap[] {
  const wanted = new Set(files);
  const overlaps: Overlap[] = [];
  for (const issue of issues) {
    const matched = new Set<string>();
    for (const path of parseIssueBody(issue.body).assets) {
      const { key, rest } = splitKey(path);
      if (key === codebase && wanted.has(rest)) matched.add(rest);
    }
    if (matched.size > 0) overlaps.push({ issue: issue.number, title: issue.title, files: [...matched].sort() });
  }
  return overlaps;
}

export function issueKey(number: number): string {
  return `issue-${number}`;
}

export function scanFindingKey(findingId: string): string {
  const id = /^fnd_(\d+)$/.exec(findingId)?.[1];
  if (!id) throw new ToolError("invalid_finding_id", `scan finding id ${findingId} is not fnd_<number>`);
  const key = `scan-${id}`;
  if (!FINDING_KEY.test(key)) throw new ToolError("invalid_finding_id", `scan finding id ${findingId} gives the key ${key}, which is too long`);
  return key;
}

export interface ScanCandidate {
  findingKey: string;
  source: Extract<PocSource, { kind: "scan_finding" }>;
  title: string;
  severity: string;
  body: string;
  codeReferences: PocCodeReference[];
  details: Record<string, unknown>;
}

export function scanCandidate(scan: PocScanFindings, finding: PocScanFinding): ScanCandidate {
  const section = (heading: string, text: string | null) => `## ${heading}\n${text?.trim() ?? ""}`;
  return {
    findingKey: scanFindingKey(finding.finding_id),
    source: { kind: "scan_finding", scan_id: scan.scan_id, finding_id: finding.finding_id, canonical_id: finding.canonical_id },
    title: finding.title,
    severity: finding.severity,
    body: [
      section("Root cause", finding.root_cause),
      section("Impact", finding.impact),
      section("Attack scenario", finding.attack_scenario),
      section("Recommendation", finding.recommendation),
    ].join("\n\n"),
    codeReferences: finding.code_references.map((reference) => ({
      file: reference.file,
      symbol: null,
      line: reference.line,
      snippet: reference.snippet,
      in_target: true,
    })),
    details: {
      confidence: finding.confidence,
      vuln_classes: finding.vuln_classes,
      affected_functions: finding.affected_functions,
      entry_path: finding.entry_path,
      entry_trust: finding.entry_trust,
      enabling_flags: finding.enabling_flags,
      fork_gate: finding.fork_gate,
    },
  };
}
