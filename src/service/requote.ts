import { ToolError } from "../kernel/errors";
import { SecstantApiError } from "../kernel/http";
import { formatUsd } from "../kernel/output";
import type { AccountResponse, Requote, Scan, ScanList, ScanListEntry, ServiceClient } from "./api";
import { SignInError } from "./credentials";

// A scan whose first estimate does not cover its expected cost is held by the service
// (status awaiting_approval) until someone accepts or declines the revised estimate.

type Company = AccountResponse["company"];

// What every output shows of a requote. It never carries the service's USD fields, so a
// credit-billed account is not shown USD.
export interface RequoteSummary {
  state: string | null;
  outcome: string | null;
  requested_at: string | null;
  decided_at: string | null;
  answer_pending: boolean;
  notice: string | null;
}

// A held scan's requote with its prices, in the unit the account is billed in.
// unit is null when the account could not be read: the prices are then unknown.
export interface RequoteView extends RequoteSummary {
  unit: "credits" | "usd" | null;
  original: number | null;
  revised: number | null;
  // The scan cost limit, when the revised estimate reaches it and so cannot be accepted.
  limit: number | null;
  // False while an answer is queued: a second one would not be taken.
  can_accept: boolean;
  // Whether the signed-in user may answer. Null when the account could not be read.
  can_answer: boolean | null;
  // Credit-billed accounts only: what accepting needs free, and what the account has.
  credits_needed: number | null;
  credits_available: number | null;
  credits_short: boolean;
  // Whether the scan's credit hold may have lapsed, so that accepting may need the whole
  // revised amount. Null when that was not checked, or could not be.
  hold_may_have_lapsed: boolean | null;
}

// The service's hold for a scan lapses after a day by default. Accepting then needs the
// whole revised amount free and not only the difference to the original estimate, and an
// accept the account cannot cover ends the scan. The hold is made when the scan is
// submitted, which can be hours before the requote.
const HOLD_EXPIRY_GUARD_MS = 23 * 60 * 60_000;
const SUBMISSION_LOOKUP_LIMIT = 100;

export const CANNOT_ANSWER = "A member with permission to start scans can answer this estimate.";

export function usdToCredits(usd: number, unitCents: number): number {
  if (!Number.isFinite(usd) || usd <= 0) return 0;
  return Math.ceil(Number((usd * 100).toFixed(6)) / unitCents);
}

export function requoteSummary(raw: Requote): RequoteSummary {
  return {
    state: raw.state ?? null,
    outcome: raw.outcome ?? null,
    requested_at: raw.requested_at ?? null,
    decided_at: raw.decided_at ?? null,
    answer_pending: raw.answer_pending === true,
    notice: raw.notice ?? null,
  };
}

// submitted is when the scan was submitted: undefined when it was not looked up, null when
// the lookup did not find it. The hold may then have lapsed.
export function presentRequote(raw: Requote, company: Company | null, now: number = Date.now(), submitted?: string | null): RequoteView {
  const summary = requoteSummary(raw);
  const unknown: RequoteView = {
    ...summary,
    unit: null,
    original: null,
    revised: null,
    limit: null,
    can_accept: false,
    can_answer: null,
    credits_needed: null,
    credits_available: null,
    credits_short: false,
    hold_may_have_lapsed: null,
  };
  if (!company) return unknown;
  const canAnswer = Array.isArray(company.permissions) ? company.permissions.includes("scan.create") : null;
  const credits = company.credits ?? null;
  const unitCents = credits && typeof credits.unitCents === "number" && credits.unitCents > 0 ? credits.unitCents : null;
  const inCredits = (usd: number | null | undefined): number | null => {
    if (usd == null || unitCents === null) return null;
    const count = usdToCredits(usd, unitCents);
    return Number.isSafeInteger(count) ? count : null;
  };
  const revisedUsd = raw.deep_usd ?? null;
  const hasPrice = revisedUsd !== null && Number.isFinite(revisedUsd) && revisedUsd > 0;
  const limitUsd = raw.estimate_cost_limit_usd;
  const reachesLimit = hasPrice && limitUsd != null && revisedUsd >= limitUsd;
  const revised = credits ? (typeof raw.deep_credits === "number" ? raw.deep_credits : inCredits(revisedUsd)) : revisedUsd;
  const original = credits ? inCredits(raw.original_usd) : (raw.original_usd ?? null);
  const usable = hasPrice && revised !== null && revised > 0;
  const view: RequoteView = {
    ...unknown,
    unit: credits ? "credits" : "usd",
    original,
    revised: usable ? revised : null,
    limit: reachesLimit ? (credits ? inCredits(limitUsd) : limitUsd) : null,
    // A service that does not state the limit cannot have its limit checked here.
    can_accept: usable && limitUsd !== undefined && !reachesLimit && !summary.answer_pending,
    can_answer: canAnswer,
  };
  if (!credits || !usable || revised === null || typeof credits.availableCredits !== "number") return view;
  const older = (date: string | null | undefined) => now - Date.parse(date ?? "") >= HOLD_EXPIRY_GUARD_MS;
  const submissionUnknown = submitted !== undefined && !Number.isFinite(Date.parse(submitted ?? ""));
  const lapsed = older(raw.requested_at) || older(submitted);
  const needsAll = lapsed || submissionUnknown;
  const hold = { hold_may_have_lapsed: lapsed ? true : submitted === undefined || submissionUnknown ? null : false };
  if (original === null && !needsAll) return { ...view, ...hold };
  const needed = needsAll ? revised : Math.max(0, revised - (original ?? 0));
  return {
    ...view,
    ...hold,
    credits_needed: needed,
    credits_available: credits.availableCredits,
    credits_short: needed > 0 && credits.availableCredits < needed,
  };
}

// When the scan was submitted. Only the scan list says so.
async function submittedAt(service: ServiceClient, id: string, signal?: AbortSignal): Promise<string | null> {
  try {
    const list = await service.listScans({ status: "awaiting_approval", limit: SUBMISSION_LOOKUP_LIMIT }, signal);
    return list.scans.find((scan) => scan.id === id)?.created_date ?? null;
  } catch (error) {
    // A sign-in or account problem is not an unknown date: it is reported as what it is.
    const account = error instanceof SignInError || error instanceof ToolError || (error instanceof SecstantApiError && error.status === 401);
    if (signal?.aborted || account) throw error;
    return null;
  }
}

// A held scan's requote for an account that was read. The submission date costs a request,
// so it is looked up only when the credits do not cover the whole revised amount: it then
// decides whether they cover an accept, or how many are missing.
export async function presentHeld(service: ServiceClient, scan: Scan, company: Company | null, signal?: AbortSignal): Promise<RequoteView> {
  const raw = scan.requote ?? {};
  const view = presentRequote(raw, company);
  const available = company?.credits?.availableCredits;
  const decides = view.can_accept && !view.hold_may_have_lapsed && view.revised !== null && typeof available === "number" && available < view.revised;
  return decides ? presentRequote(raw, company, Date.now(), await submittedAt(service, scan.id, signal)) : view;
}

// Reads the account for a held scan's prices. A scan that is not held costs no request.
// The scan stays readable when the account is not: the prices are then left unknown.
export async function heldRequote(service: ServiceClient, scan: Scan, signal?: AbortSignal, caller: AbortSignal | undefined = signal): Promise<RequoteView | null> {
  if (scan.status !== "awaiting_approval" || !scan.requote) return null;
  let company: Company | null = null;
  try {
    company = (await service.account({ signal })).company ?? null;
    return await presentHeld(service, scan, company, signal);
  } catch (error) {
    if (caller?.aborted) throw error;
    // With the account read, only the submission date is missing.
    return presentRequote(scan.requote, company, Date.now(), null);
  }
}

export type ScanView = Omit<Scan, "requote"> & { requote?: RequoteSummary | RequoteView };

// The scan as output shows it: the service's requote is replaced, and a held scan has no
// time left to report because it is not running.
export function scanView(scan: Scan, presented: RequoteView | null = null): ScanView {
  const { requote, ...rest } = scan;
  if (!requote) return rest;
  const held = scan.status === "awaiting_approval";
  return {
    ...rest,
    ...(held ? { estimated_completion_seconds: undefined } : {}),
    requote: held && presented ? presented : requoteSummary(requote),
  };
}

type ListedScan = Omit<ScanListEntry, "requote"> & { requote?: RequoteSummary };

export function scanListView(list: ScanList): Omit<ScanList, "scans"> & { scans: ListedScan[] } {
  if (!Array.isArray(list?.scans)) return { ...list, scans: [] };
  return {
    ...list,
    scans: list.scans.map(({ requote, ...rest }) => (requote ? { ...rest, requote: requoteSummary(requote) } : rest)),
  };
}

export function amountText(amount: number | null, unit: RequoteView["unit"]): string {
  if (amount === null || unit === null) return "unavailable";
  return unit === "credits" ? `${amount} credit${amount === 1 ? "" : "s"}` : formatUsd(amount);
}

// The service saves and restores the scan around an accept, which takes minutes.
export const ACCEPT_DELAY = "An accept can take several minutes to apply.";

// What became of an accept the service queued, as far as the scan read afterwards says.
// An accept that an operator made in its place has the same effect.
export function acceptResult(scan: Scan): "applied" | "not_applied" | "unconfirmed" {
  if (scan.status === "awaiting_approval") return scan.requote?.answer_pending === true ? "unconfirmed" : "not_applied";
  switch (scan.requote?.outcome) {
    case "accepted":
    case "overridden_accepted":
      return "applied";
    case "declined":
    case "overridden_original":
      return "not_applied";
    // resume_failed does not say: the service sets it before and after it applies an accept.
    default:
      return "unconfirmed";
  }
}

// Why an accept would not be sent now, or null when it can be.
export function acceptRefusal(view: RequoteView): string | null {
  if (view.answer_pending) return "An answer is already queued.";
  if (view.unit === null) return "The account could not be read, so the revised price is unknown. Try again.";
  if (view.limit !== null) return `The revised estimate must be below the account's scan cost limit of ${amountText(view.limit, view.unit)}, so it cannot be accepted.`;
  if (!view.can_accept) return "The revised price is not available, so the estimate cannot be accepted yet.";
  if (view.credits_short) {
    const has = `available and the account has ${view.credits_available}.`;
    if (view.hold_may_have_lapsed === false) return `Accepting needs ${amountText(view.credits_needed, "credits")} ${has} Add credits, then accept.`;
    const upTo = `so accepting may need up to ${amountText(view.credits_needed, "credits")} ${has}`;
    if (view.hold_may_have_lapsed) return `The scan's credit hold may have lapsed, ${upTo} Add credits, then accept.`;
    // Trying again helps only when the credits cover an accept under a hold that still stands.
    const mayCover = view.original === null || view.revised === null || (view.credits_available ?? 0) >= view.revised - view.original;
    return `The age of the scan's credit hold could not be read, ${upTo} ${mayCover ? "Try again, or add credits." : "Add credits, then accept."}`;
  }
  return null;
}

// What became of a requote that is no longer waiting for an answer.
export function requoteOutcomeText(requote: Requote | RequoteSummary): string | null {
  switch (requote.outcome) {
    case "accepted":
      return requote.state === "resuming" ? "accepted, the scan is resuming" : "accepted";
    case "overridden_accepted":
      return "accepted by an operator";
    case "overridden_original":
      return "the scan continued at the original price, by an operator";
    case "declined":
      return "not accepted";
    case "resume_failed":
      return "the scan could not be resumed";
    default:
      return null;
  }
}

export function sameAmount(given: number, view: RequoteView): boolean {
  if (view.revised === null) return false;
  return view.unit === "credits" ? Number.isInteger(given) && given === view.revised : Math.round(given * 100) === Math.round(view.revised * 100);
}
