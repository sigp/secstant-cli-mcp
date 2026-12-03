import { SecstantApiError, SecstantConnectionError, errorMessageOf } from "./http";

interface ErrorBody {
  status: number | null;
  code: string | null;
  message: string;
}

interface MappedError extends ErrorBody {
  usage?: boolean;
  raw?: boolean;
  fields?: Record<string, unknown>;
}

export type ErrorMapper = (error: unknown) => MappedError | null;

export class ToolError extends Error {
  override name = "ToolError";
  readonly status: number | null;
  readonly code: string;
  readonly fields: Record<string, unknown>;

  constructor(code: string, message: string, status: number | null = null, fields: Record<string, unknown> = {}) {
    super(message);
    this.code = code;
    this.status = status;
    this.fields = fields;
  }
}

export class UsageError extends Error {
  override name = "UsageError";
}

const SIGN_IN_REQUIRED_CODES = new Set(["sign_in_required", "access_sign_in_required"]);

const mappers = new Set<ErrorMapper>();

export function registerErrorMapper(mapper: ErrorMapper): void {
  mappers.add(mapper);
}

function mapError(error: unknown): MappedError {
  for (const mapper of mappers) {
    const mapped = mapper(error);
    if (mapped) return mapped;
  }
  if (error instanceof SecstantApiError) return { status: error.status, code: error.code, message: error.message, raw: true };
  if (error instanceof ToolError) return { status: error.status, code: error.code, message: error.message, fields: error.fields };
  if (error instanceof UsageError) return { status: null, code: "invalid_argument", message: error.message, usage: true };
  if (error instanceof SecstantConnectionError) return { status: null, code: "connection_failed", message: error.message };
  return { status: null, code: null, message: errorMessageOf(error) };
}

export function exitCodeOf(error: unknown): number {
  const mapped = mapError(error);
  if (mapped.usage || mapped.code === "invalid_argument") return 2;
  return mapped.code !== null && SIGN_IN_REQUIRED_CODES.has(mapped.code) ? 3 : 1;
}

export function errorText(error: unknown): string {
  const { status, code, message, raw } = mapError(error);
  const detail = raw ? [status ? `HTTP ${status}` : "", code ?? ""].filter(Boolean).join(", ") : "";
  return detail && detail !== message ? `${message} (${detail})` : message;
}

export function errorBody(error: unknown): ErrorBody & Record<string, unknown> {
  const { status, code, message, fields } = mapError(error);
  return { ...fields, status, code, message };
}

export function annotated(error: unknown, note: string, fields: Record<string, unknown>): ToolError {
  const mapped = mapError(error);
  return new ToolError(mapped.code ?? "failed", `${errorText(error).replace(/\.$/, "")}, ${note}`, mapped.status, fields);
}
