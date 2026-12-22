import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ErrorCode, McpError, type CallToolResult, type RequestId } from "@modelcontextprotocol/sdk/types.js";
import { errorBody } from "./errors";

export const SIGN_IN_WAIT_MS = 45_000;
export const USER_ANSWER_MS = 45_000;

type UserAnswer = "accepted" | "declined" | "closed" | "timeout" | "unavailable";

export function canAskUser(server: McpServer): boolean {
  return server.server.getClientCapabilities()?.elicitation?.form !== undefined;
}

export async function askUser(
  server: McpServer,
  message: string,
  options: { signal: AbortSignal; requestId: RequestId; timeoutMs: number },
): Promise<UserAnswer> {
  try {
    const { action } = await server.server.elicitInput(
      { message, requestedSchema: { type: "object", properties: {} } },
      { signal: options.signal, timeout: options.timeoutMs, relatedRequestId: options.requestId },
    );
    return action === "accept" ? "accepted" : action === "decline" ? "declined" : "closed";
  } catch (error) {
    options.signal.throwIfAborted();
    return error instanceof McpError && error.code === ErrorCode.RequestTimeout ? "timeout" : "unavailable";
  }
}

interface ServeOptions {
  name: string;
  version: string;
  instructions: string;
  register(server: McpServer): void;
  initialized?(): void;
}

interface ToolCallContext {
  readonly warnings: string[];
}

function textResult(value: unknown): CallToolResult {
  return { content: [{ type: "text", text: JSON.stringify(value) }] };
}

function errorResult(error: unknown, warnings: readonly string[]): CallToolResult {
  const body = errorBody(error);
  return { isError: true, content: [{ type: "text", text: JSON.stringify(warnings.length > 0 ? { ...body, warnings } : body) }] };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export abstract class McpSessionBase<C extends ToolCallContext> {
  abstract context(): C;

  protected failed(_error: unknown): void {}

  async run(work: (context: C) => Promise<unknown>): Promise<CallToolResult> {
    const context = this.context();
    try {
      const value = await work(context);
      return textResult(context.warnings.length > 0 && isRecord(value) ? { ...value, warnings: context.warnings } : value);
    } catch (error) {
      this.failed(error);
      return errorResult(error, context.warnings);
    }
  }
}

function redirectConsoleToStderr(): void {
  const toStderr = (...args: unknown[]) => console.error(...args);
  console.log = toStderr;
  console.info = toStderr;
  console.debug = toStderr;
}

export async function serve(options: ServeOptions): Promise<never> {
  redirectConsoleToStderr();
  const server = new McpServer({ name: options.name, version: options.version }, { instructions: options.instructions });
  options.register(server);
  const transport = new StdioServerTransport();
  const closed = new Promise<void>((resolve) => {
    process.stdin.once("end", () => resolve());
    process.stdin.once("close", () => resolve());
  });
  server.server.oninitialized = () => options.initialized?.();
  await server.connect(transport);
  server.server.onclose = () => process.stdin.destroy();
  process.stderr.write(`${options.name} mcp: serving on stdio\n`);
  await closed;
  await server.close().catch(() => undefined);
  process.exit(0);
}
