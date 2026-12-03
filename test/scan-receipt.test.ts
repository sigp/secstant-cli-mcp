import { expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { fixtureCli } from "./fixtures/cli";

const scanId = "scan_aaaaaaaa-2222-3333-4444-555555555555";
const commit = "a".repeat(40);
const repo = "acme/example";
const scope = ["--vendor", "user's files"];
const token = "fixture-private-token";
const quote = "est_eeeeeeee-1111-2222-3333-444444444444";
const responses = ["", `<html>${token}</html>`, "{}", '{"id":12}', '{"id":"  "}', '{"id":"aaaaaaaa"}', '{"id":"scan_aaaaaaaa"}', JSON.stringify({ id: scanId.replace("scan_", "est_") }), '{"id":"invalid!"}'];

for (const channel of ["cli", "mcp"] as const) {
  test.skipIf(process.platform === "win32")(`${channel} handles unusable estimate and paid scan receipts`, async () => {
    const home = mkdtempSync(join(tmpdir(), "secstant-receipt-"));
    const attempts: { key: string; body: unknown }[] = [];
    const accepted = new Set<string>();
    let responseBody = "";
    let status = 202;
    let account = "account-a";
    let estimatePosts = 0;
    let policyRequiresEstimate = false;
    let teams: { id: string; name: string; member: boolean }[] = [];
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(request) {
        const path = new URL(request.url).pathname;
        if (path.endsWith("/company")) return Response.json({ company: { id: account, name: "Acme", credits: { estimateRequired: policyRequiresEstimate } } });
        if (path.endsWith("/units")) return Response.json({ units: teams });
        if (path.endsWith("/estimates") && request.method === "POST") {
          estimatePosts++;
          return new Response(responseBody, { status });
        }
        if (path.endsWith("/scans") && request.method === "POST") {
          const key = request.headers.get("Idempotency-Key")!;
          const body = await request.json();
          attempts.push({ key, body });
          if (accepted.has(account + "/" + key)) return Response.json({ id: scanId, replayed: true });
          if (policyRequiresEstimate && !body.options.source_estimate_id) {
            return Response.json({ code: "estimate_required", message: "An estimate is required" }, { status: 422 });
          }
          if (status < 300) accepted.add(account + "/" + key);
          return new Response(responseBody, { status });
        }
        if (path.endsWith("/" + quote)) return Response.json({ id: quote, status: "completed", estimated_credits: 1 });
        if (path.endsWith("/" + scanId)) return Response.json({ id: scanId, status: "completed", findings: [] });
        return new Response(null, { status: 404 });
      },
    });
    const { wrapper, cwd, env, run, runPrinted } = fixtureCli(home, {
      env: { SECSTANT_GITHUB_TOKEN: token, SECSTANT_SERVICE: server.url.origin },
    });
    const mcp = new Client({ name: "receipt-test", version: "1" });
    async function cliResult(child: ReturnType<typeof run>) {
      return { result: await new Response(child.stdout).json(), exit: await child.exited };
    }
    async function call(args: Record<string, unknown>, name = "secstant_scan_start") {
      const reply = await mcp.callTool({ name, arguments: args });
      const item = (reply.content as { text: string }[])[0];
      return { result: JSON.parse(item.text), exit: reply.isError ? 1 : 0 };
    }
    try {
      if (channel === "mcp") await mcp.connect(new StdioClientTransport({ command: wrapper, args: ["mcp"], cwd, env }));
      const createEstimate = () => channel === "cli"
        ? cliResult(run(["estimate", "create", repo, "--deep-estimate", "--json"]))
        : call({ repository: repo, deep_estimate: true }, "secstant_estimate_create");
      async function cancelEstimate(id: string) {
        const cleared = channel === "cli"
          ? await cliResult(run(["estimate", "cancel", id, "--json"]))
          : await call({ estimate_id: id }, "secstant_estimate_cancel");
        expect(cleared.result).toMatchObject({ estimate_id: id, cancelled: true });
      }
      const estimateId = scanId.replace("scan_", "est_");
      for (const body of ["{}", "", "<html>accepted</html>", '{"id":"est_aaaaaaaa"}', JSON.stringify({ id: scanId })]) {
        estimatePosts = 0;
        responseBody = body;
        const invalid = await createEstimate();
        expect(invalid.exit).toBe(1);
        expect(invalid.result.code).toBe("submission_unknown");
        expect(invalid.result.error ?? invalid.result.message).toContain("check the estimate list before creating another");
        expect(invalid.result.scan_command).toBeUndefined();
        expect(invalid.result.scan_arguments).toBeUndefined();
        expect(estimatePosts).toBe(1);
      }
      for (const id of [estimateId, estimateId.slice(4).toUpperCase()]) {
        responseBody = JSON.stringify({ id });
        const valid = await createEstimate();
        expect(valid.exit).toBe(0);
        expect(valid.result.estimate_id).toBe(estimateId);
        if (channel === "cli") expect(valid.result.scan_command).toContain("--estimate " + estimateId);
        else expect(valid.result.scan_arguments.estimate_id).toBe(estimateId);
        await cancelEstimate(estimateId);
      }
      expect(attempts).toHaveLength(0);
      const start = (estimate?: string) => channel === "cli"
        ? cliResult(run(["scan", "start", repo, ...scope.map(s => "--scope=" + s), ...(estimate ? ["--estimate", estimate] : []), "--json"]))
        : call({ repository: repo, scope, estimate_id: estimate, idempotency_key: crypto.randomUUID() });
      for (const body of responses) {
        attempts.length = 0;
        accepted.clear();
        responseBody = body;
        const first = await start(quote);
        expect(first.exit).toBe(1);
        expect(first.result.code).toBe("submission_unknown");
        expect(attempts).toHaveLength(1);
        expect(attempts[0].body).toMatchObject({ scope: { access: { token } }, options: { source_estimate_id: quote } });
        expect(JSON.stringify(first.result)).not.toContain(token);
        expect(first.result.error ?? first.result.message).toContain("SECSTANT_GITHUB_TOKEN");
        const key = attempts[0].key;
        expect(key).toBeTruthy();
        let recovered;
        if (channel === "cli") {
          const command = first.result.error.split("Retry with: ")[1];
          expect(command).toContain("--idempotency-key " + key);
          recovered = await cliResult(runPrinted(command));
        } else {
          expect(first.result.scan_arguments).toMatchObject({ repository: repo, scope, ref: commit, account_id: "account-a", estimate_id: quote, idempotency_key: key });
          if (body === "{}") {
            account = "account-b";
            const switched = await call(first.result.scan_arguments);
            expect(switched.result.code).toBe("account_mismatch");
            expect(attempts).toHaveLength(1);
            account = "account-a";
          }
          recovered = await call(first.result.scan_arguments);
        }
        expect(recovered.exit).toBe(0);
        expect(recovered.result).toMatchObject({ scan_id: scanId, replayed: true });
        expect(attempts).toEqual([attempts[0], attempts[0]]);
        expect(accepted.size).toBe(1);
      }
      for (const fields of [
        { ref: commit, account_id: account },
        { ref: commit, idempotency_key: crypto.randomUUID() },
        { account_id: account, idempotency_key: crypto.randomUUID() },
      ]) {
        const writesBefore = attempts.length + estimatePosts;
        const invalid = channel === "cli"
          ? await cliResult(run(["scan", "start", repo, "--recover",
            ...(fields.ref ? ["--ref", fields.ref] : []),
            ...(fields.account_id ? ["--account-id", fields.account_id] : []),
            ...(fields.idempotency_key ? ["--idempotency-key", fields.idempotency_key] : []), "--json"]))
          : await call({ repository: repo, recover: true, ...fields });
        expect(invalid.result.code).toBe("invalid_argument");
        expect(attempts.length + estimatePosts).toBe(writesBefore);
      }
      // Follow the exact recovery instructions after the billing context changes.
      attempts.length = 0;
      accepted.clear();
      estimatePosts = 0;
      responseBody = "{}";
      const unclear = await start();
      expect(unclear.result.code).toBe("submission_unknown");
      const retry = () => channel === "cli"
        ? cliResult(runPrinted(unclear.result.error.split("Retry with: ")[1]))
        : call(unclear.result.scan_arguments);
      account = "account-b";
      expect((await retry()).result.code).toBe("account_mismatch");
      account = "account-a";
      teams = [{ id: "new-team", name: "Core", member: true }];
      expect((await retry()).result.code).toBe("team_mismatch");
      expect(attempts).toHaveLength(1);
      teams = [];
      policyRequiresEstimate = true;
      expect((await retry()).result).toMatchObject({ scan_id: scanId, replayed: true });
      expect(attempts).toEqual([attempts[0], attempts[0]]);
      expect(accepted.size).toBe(1);
      expect(estimatePosts).toBe(0);

      // A lost request can also mean the server has no scan under this key.
      accepted.clear();
      const missing = await retry();
      expect(missing.result).toMatchObject({ status: 422, code: "estimate_required" });
      expect(attempts).toEqual([attempts[0], attempts[0], attempts[0]]);
      expect(accepted.size).toBe(0);
      expect(estimatePosts).toBe(0);
      policyRequiresEstimate = false;

      responseBody = JSON.stringify({ id: quote });
      const saved = await createEstimate();
      teams = [{ id: "new-team", name: "Core", member: true }];
      const drifted = channel === "cli" ? await cliResult(runPrinted(saved.result.scan_command)) : await call(saved.result.scan_arguments);
      expect(drifted.result.code).toBe("team_mismatch");
      await cancelEstimate(quote);
      const withTeam = await createEstimate();
      expect(withTeam.exit).toBe(0);
      teams = [{ id: "different-id", name: "new-team", member: true }];
      const renamed = channel === "cli" ? await cliResult(runPrinted(withTeam.result.scan_command)) : await call(withTeam.result.scan_arguments);
      expect(renamed.result.code).toBe("team_mismatch");
      await cancelEstimate(quote);
      expect(attempts).toHaveLength(3);
      teams = [];

      for (const id of [scanId, scanId.slice(5).toUpperCase()]) {
        attempts.length = 0;
        responseBody = JSON.stringify({ id });
        const valid = await start();
        expect(valid.exit).toBe(0);
        expect(valid.result.scan_id).toBe(scanId);
        const read = channel === "cli"
          ? await cliResult(run(["scan", "show", valid.result.scan_id, "--json"]))
          : await call({ scan_id: valid.result.scan_id }, "secstant_scan_get");
        expect(read.exit).toBe(0);
        expect(read.result.status).toBe("completed");
        expect(attempts).toHaveLength(1);
      }
      status = 403;
      responseBody = JSON.stringify({ code: "forbidden", message: "scan forbidden" });
      const denied = await start();
      expect(denied.exit).toBe(1);
      expect(denied.result.status).toBe(403);
      expect(denied.result.code).toBe("forbidden");
    } finally {
      await mcp.close();
      server.stop(true);
      rmSync(home, { recursive: true, force: true });
    }
  }, 30000);
}
