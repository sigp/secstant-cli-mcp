import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fixtureCli } from "./fixtures/cli";

for (const phase of ["required estimate", "scan submission", "scan status"] as const) {
  const kind = phase === "required estimate" ? "estimate" : "scan";
  test.skipIf(process.platform === "win32")(`Ctrl-C during ${phase} prints one recovery command`, async () => {
    const id = (kind === "scan" ? "scan_" : "est_") + "11111111-2222-3333-4444-555555555555";
    const home = mkdtempSync(join(tmpdir(), "secstant-wait-"));
    const reading = Promise.withResolvers<void>();
    const submissions: string[] = [];
    const scanWrites = new Map<string, unknown>();
    let completed = false;
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(request) {
        const path = new URL(request.url).pathname;
        if (path === "/portal/v1/company") return Response.json({ company: { id: "account-a", name: "Acme", credits: { estimateRequired: kind === "estimate" } } });
        if (path.endsWith("/units")) return Response.json({ units: [] });
        if (request.method === "POST") {
          submissions.push(path);
          if (path.endsWith("/scans")) {
            const key = request.headers.get("Idempotency-Key")!;
            const body = await request.json();
            if (scanWrites.has(key)) {
              expect(body).toEqual(scanWrites.get(key));
              return Response.json({ id, replayed: true });
            }
            scanWrites.set(key, body);
            if (kind === "estimate") return Response.json({ id: "scan_22222222-2222-3333-4444-555555555555" });
            if (phase === "scan submission" && !completed) {
              reading.resolve();
              return new Promise<Response>((resolve) => request.signal.addEventListener("abort", () => resolve(new Response(null, { status: 499 }))));
            }
          }
          return Response.json({ id });
        }
        if (path.endsWith("/" + id)) {
          reading.resolve();
          return Response.json({ id, status: completed ? "completed" : kind === "estimate" ? "processing" : "running", findings: [] });
        }
        return new Response(null, { status: 404 });
      },
    });
    const url = server.url.origin;
    const { run, runPrinted } = fixtureCli(home, { timeout: 4_000 });
    const scopes = phase === "scan submission" ? ["--scope=--vendor", "--scope", "user's files"] : ["--scope", "src"];
    const start = run(["scan", "start", "acme/example", ...scopes, "--deep-estimate", "--wait", "--json", "--service", url]);
    try {
      const stderr = new Response(start.stderr).text();
      await Promise.race([reading.promise, start.exited.then(async (code) => { throw new Error(`CLI exited ${code}: ${await stderr}`); })]);
      start.kill("SIGINT");
      expect(await start.exited).toBe(130);
      expect(await new Response(start.stdout).text()).toBe("");
      const output = await stderr;
      const commands = output.split("\n").filter((line) => line.startsWith("secstant "));
      expect(commands).toHaveLength(1);
      if (phase === "scan submission") {
        expect(commands[0]).toContain("--idempotency-key " + [...scanWrites.keys()][0]);
        expect(commands[0]).toContain(" --scope=--vendor ");
        expect(commands[0]).toContain("--ref " + "a".repeat(40));
        expect(commands[0]).toContain("--service " + url);
      } else {
        expect(commands[0]).toBe(`secstant ${kind} show ${id} --wait --service ${url}`);
      }
      completed = true;
      const resume = runPrinted(commands[0]);
      expect(await resume.exited).toBe(0);
      const result = await new Response(resume.stdout).json();
      if (phase === "scan submission") {
        expect(result).toMatchObject({ scan_id: id, replayed: true });
        expect(submissions).toHaveLength(2);
        expect(scanWrites.size).toBe(1);
      } else {
        expect(result).toMatchObject({ id, status: "completed" });
        expect(submissions).toEqual([`/portal/v1/company/${kind}s`]);
      }
      if (phase === "required estimate") {
        const next = runPrinted(result.scan_command);
        expect(await next.exited).toBe(0);
        expect(await new Response(next.stdout).json()).toMatchObject({ estimate_id: id, scan_id: "scan_22222222-2222-3333-4444-555555555555" });
        expect([...scanWrites.values()]).toMatchObject([{ options: { source_estimate_id: id } }]);
      }
    } finally {
      start.kill();
      await start.exited;
      await server.stop(true);
      rmSync(home, { recursive: true, force: true });
    }
  });
}

test.skipIf(process.platform === "win32")("printed scan commands follow the same job on its service", async () => {
  const id = "scan_11111111-2222-3333-4444-555555555555";
  const home = mkdtempSync(join(tmpdir(), "secstant-scan-hints-"));
  const { run, runPrinted } = fixtureCli(home, { timeout: 25_000 });
  let replayed = false;
  let refuseRead = false;
  let refusePost = false;
  let readsBeforeFindings = 0;
  const posts: { key: string | null; body: string }[] = [];
  const server = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      const path = new URL(request.url).pathname;
      if (path === "/portal/v1/company") return Response.json({ company: { id: "account-a", name: "Acme" } });
      if (path.endsWith("/units")) return Response.json({ units: [] });
      if (request.method === "POST" && path.endsWith("/scans")) {
        posts.push({ key: request.headers.get("Idempotency-Key"), body: await request.text() });
        if (refusePost) return new Response(null, { status: 500 });
        return Response.json({ id, replayed });
      }
      if (path.endsWith("/" + id)) {
        if (readsBeforeFindings > 0) {
          readsBeforeFindings--;
          return Response.json({ id, status: "completed" });
        }
        if (refuseRead) return new Response(null, { status: 403 });
        return Response.json({ id, status: "completed", findings: [{ severity: "high", title: "Example", details: [] }] });
      }
      return new Response(null, { status: 404 });
    },
  });
  const start = (...options: string[]) => run(["scan", "start", "acme/example", "--service", server.url.origin, ...options]);
  function hint(output: string, label: string): string {
    const line = output.split("\n").find(line => line.includes(label));
    expect(line).toBeDefined();
    const command = line!.slice(line!.indexOf(label) + label.length).trim();
    expect(command).toContain(id);
    expect(command).toContain("--service " + server.url.origin);
    return command;
  }
  async function follow(command: string, json = true) {
    const child = runPrinted(command, json);
    expect(await child.exited).toBe(0);
    return new Response(child.stdout).text();
  }
  try {
    const fresh = start();
    expect(await fresh.exited).toBe(0);
    const monitor = hint(await new Response(fresh.stdout).text(), "Monitor it with:");
    const findings = await follow(monitor, false);
    expect(JSON.parse(await follow(hint(findings, "One finding in full:")))).toMatchObject({ scan_id: id, title: "Example" });
    expect(JSON.parse(await follow(hint(findings, "All findings:")))).toMatchObject({ scan_id: id, finding_count: 1 });

    replayed = true;
    const replay = start();
    expect(await replay.exited).toBe(0);
    const view = hint(await new Response(replay.stdout).text(), "View the result with:");
    expect(JSON.parse(await follow(view))).toMatchObject({ id, status: "completed" });

    readsBeforeFindings = 2;
    const processing = start();
    expect(await processing.exited).toBe(0);
    const message = await new Response(processing.stdout).text();
    expect(message).toContain("waiting for findings");
    const wait = hint(message, "Monitor it with:");
    expect(wait).toContain("--wait");
    expect(JSON.parse(await follow(wait))).toMatchObject({ id, status: "completed", findings: [{ title: "Example" }] });

    refuseRead = true;
    const failed = start("--wait");
    expect(await failed.exited).toBe(1);
    const resume = hint(await new Response(failed.stderr).text(), "follow it with:");
    refuseRead = false;
    expect(JSON.parse(await follow(resume))).toMatchObject({ id, status: "completed" });

    refusePost = true;
    const unknown = run(["scan", "start", "acme/example", "--scope=src"], server.url.origin);
    expect(await unknown.exited).toBe(1);
    const error = await new Response(unknown.stderr).text();
    expect(error).toContain("it may have been started");
    expect(error).not.toContain("The scan may have been accepted");
    expect(error).toContain(" --scope=src ");
    expect(posts).toHaveLength(5);
    refusePost = false;
    const retry = runPrinted(error.split("Retry with: ")[1].trim(), true, "http://127.0.0.1:1");
    expect(await retry.exited).toBe(0);
    expect(await new Response(retry.stdout).json()).toMatchObject({ scan_id: id, replayed: true });
    expect(posts).toHaveLength(6);
    expect(posts[4].key).toBeTruthy();
    expect(posts[5]).toEqual(posts[4]);
  } finally {
    await server.stop(true);
    rmSync(home, { recursive: true, force: true });
  }
}, 30_000);

test.skipIf(process.platform === "win32")("both pending-findings errors print a working wait command on the selected service", async () => {
  const home = mkdtempSync(join(tmpdir(), "secstant-pending-findings-"));
  const { run, runPrinted } = fixtureCli(home, { timeout: 25_000 });
  const reads = new Map<string, number>();
  const server = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    fetch(request) {
      const match = /^\/portal\/v1\/company\/scans\/(scan_[a-f0-9-]+)$/.exec(new URL(request.url).pathname);
      if (request.method !== "GET" || !match) return new Response(null, { status: 404 });
      const id = match[1];
      const count = (reads.get(id) ?? 0) + 1;
      reads.set(id, count);
      return Response.json(count < 3 ? { id, status: "running" } : { id, status: "completed", findings: [] });
    },
  });
  try {
    const results = await Promise.all(["findings", "show"].map(async action => {
      const id = "scan_" + crypto.randomUUID();
      const cli = run(["scan", action, id, ...(action === "show" ? ["--finding", "1"] : []), "--service", server.url.origin]);
      expect(await cli.exited).toBe(1);
      const message = await new Response(cli.stderr).text();
      const hint = /wait for it with: ([^\n]+)/.exec(message)?.[1];
      expect(hint).toBe(`secstant scan show ${id} --wait --service ${server.url.origin}`);
      const wait = runPrinted(hint!);
      const code = await wait.exited;
      return { code, id, stdout: await new Response(wait.stdout).text() };
    }));
    for (const { code, id, stdout } of results) {
      expect(code).toBe(0);
      expect(JSON.parse(stdout)).toMatchObject({ id, status: "completed" });
      expect(reads.get(id)).toBe(3);
    }
  } finally {
    await server.stop(true);
    rmSync(home, { recursive: true, force: true });
  }
}, 30_000);

for (const [kind, reference] of [["scan", "12345678"], ["estimate", "12345678"], ["estimate", ""]] as const) {
  test.skipIf(process.platform === "win32")(`Ctrl-C during ${kind} ${reference ? "prefix" : "latest"} lookup prints a working resume command`, async () => {
    const prefix = "12345678";
    const id = (kind === "scan" ? "scan_" : "est_") + prefix + "-2222-3333-4444-555555555555";
    const home = mkdtempSync(join(tmpdir(), "secstant-history-wait-"));
    const { run, runPrinted } = fixtureCli(home, { timeout: 4_000 });
    const reading = Promise.withResolvers<void>();
    const history = "/portal/v1/company/" + kind + "s";
    const requests: string[] = [];
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      fetch(request) {
        const path = new URL(request.url).pathname;
        requests.push(request.method + " " + path);
        if (path === history) {
          if (requests.length === 1) {
            reading.resolve();
            return new Promise<Response>(resolve => request.signal.addEventListener("abort", () => resolve(new Response(null, { status: 499 }))));
          }
          return Response.json({ [kind + "s"]: [{ id }] });
        }
        if (path === history + "/" + id) return Response.json({ id, status: "completed", findings: [] });
        return new Response(null, { status: 404 });
      },
    });
    const child = run([kind, "show", ...(reference ? [reference] : []), "--wait", "--service", server.url.origin]);
    try {
      await Promise.race([reading.promise, child.exited.then(code => { throw new Error("CLI exited during setup: " + code); })]);
      child.kill("SIGINT");
      const code = await child.exited;
      const output = await new Response(child.stderr).text();
      const hints = output.split("\n").filter(line => line.startsWith("secstant "));
      expect(hints).toEqual([`secstant ${kind} show${reference ? " " + reference : ""} --wait --service ${server.url.origin}`]);
      if (!reference) expect(output).toContain("latest estimate again");
      expect(code).toBe(130);
      const resumed = runPrinted(hints[0]);
      expect(await resumed.exited).toBe(0);
      expect(await new Response(resumed.stdout).json()).toMatchObject({ id, status: "completed" });
      expect(requests).toEqual(["GET " + history, "GET " + history, "GET " + history + "/" + id]);
    } finally {
      child.kill();
      await server.stop(true);
      rmSync(home, { recursive: true, force: true });
    }
  });
}

for (const source of ["estimate create", "estimate show"]) {
  test.skipIf(process.platform === "win32")(`the paid command printed by ${source} keeps its quote after local history changes`, async () => {
    const home = mkdtempSync(join(tmpdir(), "secstant-quote-"));
    // The limit only stops a hung command. On a busy machine, start-up alone has taken close to 4 seconds.
    const { run, runPrinted } = fixtureCli(home, { timeout: 15_000 });
    const quote = "est_aaaaaaaa-1111-2222-3333-444444444444";
    const otherQuote = quote.slice(0, -1) + "5";
    const head = "c".repeat(40);
    const base = "b".repeat(40);
    const submitted: unknown[] = [];
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(request) {
        const path = new URL(request.url).pathname;
        if (path.endsWith("/company")) return Response.json({ company: { id: "account-a", name: "Acme" } });
        if (path.endsWith("/units")) return Response.json({ units: [
          { id: "team-1", name: "Core", member: true }, { id: "team-2", name: "Labs", member: true },
        ] });
        if (path.endsWith("/estimates") && request.method === "POST") return Response.json({ id: quote });
        if (path.endsWith("/estimates/" + quote)) return Response.json({ id: quote, status: "completed", estimated_cost_usd: 1 });
        if (path.endsWith("/estimates/" + otherQuote)) return Response.json({ id: otherQuote, status: "completed", estimated_cost_usd: 50 });
        if (path.endsWith("/scans") && request.method === "POST") {
          submitted.push(await request.json());
          return Response.json({ id: "scan_" + crypto.randomUUID() });
        }
        return new Response(null, { status: 404 });
      },
    });
    const url = server.url.origin;
    const cli = (...args: string[]) => run([...args, "--service", url]);
    try {
      const create = cli("estimate", "create", "acme/example", "--ref", head, "--base", base, "--team", "Core", "--scope=--vendor", "--scope", "user's files", "--wait");
      expect(await create.exited).toBe(0);
      const output = source === "estimate create" ? create : cli("estimate", "show", quote);
      expect(await output.exited).toBe(0);
      const command = /Start the scan: +(.+)/.exec(await new Response(output.stdout).text())?.[1];
      expect(command).toBeDefined();

      const manual = cli("scan", "start", "--estimate", "aaaaaaaa");
      expect(await manual.exited).toBe(0);
      expect(submitted.pop()).toMatchObject({ options: { source_estimate_id: quote } });

      const jobs = join(home, "config", "secstant", "jobs.json");
      const original = JSON.parse(readFileSync(jobs, "utf8"))[url].find((entry: { id: string }) => entry.id === quote);
      expect(original).toBeDefined();
      const collision = { ...original, id: otherQuote, scope: ["contracts"] };
      const evicted = Array.from({ length: 49 }, (_, i) => ({
        ...original, id: "est_bbbbbbbb-1111-2222-3333-" + String(i).padStart(12, "0"),
      }));
      for (const history of [[collision, ...evicted], [original, collision], []]) {
        if (history.length) writeFileSync(jobs, JSON.stringify({ [url]: history }));
        else rmSync(jobs);
        const start = runPrinted(command!);
        expect(await start.exited).toBe(0);
        expect(await new Response(start.stdout).json()).toMatchObject({ estimate_id: quote, estimated_cost_usd: 1 });
        expect(submitted.at(-1)).toMatchObject({
          scope: { repositories: [{ name: "acme/example", commit_sha: head, base_commit_sha: base, files: [{ path: "--vendor" }, { path: "user's files" }] }] },
          options: { source_estimate_id: quote, team_id: "team-1" },
        });
      }
      expect(submitted).toHaveLength(3);
      // A partial cache entry identifies the quote but cannot reconstruct the scan.
      writeFileSync(jobs, JSON.stringify({ [url]: [{ id: quote }] }));
      const incomplete = cli("estimate", "show", quote, "--json");
      expect(await incomplete.exited).toBe(0);
      expect(await new Response(incomplete.stdout).json()).toMatchObject({ id: quote, status: "completed", scan_command: null });
    } finally {
      await server.stop(true);
      rmSync(home, { recursive: true, force: true });
    }
  }, 30_000);
}

test.skipIf(process.platform === "win32")("upgraded and current cached quotes bind both forms of scan start to the quote owner", async () => {
  const home = mkdtempSync(join(tmpdir(), "secstant-quote-owner-"));
  // The limit only stops a hung command. On a busy machine, start-up alone has taken close to 4 seconds.
  const { run, runPrinted } = fixtureCli(home, { timeout: 15_000 });
  const head = "a".repeat(40);
  const quote = "est_aaaaaaaa-1111-2222-3333-444444444444";
  let account = "account-a";
  const submitted: string[] = [];
  const server = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    fetch(request) {
      const path = new URL(request.url).pathname;
      if (path.endsWith("/company")) return Response.json({ company: { id: account, name: "Fixture" } });
      if (path.endsWith("/units")) return Response.json({ units: [] });
      if (path.endsWith("/estimates") && request.method === "POST") return Response.json({ id: quote });
      if (path.endsWith("/estimates/" + quote) && account === "account-a") return Response.json({ id: quote, status: "completed" });
      if (path.endsWith("/scans") && request.method === "POST") {
        submitted.push(account);
        return Response.json({ id: "scan_" + crypto.randomUUID() });
      }
      return new Response(null, { status: 404 });
    },
  });
  const url = server.url.origin;
  const cli = (...args: string[]) => run([...args, "--json", "--service", url]);
  try {
    expect(await cli("estimate", "create", "acme/example", "--ref", head, "--deep-estimate").exited).toBe(0);
    const explicit = ["scan", "start", "acme/example", "--ref", head, "--estimate", quote];
    const shorthand = ["scan", "start", "--estimate", "aaaaaaaa"];
    account = "account-b";
    for (const args of [explicit, [...explicit, "--account-id", account], shorthand]) {
      const refused = cli(...args);
      expect(await refused.exited).not.toBe(0);
      expect(await new Response(refused.stdout).json()).toMatchObject({ code: "account_mismatch" });
    }
    account = "account-a";
    const jobs = join(home, "config", "secstant", "jobs.json");
    const legacy = JSON.parse(readFileSync(jobs, "utf8"))[url][0];
    delete legacy.accountId;
    writeFileSync(jobs, JSON.stringify({ [url]: [legacy] }));
    const show = cli("estimate", "show", quote);
    expect(await show.exited).toBe(0);
    const { scan_command } = await new Response(show.stdout).json();
    expect(scan_command).toContain("--account-id account-a");
    account = "account-b";
    const refused = runPrinted(scan_command);
    expect(await refused.exited).not.toBe(0);
    expect(await new Response(refused.stdout).json()).toMatchObject({ code: "account_mismatch" });
    for (const args of [explicit, shorthand]) {
      // A killed command also exits nonzero and sends nothing, so require the refusal itself.
      const denied = cli(...args);
      expect(await denied.exited).toBe(1);
      expect(await new Response(denied.stdout).json()).toMatchObject({ status: 404 });
    }
    expect(submitted).toEqual([]);
    account = "account-a";
    expect(await cli(...shorthand).exited).toBe(0);
    expect(await runPrinted(scan_command).exited).toBe(0);
    expect(submitted).toEqual([account, account]);
  } finally {
    await server.stop(true);
    rmSync(home, { recursive: true, force: true });
  }
}, 30_000);

test.skipIf(process.platform === "win32")("scan start submits nothing until its estimate has completed", async () => {
  const home = mkdtempSync(join(tmpdir(), "secstant-unfinished-quote-"));
  const { run, runPrinted } = fixtureCli(home);
  const estimateId = "est_aaaaaaaa-1111-2222-3333-444444444444";
  let status = "processing";
  const keys = new Set<string>();
  const service = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    fetch(request) {
      const path = new URL(request.url).pathname;
      if (path.endsWith("/company")) return Response.json({ company: { id: "a", name: "Acme" } });
      if (path.endsWith("/units")) return Response.json({ units: [] });
      if (path.endsWith("/estimates")) return Response.json({ id: estimateId });
      if (path.endsWith("/" + estimateId)) {
        return status === "unavailable" ? new Response(null, { status: 404 }) : Response.json({ id: estimateId, status, estimated_credits: 3 });
      }
      if (path.endsWith("/scans") && request.method === "POST") {
        const key = request.headers.get("Idempotency-Key")!;
        const replayed = keys.has(key);
        keys.add(key);
        return Response.json({ id: "scan_" + key, replayed });
      }
      return new Response(null, { status: 404 });
    },
  });
  async function cli(...args: string[]) {
    const child = run([...args, "--json"], service.url.origin);
    const code = await child.exited;
    return { code, result: await new Response(child.stdout).json() };
  }
  const start = ["scan", "start", "--estimate", "aaaaaaaa"];
  try {
    await cli("estimate", "create", "acme/example", "--deep-estimate");
    const early = await cli(...start);
    expect(early).toMatchObject({ code: 1, result: { code: "estimate_pending" } });
    status = "completed";
    expect(await runPrinted(early.result.error.slice(early.result.error.indexOf("secstant estimate show"))).exited).toBe(0);
    expect(keys.size).toBe(0);
    const started = await cli(...start);
    expect(started).toMatchObject({ code: 0, result: { replayed: false, estimated_credits: 3 } });
    status = "unavailable";
    const key = started.result.idempotency_key;
    expect(await cli(...start, "--account-id", "a", "--idempotency-key", key)).toMatchObject({ code: 0, result: { replayed: true } });
    expect(keys.size).toBe(1);
  } finally {
    await service.stop(true);
    rmSync(home, { recursive: true, force: true });
  }
}, 30_000);

test.skipIf(process.platform === "win32")("pending and show commands recover the same quoted scan after a lost receipt", async () => {
  const home = mkdtempSync(join(tmpdir(), "secstant-quote-retry-"));
  const { run, runPrinted } = fixtureCli(home);
  const estimateId = "est_aaaaaaaa-1111-2222-3333-444444444444";
  const scanId = "scan_bbbbbbbb-1111-2222-3333-444444444444";
  const posts: { key: string | null; body: string }[] = [];
  const service = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      const path = new URL(request.url).pathname;
      if (path.endsWith("/company")) return Response.json({ company: { id: "a", name: "Acme" } });
      if (path.endsWith("/units")) return Response.json({ units: [] });
      if (path.endsWith("/estimates")) return Response.json({ id: estimateId });
      if (path.endsWith("/" + estimateId)) return Response.json({ id: estimateId, status: "completed" });
      if (path.endsWith("/scans") && request.method === "POST") {
        posts.push({ key: request.headers.get("Idempotency-Key"), body: await request.text() });
        return posts.length === 1 ? new Response(null, { status: 500 }) : Response.json({ id: scanId, replayed: posts[0].key === posts[1].key });
      }
      if (path.endsWith("/" + scanId)) return Response.json({ id: scanId, status: "completed" });
      return new Response(null, { status: 404 });
    },
  });
  async function cli(...args: string[]) {
    const child = run([...args, "--json"], service.url.origin);
    await child.exited;
    return new Response(child.stdout).json();
  }
  try {
    await cli("estimate", "create", "acme/example", "--deep-estimate", "--scope=src");
    const lost = await cli("scan", "start", "--estimate", estimateId);
    expect(lost.code).toBe("submission_unknown");
    const pending = await cli("estimate", "create", "acme/example");
    expect(pending.code).toBe("pending_estimate");
    expect(pending.scan_command).toContain("--idempotency-key " + posts[0].key);
    expect(pending.scan_command).toContain("--service " + service.url.origin);
    expect((await cli("estimate", "show", estimateId)).scan_command).toBe(pending.scan_command);
    const replay = runPrinted(pending.scan_command);
    expect(await replay.exited).toBe(0);
    expect(await new Response(replay.stdout).json()).toMatchObject({ scan_id: scanId, replayed: true });
    expect(posts).toHaveLength(2);
    expect(posts[1]).toEqual(posts[0]);
  } finally {
    await service.stop(true);
    rmSync(home, { recursive: true, force: true });
  }
});

test.skipIf(process.platform === "win32")("the printed cancel command clears the estimate on its original service", async () => {
  const home = mkdtempSync(join(tmpdir(), "secstant-cancel-service-"));
  const { run, runPrinted } = fixtureCli(home);
  const id = "est_aaaaaaaa-1111-2222-3333-444444444444";
  function fetch(request: Request) {
    const path = new URL(request.url).pathname;
    if (path.endsWith("/company")) return Response.json({ company: { id: "a", name: "Acme" } });
    if (path.endsWith("/units")) return Response.json({ units: [] });
    if (path.endsWith("/estimates")) return Response.json({ id });
    if (path.endsWith("/" + id)) return Response.json({ id, status: "completed" });
    return new Response(null, { status: 404 });
  }
  const a = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch });
  const b = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch });
  async function cli(service: string, ...args: string[]) {
    const child = run([...args, "--json"], service);
    await child.exited;
    return new Response(child.stdout).json();
  }
  try {
    for (const service of [a, b]) await cli(service.url.origin, "estimate", "create", "acme/example", "--deep-estimate");
    const pending = await cli(a.url.origin, "estimate", "create", "acme/example");
    expect(pending.code).toBe("pending_estimate");
    const cancel = runPrinted(pending.cancel_command, true, b.url.origin);
    expect(await cancel.exited).toBe(0);
    expect(await new Response(cancel.stdout).json()).toEqual({ estimate_id: id, cancelled: true });
    expect((await cli(a.url.origin, "estimate", "cancel", id)).cancelled).toBe(false);
    expect((await cli(b.url.origin, "estimate", "cancel", id)).cancelled).toBe(true);
  } finally {
    await a.stop(true);
    await b.stop(true);
    rmSync(home, { recursive: true, force: true });
  }
});
