import { afterAll, afterEach, describe, expect, spyOn, test } from "bun:test";
import { chownSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { io, readJsonEntry, withEntry, withoutEntry, writeJsonFile, type JsonEntryLocation } from "../src/service/json-entry";

const root = mkdtempSync(join(tmpdir(), "secstant-json-entry-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

const spies: { mockRestore(): void }[] = [];
afterEach(() => spies.splice(0).forEach((made) => made.mockRestore()));

function spy<K extends keyof typeof io>(target: typeof io, name: K) {
  const made = spyOn(target, name);
  spies.push(made);
  return made;
}

function siblings(location: JsonEntryLocation): string[] {
  return readdirSync(dirname(location.path));
}

const ENTRY = { command: "/opt/secstant", args: ["mcp"] };
const COMPACT = '"secstant":{"command":"/opt/secstant","args":["mcp"]}';

function at(content: string | null, comments = true): JsonEntryLocation {
  const path = join(mkdtempSync(join(root, "file-")), "mcp.json");
  if (content !== null) writeFileSync(path, content);
  return { path, key: "servers", name: "secstant", comments };
}

function added(content: string | null, comments = true): string {
  const location = at(content, comments);
  return withEntry(readJsonEntry(location), location, ENTRY);
}

function removed(content: string, comments = true): string {
  const location = at(content, comments);
  return withoutEntry(readJsonEntry(location), location);
}

function pretty(indent: string, unit: string, eol = "\n"): string {
  return `"secstant": ${JSON.stringify(ENTRY, null, unit).replaceAll("\n", eol + indent)}`;
}

describe("adding one entry to a JSON file", () => {
  test("keeps every other byte, and removing the entry restores the file", () => {
    const files = [
      `{\n  "big": 12345678901234567890,\n  "ratio": 1.0,\n  "servers": {\n    "b": {"n":1.0,  "z": 1e3}, // about b\n    "a": { "command": "x" }\n  },\n  "last": [1,2]\n}\n`,
      `{\n\t"servers": {\n\t\t"a": {}\n\t},\n\t"inputs": []\n}`,
      `{\r\n    "servers": {\r\n        "a": {"x":  "\\u00e9"}\r\n    }\r\n}\r\n`,
      `\uFEFF{"servers":{"a":{"command":"x"}},"n":1.0}`,
    ];
    for (const content of files) {
      const text = added(content);
      expect(text).toContain('"secstant"');
      expect(removed(text)).toBe(content);
      const insertedAt = [...text].findIndex((character, index) => character !== [...content][index]);
      expect(text.startsWith(content.slice(0, insertedAt))).toBe(true);
      expect(text.endsWith(content.slice(insertedAt))).toBe(true);
    }
  });

  test("follows the indentation and line ends of the file", () => {
    expect(added('{\n\t"servers": {\n\t\t"a": {}\n\t}\n}\n')).toBe(`{\n\t"servers": {\n\t\t"a": {},\n\t\t${pretty("\t\t", "\t")}\n\t}\n}\n`);
    expect(added('{\r\n    "servers": {}\r\n}\r\n')).toBe(`{\r\n    "servers": {\r\n        ${pretty("        ", "    ", "\r\n")}\r\n    }\r\n}\r\n`);
    expect(added('{"servers":{}}')).toBe(`{"servers":{${COMPACT}}}`);
    expect(added('{"n":1.0}')).toBe(`{"n":1.0,"servers":{${COMPACT}}}`);
  });

  test("handles missing, empty and comment-only files and trailing commas", () => {
    const whole = `${JSON.stringify({ servers: { secstant: ENTRY } }, null, 2)}\n`;
    expect(added(null)).toBe(whole);
    expect(added("", false)).toBe(whole);
    expect(added("\uFEFF \n", false)).toBe(`\uFEFF${whole}`);
    expect(added("// mine\n")).toBe(`${whole}// mine\n`);
    expect(added("{}")).toBe(whole.trimEnd());
    expect(added('{\n  "servers": {\n    "a": {},\n  },\n}\n')).toBe(`{\n  "servers": {\n    "a": {},\n    ${pretty("    ", "  ")},\n  },\n}\n`);
  });
});

describe("removing one entry from a JSON file", () => {
  test("keeps the comments and entries around it", () => {
    const line = '"secstant": {"command":"x"}';
    const cases: [string, string][] = [
      [`{\n  "servers": {\n    "a": {}, // about a\n    ${line}\n  }\n}`, `{\n  "servers": {\n    "a": {} // about a\n  }\n}`],
      [`{\n  "servers": {\n    // first\n    ${line},\n    // about b\n    "b": {}\n  }\n}`, `{\n  "servers": {\n    // first\n    // about b\n    "b": {}\n  }\n}`],
      [`{\n  "servers": {\n    "a": {}, // about a\n    ${line} }\n}`, `{\n  "servers": {\n    "a": {} // about a\n     }\n}`],
      [`{\n  "servers": {\n    "a": {},\n    ${line}, // ours\n  }\n}`, `{\n  "servers": {\n    "a": {},\n    // ours\n  }\n}`],
      [`{"servers":{"a":1.0,${line},"b":2}}`, `{"servers":{"a":1.0,"b":2}}`],
      [`{"servers":{"a":1.0,${line}}}`, `{"servers":{"a":1.0}}`],
      [`{"servers":{${line}, "b":2}}`, `{"servers":{"b":2}}`],
      [`{"servers":{${line}}}`, `{"servers":{}}`],
    ];
    for (const [before, after] of cases) expect(removed(before)).toBe(after);
  });
});

describe("a file that cannot be edited safely", () => {
  test("is refused when keys are repeated or its text is not valid", () => {
    for (const content of ['{"servers":{},"servers":{}}', '{"servers":{"secstant":{},"secstant":{}}}', '{"servers":{}', "[]", "null", '{"servers":[]}']) {
      expect(() => readJsonEntry(at(content))).toThrow();
    }
    expect(() => readJsonEntry(at("{ // no\n}", false))).toThrow();
    expect(() => readJsonEntry(at('{"servers":{},}', false))).toThrow();
    const invalid = at("{}");
    writeFileSync(invalid.path, Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]));
    expect(() => readJsonEntry(invalid)).toThrow();
  });

  test("a failed replacement leaves the file and no temporary file", () => {
    const location = at("{}");
    const file = readJsonEntry(location);
    spy(io, "renameSync").mockImplementation(() => {
      throw new Error("rename refused");
    });
    expect(() => writeJsonFile(file, '{"a":1}')).toThrow("rename refused");
    expect(readFileSync(location.path, "utf8")).toBe("{}");
    expect(siblings(location)).toEqual(["mcp.json"]);
  });

  test("a target that became a directory is refused", () => {
    const location = at(null);
    const file = readJsonEntry(location);
    mkdirSync(location.path);
    expect(() => writeJsonFile(file, "{}")).toThrow("is not a regular file");
    expect(siblings(location)).toEqual(["mcp.json"]);
  });

  test("a file changed or created since it was read is left as it is", () => {
    for (const [before, inPlace] of [["{}", false], ["{}", true], [null, false]] as const) {
      const location = at(before);
      const file = readJsonEntry(location);
      if (inPlace) spy(io, "uid").mockReturnValue(-1);
      writeFileSync(location.path, '{"theirs":1}');
      expect(() => writeJsonFile(file, '{"ours":1}')).toThrow("another program changed it at the same time, try again");
      expect(readFileSync(location.path, "utf8")).toBe('{"theirs":1}');
      expect(siblings(location)).toEqual(["mcp.json"]);
    }
  });

  test("a refused file leaves no descriptor open", () => {
    const location = at(null);
    mkdirSync(location.path);
    const open = () => readdirSync("/dev/fd").length;
    const before = open();
    for (let attempt = 0; attempt < 20; attempt += 1) expect(() => readJsonEntry(location)).toThrow("is not a regular file");
    expect(open()).toBeLessThan(before + 20);
  });

  test("a change that keeps the length is noticed", () => {
    for (const inPlace of [false, true]) {
      const location = at('{"a":1}');
      const file = readJsonEntry(location);
      if (inPlace) spy(io, "uid").mockReturnValue(-1);
      writeFileSync(location.path, '{"b":1}');
      expect(() => writeJsonFile(file, '{"ours":1}')).toThrow("try again");
      expect(readFileSync(location.path, "utf8")).toBe('{"b":1}');
    }
  });

  test("a pipe that replaces the file during the write is refused without blocking", async () => {
    const script = join(mkdtempSync(join(root, "script-")), "swap.ts");
    writeFileSync(
      script,
      `import { rmSync, writeSync } from "node:fs";
import { io, readJsonEntry, writeJsonFile } from ${JSON.stringify(resolve(import.meta.dir, "../src/service/json-entry"))};
const [path, step] = process.argv.slice(2);
const file = readJsonEntry({ path, key: "servers", name: "secstant", comments: true });
const swap = () => {
  rmSync(path);
  Bun.spawnSync(["mkfifo", path]);
};
if (step === "before") swap();
else if (step === "during") io.writeSync = ((...args) => (swap(), writeSync(...args))) as typeof writeSync;
else {
  io.uid = () => (swap(), -1);
}
try {
  writeJsonFile(file, '{"ours":1}');
} catch (error) {
  console.log((error as Error).message);
}
`,
    );
    for (const step of ["before", "during", "in place"]) {
      const location = at("{}");
      const child = Bun.spawn([process.execPath, script, location.path, step], { stdout: "pipe", stderr: "inherit", timeout: 5_000 });
      expect([step, await new Response(child.stdout).text()]).toEqual([step, `${location.path} is not a regular file\n`]);
      expect(siblings(location)).toEqual(["mcp.json"]);
      expect(statSync(location.path).isFIFO()).toBe(true);
    }
  }, 20_000);

  test("a change made while the temporary file is written is kept", () => {
    const location = at("{}");
    const file = readJsonEntry(location);
    spy(io, "writeSync").mockImplementation(((...args: Parameters<typeof writeSync>) => {
      writeFileSync(location.path, '{"theirs":1}');
      return writeSync(...args);
    }) as typeof writeSync);
    expect(() => writeJsonFile(file, '{"ours":1}')).toThrow("try again");
    expect(readFileSync(location.path, "utf8")).toBe('{"theirs":1}');
  });

  test("a file of another owner is written in place, and a failed write restores it", () => {
    const location = at('{"original":"text that is longer than the new one"}');
    const inode = statSync(location.path).ino;
    spy(io, "uid").mockReturnValue(-1);
    for (const [content, replacement] of [["{}", '{"new":12345}'], ['{"original":"text that is longer than the new one"}', '{"new":12345}']] as const) {
      writeFileSync(location.path, content);
      let calls = 0;
      const write = spy(io, "writeSync").mockImplementation(((descriptor: number, bytes: Uint8Array, offset: number, length: number, position: number) => {
        calls += 1;
        if (calls === 2) throw new Error("disk full");
        return writeSync(descriptor, bytes, offset, calls === 1 ? 6 : length, position);
      }) as typeof writeSync);
      expect(() => writeJsonFile(readJsonEntry(location), replacement)).toThrow("disk full");
      expect(readFileSync(location.path, "utf8")).toBe(content);
      write.mockRestore();
    }
    writeJsonFile(readJsonEntry(location), '{"new":12345}');
    expect(readFileSync(location.path, "utf8")).toBe('{"new":12345}');
    expect(statSync(location.path).ino).toBe(inode);
  });

  test("the group is kept, by writing in place when the new file cannot have it", () => {
    const location = at("{}");
    const { gid, ino, mode } = statSync(location.path);
    const other = process.getgroups!().find((group) => group !== gid);
    expect(other).toBeDefined();
    chownSync(location.path, process.getuid!(), other!);
    // A new file on Linux takes the group of the process, and on macOS that of its directory.
    const chown = spy(io, "fchownSync");
    writeJsonFile(readJsonEntry(location), '{"a":1}');
    expect(chown).toHaveBeenCalledTimes(1);
    const replaced = statSync(location.path);
    expect([replaced.gid, replaced.mode]).toEqual([other!, mode]);
    expect(replaced.ino).not.toBe(ino);

    chown.mockImplementation(() => {
      throw new Error("not permitted");
    });
    writeJsonFile(readJsonEntry(location), '{"a":2}');
    const kept = statSync(location.path);
    expect([kept.gid, kept.ino]).toEqual([other!, replaced.ino]);
    expect(readFileSync(location.path, "utf8")).toBe('{"a":2}');
    expect(siblings(location)).toEqual(["mcp.json"]);
  });

  test("a new file is private and an existing mode is kept", () => {
    const fresh = at(null);
    writeJsonFile(readJsonEntry(fresh), "{}");
    expect(statSync(fresh.path).mode & 0o777).toBe(0o600);
    const shared = at("{}");
    rmSync(shared.path);
    writeFileSync(shared.path, "{}", { mode: 0o640 });
    writeJsonFile(readJsonEntry(shared), '{"a":1}');
    expect(statSync(shared.path).mode & 0o777).toBe(0o640);
    expect(readFileSync(shared.path, "utf8")).toBe('{"a":1}');
  });
});
