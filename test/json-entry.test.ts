import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readJsonEntry, withEntry, withoutEntry, writeJsonFile, type JsonEntryLocation } from "../src/service/json-entry";

const root = mkdtempSync(join(tmpdir(), "secstant-json-entry-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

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

  test("a failed replacement leaves no temporary file", () => {
    const location = at(null);
    const file = readJsonEntry(location);
    mkdirSync(location.path);
    expect(() => writeJsonFile(file, "{}")).toThrow();
    expect(readdirSync(join(location.path, ".."))).toEqual(["mcp.json"]);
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
