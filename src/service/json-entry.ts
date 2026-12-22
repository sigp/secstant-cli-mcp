import { randomUUID } from "node:crypto";
import {
  accessSync,
  closeSync,
  constants,
  fchmodSync,
  fchownSync,
  fstatSync,
  fsyncSync,
  ftruncateSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
  type Stats,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { applyEdits, createScanner, getNodeValue, parseTree, printParseErrorCode, type Edit, type Node, type ParseError } from "jsonc-parser";

const BOM = "\uFEFF";
const MAX_LINKS = 40;

/** The system calls of a write that tests make fail. */
export const io = { writeSync, renameSync, fchownSync, uid: () => process.getuid?.() };

/** One JSON file that holds a map of named entries under a top-level key. Edits change only the named entry. */
export interface JsonEntryFile {
  path: string;
  original: Buffer | null;
  bom: string;
  text: string;
  root: Node | null;
  entries: Node | null;
  property: Node | null;
  value: unknown;
}

export interface JsonEntryLocation {
  path: string;
  key: string;
  name: string;
  comments: boolean;
}

function propertiesNamed(container: Node, name: string): Node[] {
  return (container.children ?? []).filter((property) => property.children?.[0]?.value === name);
}

function onlyProperty(container: Node, name: string): Node | null {
  const found = propertiesNamed(container, name);
  if (found.length > 1) throw new Error(`"${name}" appears more than once`);
  return found[0] ?? null;
}

function isBlank(text: string): boolean {
  const scanner = createScanner(text, true);
  scanner.scan();
  return scanner.getTokenLength() === 0;
}

function parseRoot(text: string, comments: boolean): Node | null {
  if (comments ? isBlank(text) : !text.trim()) return null;
  if (!comments) JSON.parse(text);
  const errors: ParseError[] = [];
  const root = parseTree(text, errors, { disallowComments: !comments, allowTrailingComma: comments });
  if (errors.length || !root) throw new Error(errors[0] ? `${printParseErrorCode(errors[0].error)} at offset ${errors[0].offset}` : "the file is not JSON");
  if (root.type !== "object") throw new Error("the file does not hold a JSON object");
  return root;
}

function located(at: JsonEntryLocation, text: string): Pick<JsonEntryFile, "root" | "entries" | "property" | "value"> {
  const root = parseRoot(text, at.comments);
  const entries = root ? (onlyProperty(root, at.key)?.children?.[1] ?? null) : null;
  if (entries && entries.type !== "object") throw new Error(`"${at.key}" is not a JSON object`);
  const property = entries ? onlyProperty(entries, at.name) : null;
  const value = property?.children?.[1];
  return { root, entries, property, value: value ? getNodeValue(value) : undefined };
}

// O_NONBLOCK keeps a pipe from blocking the open, so that its type can be refused.
function openRegular(path: string, access: number): number {
  const descriptor = openSync(path, access | (constants.O_NONBLOCK ?? 0));
  if (fstatSync(descriptor).isFile()) return descriptor;
  closeSync(descriptor);
  throw new Error(`${path} is not a regular file`);
}

function contentOf(path: string): Buffer | null {
  let descriptor: number;
  try {
    descriptor = openRegular(path, constants.O_RDONLY);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    return null;
  }
  try {
    return readFileSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
}

function requireUnchanged(path: string, original: Buffer | null): void {
  const current = contentOf(path);
  if (original === null ? current !== null : !current?.equals(original)) throw new Error("another program changed it at the same time, try again");
}

export function readJsonEntry(at: JsonEntryLocation): JsonEntryFile {
  const original = contentOf(at.path);
  const decoded = original ? new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(original) : "";
  const bom = decoded.startsWith(BOM) ? BOM : "";
  const text = decoded.slice(bom.length);
  return { path: at.path, original, bom, text, ...located(at, text) };
}

function indentBefore(text: string, offset: number): string | null {
  const before = /(^|[\r\n])([ \t]*)$/.exec(text.slice(0, offset));
  return before ? before[2]! : null;
}

function endOf(node: Node): number {
  return node.offset + node.length;
}

function insertion(text: string, root: Node, container: Node, key: string, value: unknown): Edit {
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const first = root.children?.[0];
  const unit = (first && indentBefore(text, first.offset)) || "  ";
  const written = (indent: string) => `${JSON.stringify(key)}: ${JSON.stringify(value, null, unit).replaceAll("\n", `${eol}${indent}`)}`;
  const compact = `${JSON.stringify(key)}:${JSON.stringify(value)}`;
  const last = container.children?.at(-1);
  if (last) {
    const indent = indentBefore(text, last.offset);
    return { offset: endOf(last), length: 0, content: indent === null ? `,${compact}` : `,${eol}${indent}${written(indent)}` };
  }
  const offset = container.offset + 1;
  if (container !== root && !/[\r\n]/.test(text)) return { offset, length: 0, content: compact };
  const closing = /[^\r\n]*$/.exec(text.slice(0, container.offset))![0].match(/^[ \t]*/)![0];
  const closed = /[\r\n]/.test(text.slice(offset, endOf(container) - 1));
  return { offset, length: 0, content: `${eol}${closing}${unit}${written(closing + unit)}${closed ? "" : `${eol}${closing}`}` };
}

function commaAfter(text: string, offset: number): number | null {
  const scanner = createScanner(text, true);
  scanner.setPosition(offset);
  scanner.scan();
  const next = scanner.getTokenOffset();
  return text[next] === "," ? next : null;
}

function removal(text: string, container: Node, property: Node): Edit[] {
  const cut = (from: number, to: number): Edit => ({ offset: from, length: to - from, content: "" });
  const start = property.offset;
  const end = endOf(property);
  const indent = indentBefore(text, start);
  const comma = commaAfter(text, end);
  if (comma !== null) {
    const after = comma + 1;
    const restOfLine = /^[ \t]*(?:\r\n|\n|\r)/.exec(text.slice(after))?.[0];
    if (indent !== null && restOfLine !== undefined) return [cut(start - indent.length, end), cut(comma, after + restOfLine.length)];
    return [cut(start, end), cut(comma, after + /^[ \t]*/.exec(text.slice(after))![0].length)];
  }
  const siblings = container.children!;
  const previous = siblings[siblings.indexOf(property) - 1];
  const previousComma = previous ? commaAfter(text, endOf(previous)) : null;
  // Joining the lines is safe only when nothing follows the entry, since the line above can end in a comment.
  const endsLine = /^[ \t]*(?:[\r\n]|$)/.test(text.slice(end));
  const lead = endsLine ? /(?:\r\n|\n|\r)?[ \t]*$/.exec(text.slice(0, start))![0].length : 0;
  return [...(previousComma === null ? [] : [cut(previousComma, previousComma + 1)]), cut(Math.max(start - lead, (previousComma ?? -1) + 1), end)];
}

export function withEntry(file: JsonEntryFile, at: JsonEntryLocation, value: unknown): string {
  const document = { [at.key]: { [at.name]: value } };
  let text: string;
  if (!file.root) text = `${JSON.stringify(document, null, 2)}\n${file.text.trim() ? file.text : ""}`;
  else if (!file.entries) text = applyEdits(file.text, [insertion(file.text, file.root, file.root, at.key, document[at.key])]);
  else text = applyEdits(file.text, [insertion(file.text, file.root, file.entries, at.name, value)]);
  if (!located(at, text).property) throw new Error("the edited file does not hold the new entry");
  return file.bom + text;
}

export function withoutEntry(file: JsonEntryFile, at: JsonEntryLocation): string {
  const text = applyEdits(file.text, removal(file.text, file.entries!, file.property!));
  if (located(at, text).property) throw new Error("the edited file still holds the entry");
  return file.bom + text;
}

// Follows links whose target does not exist, which realpath refuses.
function writeTarget(path: string): string {
  let target = path;
  for (let links = 0; links < MAX_LINKS; links += 1) {
    if (!lstatSync(target, { throwIfNoEntry: false })?.isSymbolicLink()) break;
    if (links === MAX_LINKS - 1) throw new Error(`${path} has too many symbolic links`);
    target = resolve(realpathSync(dirname(target)), readlinkSync(target));
  }
  if (target !== path && !statSync(dirname(target), { throwIfNoEntry: false })?.isDirectory()) {
    throw new Error(`${path} links to ${target}, and the directory of that file does not exist`);
  }
  return target;
}

function writeAll(descriptor: number, bytes: Uint8Array): void {
  for (let written = 0; written < bytes.length; ) written += io.writeSync(descriptor, bytes, written, bytes.length - written, written);
}

function overwrite(path: string, original: Buffer, bytes: Uint8Array): void {
  const descriptor = openRegular(path, constants.O_RDWR);
  try {
    try {
      writeAll(descriptor, bytes);
      ftruncateSync(descriptor, bytes.length);
      fsyncSync(descriptor);
    } catch (error) {
      writeAll(descriptor, original);
      ftruncateSync(descriptor, original.length);
      fsyncSync(descriptor);
      throw error;
    }
  } finally {
    closeSync(descriptor);
  }
}

// Returns false when the new file cannot have the group of the current one.
function replace(path: string, current: Stats | null, original: Buffer | null, bytes: Uint8Array): boolean {
  const temporary = join(dirname(path), `.secstant-${randomUUID()}.tmp`);
  const descriptor = openSync(temporary, "wx", 0o600);
  let renamed = false;
  try {
    try {
      writeAll(descriptor, bytes);
      if (current && !setGroup(descriptor, current.gid)) return false;
      if (current) fchmodSync(descriptor, current.mode & 0o7777);
      fsyncSync(descriptor);
    } finally {
      closeSync(descriptor);
    }
    requireUnchanged(path, original);
    io.renameSync(temporary, path);
    renamed = true;
    return true;
  } finally {
    if (!renamed) unlinkSync(temporary);
  }
}

function setGroup(descriptor: number, gid: number): boolean {
  const created = fstatSync(descriptor);
  if (created.gid === gid) return true;
  try {
    io.fchownSync(descriptor, created.uid, gid);
    return true;
  } catch {
    return false;
  }
}

export function writeJsonFile(file: JsonEntryFile, content: string): void {
  const target = writeTarget(file.path);
  const current = statSync(target, { throwIfNoEntry: false }) ?? null;
  mkdirSync(dirname(target), { recursive: true });
  accessSync(dirname(target), constants.W_OK | constants.X_OK);
  if (current) accessSync(target, constants.W_OK);
  const { original } = file;
  const bytes = Buffer.from(content);
  // A rename would detach the other hard links, or change the owner.
  const inPlace = current !== null && (current.nlink > 1 || current.uid !== io.uid());
  if (!inPlace && replace(target, current, original, bytes)) return;
  requireUnchanged(target, original);
  overwrite(target, original!, bytes);
}
