import { randomBytes } from "node:crypto";
import { closeSync, constants, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { ToolError } from "../kernel/errors";

function lstatOrNull(path: string): import("node:fs").Stats | null {
  try {
    return lstatSync(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

function checkPath(root: string, path: string): void {
  const rel = relative(root, path);
  if (rel.startsWith("..") || isAbsolute(rel)) throw new ToolError("path_outside_work_dir", `${path} is outside the work directory ${root}`);
  let current = root;
  for (const part of ["", ...rel.split(sep).filter(Boolean)]) {
    current = part ? join(current, part) : current;
    const stat = lstatOrNull(current);
    if (stat === null) return;
    if (stat.isSymbolicLink()) throw new ToolError("symlink_refused", `${current} is a symbolic link, the work directory takes no links`);
  }
}

export function workMkdir(root: string, directory: string): void {
  checkPath(root, directory);
  const rel = relative(root, directory);
  let current = root;
  for (const part of ["", ...rel.split(sep).filter(Boolean)]) {
    current = part ? join(current, part) : current;
    if (lstatOrNull(current) === null) mkdirSync(current, { mode: 0o700 });
  }
}

export function workWrite(root: string, path: string, content: string): void {
  workMkdir(root, dirname(path));
  checkPath(root, path);
  const partial = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  const fd = openSync(partial, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    writeFileSync(fd, content);
  } finally {
    closeSync(fd);
  }
  renameSync(partial, path);
}

export function workRead(root: string, path: string): string {
  checkPath(root, path);
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    return readFileSync(fd, "utf-8");
  } finally {
    closeSync(fd);
  }
}

export function workExists(root: string, path: string): boolean {
  checkPath(root, path);
  return lstatOrNull(path) !== null;
}

export function workList(root: string, directory: string): string[] {
  checkPath(root, directory);
  return lstatOrNull(directory) === null ? [] : readdirSync(directory);
}

export function workRemove(root: string, path: string): void {
  checkPath(root, path);
  rmSync(path, { recursive: true, force: true });
}

export function workLock(root: string, path: string, holder: string): () => void {
  workMkdir(root, dirname(path));
  checkPath(root, path);
  const take = (): boolean => {
    try {
      const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      try {
        writeFileSync(fd, `${process.pid}\n`);
      } finally {
        closeSync(fd);
      }
      return true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") return false;
      throw error;
    }
  };
  if (!take()) {
    const pid = Number.parseInt(workRead(root, path).trim(), 10);
    if (Number.isInteger(pid) && pid > 0 && processAlive(pid)) {
      throw new ToolError("batch_locked", `${holder} is already running on this batch in process ${pid}. Wait for it to finish, or remove ${path} if that process is not secstant`);
    }
    rmSync(path, { force: true });
    if (!take()) throw new ToolError("batch_locked", `${holder} is already running on this batch, ${path} exists`);
  }
  return () => rmSync(path, { force: true });
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}
