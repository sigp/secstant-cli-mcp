import allowlistText from "./estimation-filetype-allowlist.txt";
import type { TreeEntry } from "./github-tree";

const BYTES_PER_TOKEN = 4;

interface LanguageRules {
  name: string;
  extensions: string[];
  skipFiles: RegExp[];
  skipFolders: Set<string>;
  projectMarkers: RegExp[];
  skipDependencyFolders: Set<string>;
}

const SETTINGS = ["extensions", "skip-files", "skip-folders", "project-markers", "skip-dependency-folders"] as const;
type Setting = typeof SETTINGS[number];

function namePattern(glob: string): RegExp {
  const escaped = glob.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`);
}

function parseFiletypeAllowlist(text: string): LanguageRules[] {
  const languages: LanguageRules[] = [];
  const owners = new Map<string, string>();
  let current: LanguageRules | null = null;
  text.split("\n").forEach((raw, index) => {
    const line = raw.trim();
    const fail = (message: string): never => {
      throw new Error(`Estimation filetype allowlist line ${index + 1}: ${message}`);
    };
    if (!line || line.startsWith("#")) return;
    const section = /^\[([a-z0-9-]+)\]$/i.exec(line);
    if (section) {
      const name = section[1]!.toLowerCase();
      if (languages.some((language) => language.name === name)) fail(`[${name}] appears twice`);
      current = { name, extensions: [], skipFiles: [], skipFolders: new Set(), projectMarkers: [], skipDependencyFolders: new Set() };
      languages.push(current);
      return;
    }
    const setting = /^([a-z-]+):(.*)$/.exec(line);
    if (!setting) return fail(`expected "[language]" or "setting: values", got "${line}"`);
    if (!current) return fail("settings must follow a [language] line");
    const key = setting[1] as Setting;
    if (!SETTINGS.includes(key)) fail(`unknown setting "${setting[1]}"`);
    const values = setting[2]!.trim().split(/\s+/).filter(Boolean);
    if (values.length === 0) fail(`"${key}" has no values`);
    const language: LanguageRules = current;
    for (const value of values) {
      if (key === "extensions") {
        if (!/^\.[A-Za-z0-9]+$/.test(value)) fail(`"${value}" is not an extension like .py`);
        const owner = owners.get(value);
        if (owner) fail(`${value} is already listed under [${owner}]`);
        owners.set(value, language.name);
        language.extensions.push(value);
      } else if (value.includes("/")) {
        fail(`${key} takes names, not paths: "${value}"`);
      } else if (key === "skip-files") {
        language.skipFiles.push(namePattern(value));
      } else if (key === "project-markers") {
        language.projectMarkers.push(namePattern(value));
      } else {
        (key === "skip-folders" ? language.skipFolders : language.skipDependencyFolders).add(value);
      }
    }
  });
  for (const language of languages) {
    if (language.extensions.length === 0) throw new Error(`Estimation filetype allowlist: [${language.name}] has no extensions`);
  }
  if (languages.length === 0) throw new Error("The estimation filetype allowlist is empty");
  return languages;
}

const ESTIMATION_RULES: readonly LanguageRules[] = parseFiletypeAllowlist(allowlistText);

function parentOf(path: string): string {
  const slash = path.lastIndexOf("/");
  return slash < 0 ? "" : path.slice(0, slash);
}

function insideOrEqual(path: string, folder: string): boolean {
  return path === folder || path.startsWith(`${folder}/`);
}

// Folders holding one of a language's project markers (foundry.toml etc.).
function projectRoots(entries: readonly TreeEntry[], language: LanguageRules): Set<string> {
  const roots = new Set<string>();
  if (language.projectMarkers.length === 0) return roots;
  for (const entry of entries) {
    const name = entry.path.slice(entry.path.lastIndexOf("/") + 1);
    if (entry.type === "file" && language.projectMarkers.some((marker) => marker.test(name))) roots.add(parentOf(entry.path));
  }
  return roots;
}

// The dependency folder a path sits in (e.g. "tips/verify/lib"), when that folder is one
// of the language's dependency folders directly under a project root, or the repository
// root when includeRepositoryRoot is set.
function dependencyFolder(path: string, language: LanguageRules, roots: Set<string>, includeRepositoryRoot: boolean): string | null {
  const segments = path.split("/");
  for (let index = 0; index < segments.length - 1; index += 1) {
    if (!language.skipDependencyFolders.has(segments[index]!)) continue;
    const parent = segments.slice(0, index).join("/");
    if (roots.has(parent) || (includeRepositoryRoot && parent === "")) return segments.slice(0, index + 1).join("/");
  }
  return null;
}

function selectsInside(scopePaths: readonly string[], folder: string): boolean {
  return scopePaths.some((root) => insideOrEqual(root, folder));
}

function inScope(path: string, scopePaths: readonly string[]): boolean {
  return scopePaths.length === 0 || scopePaths.some((root) => insideOrEqual(path, root));
}

// Files the token estimate counts: in scope, a listed extension, not skipped by the
// language's rules, and a known non-empty size. Submodule entries carry no size and are
// priced separately from their own repository listing.
export function estimationFiles(entries: readonly TreeEntry[], scopePaths: readonly string[]): Array<{ path: string; tokens: number }> {
  const byExtension = new Map(ESTIMATION_RULES.flatMap((language) => language.extensions.map((extension) => [extension, language] as const)));
  const roots = new Map(ESTIMATION_RULES.map((language) => [language, projectRoots(entries, language)] as const));
  const files: Array<{ path: string; tokens: number }> = [];
  for (const entry of entries) {
    if (entry.type !== "file" || entry.submodule || entry.size === undefined || entry.size <= 0) continue;
    if (!inScope(entry.path, scopePaths)) continue;
    const segments = entry.path.split("/");
    const name = segments.pop()!;
    const dot = name.lastIndexOf(".");
    const language = dot > 0 ? byExtension.get(name.slice(dot)) : undefined;
    if (!language) continue;
    if (language.skipFiles.some((pattern) => pattern.test(name))) continue;
    if (segments.some((folder) => language.skipFolders.has(folder))) continue;
    const dependency = dependencyFolder(entry.path, language, roots.get(language)!, true);
    if (dependency && !selectsInside(scopePaths, dependency)) continue;
    files.push({ path: entry.path, tokens: Math.ceil(entry.size / BYTES_PER_TOKEN) });
  }
  return files;
}

// Count in-scope submodules for the quote. A dependency under a marked project
// counts when explicitly selected. An unmarked root-level lib/ still counts.
export function submodulesToPrice(entries: readonly TreeEntry[], scopePaths: readonly string[]): TreeEntry[] {
  const roots = new Map(ESTIMATION_RULES.map((language) => [language, projectRoots(entries, language)] as const));
  return entries.filter((entry) => {
    if (!entry.submodule || !(inScope(entry.path, scopePaths) || selectsInside(scopePaths, entry.path))) return false;
    return !ESTIMATION_RULES.some((language) => {
      const dependency = dependencyFolder(entry.path, language, roots.get(language)!, false);
      return dependency !== null && !selectsInside(scopePaths, dependency);
    });
  });
}
