import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";

const PACKAGE_ROOT = /^(.*[\\/]node_modules[\\/](?:@[^\\/]+[\\/])?[^\\/]+)[\\/]/;
const LICENSE_FILE = /^(licen[sc]e|copying)/i;
const NOTICE_FILE = /^notice/i;

/** The directory of every npm package that has a file among the bundler's inputs. */
export function packageRoots(inputs: string[]): string[] {
  return [...new Set(inputs.flatMap((input) => resolve(input).match(PACKAGE_ROOT)?.[1] ?? []))].sort();
}

/** The notices that go with every copy of the executable: the license text of each bundled package and of the Bun runtime. */
export function thirdPartyNotices(roots: string[], bunVersion: string): string {
  const packages = roots.map((root) => {
    const { name, version, license } = JSON.parse(readFileSync(join(root, "package.json"), "utf-8"));
    const files = readdirSync(root, { withFileTypes: true }).filter((file) => file.isFile()).map((file) => file.name).sort();
    const texts = (pattern: RegExp) => files.filter((file) => pattern.test(file)).map((file) => readFileSync(join(root, file), "utf-8").trim()).filter((text) => text !== "");
    const licenses = texts(LICENSE_FILE);
    // A notice file adds attributions to a license. It does not replace one.
    if (licenses.length === 0) throw new Error(`${name} ${version} is in the executable, and ${root} has no license text to copy`);
    const text = [...licenses, ...texts(NOTICE_FILE)].join("\n\n");
    return { name, heading: `${name} ${version} (${license})\nhttps://www.npmjs.com/package/${name}/v/${version}`, text };
  });
  packages.sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
  const rule = "-".repeat(72);
  return [
    `Third-party software in secstant

The secstant executable contains the software listed below. Each entry
names the software and gives the license it is distributed under.`,
    `Bun ${bunVersion}
https://github.com/oven-sh/bun/tree/bun-v${bunVersion}

The executable contains the Bun runtime. Bun is MIT-licensed. It
statically links JavaScriptCore and WebKit, which are licensed under the
LGPL-2, and other libraries under their own licenses. Bun's license
statement lists them and says how to relink Bun with a modified WebKit:
https://github.com/oven-sh/bun/blob/bun-v${bunVersion}/LICENSE.md`,
    ...packages.map((entry) => `${entry.heading}\n\n${entry.text}`),
  ].join(`\n\n${rule}\n\n`) + "\n";
}
