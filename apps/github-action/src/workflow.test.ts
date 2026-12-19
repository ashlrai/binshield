import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

// Guards issue #29: a workflow step that runs a local action with
// `uses: ./<path>` must point at a folder that holds action.yml, and that
// action's entry point must be committed. A bare `uses: ./` broke the
// example workflow because the action lives in apps/github-action.
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const workflowsDir = join(repoRoot, ".github", "workflows");

function localActionRefs(): Array<{ workflow: string; ref: string }> {
  const refs: Array<{ workflow: string; ref: string }> = [];
  for (const name of readdirSync(workflowsDir)) {
    if (!/\.ya?ml$/.test(name)) continue;
    const text = readFileSync(join(workflowsDir, name), "utf8");
    for (const match of text.matchAll(/^\s*(?:-\s*)?uses:\s*["']?(\.\/[^\s"'#]*)["']?/gm)) {
      refs.push({ workflow: name, ref: match[1] });
    }
  }
  return refs;
}

function actionManifest(dir: string): string | undefined {
  for (const file of ["action.yml", "action.yaml"]) {
    const path = join(dir, file);
    if (existsSync(path)) return path;
  }
  return undefined;
}

describe("local actions used by workflows", () => {
  const refs = localActionRefs();

  it("runs the BinShield action from apps/github-action in the example workflow", () => {
    const example = refs.filter((r) => r.workflow === "binshield-action-example.yml");
    expect(example.map((r) => r.ref)).toEqual(["./apps/github-action"]);
  });

  it.each(refs)("$workflow uses $ref, which has an action manifest and a committed entry point", ({ ref }) => {
    const dir = resolve(repoRoot, ref);
    expect(relative(repoRoot, dir).startsWith(".."), `${ref} leaves the repository`).toBe(false);
    expect(existsSync(dir) && statSync(dir).isDirectory(), `${ref} is not a folder`).toBe(true);

    const manifestPath = actionManifest(dir);
    expect(manifestPath, `${ref} has no action.yml`).toBeDefined();

    const manifest = readFileSync(manifestPath as string, "utf8");
    const main = manifest.match(/^\s+main:\s*["']?([^"'\s#]+)["']?/m)?.[1];
    if (main) {
      expect(existsSync(join(dir, main)), `${ref} entry point ${main} is not committed`).toBe(true);
    }
  });
});
