/**
 * Tests of the wrapper, for Node's own runner: pre-commit runs them, or
 * `node --test scripts/markdownlint.test.mjs`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./markdownlint.mjs", import.meta.url));

describe("markdownlint", () => {
  let folder;

  before(() => {
    folder = mkdtempSync(path.join(tmpdir(), "markdownlint-"));
    writeFileSync(path.join(folder, "a.md"), "# Title\n");
  });

  after(() => rmSync(folder, { recursive: true }));

  function lint(...names) {
    return spawnSync(process.execPath, [script, ...names], { cwd: folder, encoding: "utf8" });
  }

  for (const name of [
    "[ab].md", // a.md, as a glob
    "{a,b}.md",
    "!a.md", // every file but a.md
    "#a.md",
    "-a.md",
    "--help",
    "--",
    "docs/@(a).md",
  ]) {
    it(`reads the file named ${name}`, () => {
      const file = path.join(folder, name);
      mkdirSync(path.dirname(file), { recursive: true });
      writeFileSync(file, "# Title\n\n\n\nText\n");
      const { status, stderr } = lint("a.md", name);
      assert.equal(status, 1);
      assert.ok(stderr.includes(`${name}:3 error MD012/`), stderr);
    });
  }

  it("passes files without a finding", () => {
    assert.equal(lint("a.md").status, 0);
  });
});
