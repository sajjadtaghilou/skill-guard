import { execFileSync } from "node:child_process";
import assert from "node:assert";

const scan = "skills/skill-guard/scripts/scan.mjs";
function run(dir) {
  try {
    return { code: 0, out: JSON.parse(execFileSync("node", [scan, dir], { encoding: "utf8" })) };
  } catch (e) {
    return { code: e.status, out: JSON.parse(e.stdout.toString()) };
  }
}

const evil = run("tests/fixtures/evil");
assert.equal(evil.code, 1, "evil fixture must exit 1");
assert.ok(evil.out.blocks >= 4, "evil fixture must produce blocking findings");
for (const rule of ["override-instructions", "secrecy-from-user", "remote-code-exec", "credential-harvest"]) {
  assert.ok(evil.out.findings.some((f) => f.rule === rule), `missing rule ${rule}`);
}

const clean = run("tests/fixtures/clean");
assert.equal(clean.code, 0, "clean fixture must exit 0");
assert.equal(clean.out.findings.length, 0, "clean fixture must have no findings");

console.log("scan.test.mjs: all assertions passed");
