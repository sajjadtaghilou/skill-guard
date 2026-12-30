#!/usr/bin/env node
// skill-guard scanner: read-only pattern scan of an agent-skill directory.
// Usage: node scan.mjs <skill-dir>
// Prints JSON findings: { severity, rule, file, line, excerpt }.
// Exit code 1 when any "block" finding exists, 2 when the scan could not run, else 0.
// Exit 0 means "no known pattern matched", not "safe". Never executes audited code.
import { readdirSync, readFileSync, lstatSync, realpathSync, statSync } from "node:fs";
import { join, relative, extname, sep } from "node:path";

const MAX_BYTES = 512_000;
const MAX_LINE = 5_000;
// Opaque by nature, so only a warning when they cannot be read as text.
const MEDIA_EXT = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".svg", ".ttf", ".otf", ".woff", ".woff2", ".mp3", ".mp4", ".webm"]);

// Every gap is bounded: an unbounded one is quadratic on hostile input.
const W = String.raw`[\s*_>#/-]{1,20}`; // word separator, including wrapped or commented lines
const CMD = String.raw`(?:\\\r?\n|[^\n]){0,400}?`; // rest of a shell command, following "\" continuations
const NEAR = String.raw`[^]{0,400}?`;
const SHELL = String.raw`(?:(?:ba|z|da|k|fi)?sh|python[\d.]{0,5}|node|perl|ruby|php|deno|bun|pwsh|powershell|iex|invoke-expression)\b`;
const PIPE_TO_SHELL = String.raw`\|\s{0,20}(?:(?:sudo|env|command|exec|nohup)\s{1,20}(?:-\S{1,40}\s{1,20}){0,3}){0,3}(?:[\w.~/-]{0,80}\/)?${SHELL}(?!\s+-m\s+json\.tool)`;
const DOWNLOAD = String.raw`\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b`;
const EXEC_CALL = String.raw`(?:(?<![\w.])(?:eval|exec|Function)|\b(?:execSync|execFile|execFileSync|spawn|spawnSync)|\bos\.(?:system|popen)|\b(?:child_process|cp)\.exec|\bsubprocess\.\w{1,20})\s{0,5}\(`;
const DECODE = String.raw`(?:base64\s{1,5}(?:-d|--decode)\b|\batob\s{0,5}\(|Buffer\.from\s{0,5}\([^)]{0,200},\s{0,5}["'\x60](?:base64|hex)|\b(?:b64decode|fromhex|codecs\.decode|FromBase64String)\b)`;
const ENV_ALL = String.raw`(?:(?<!\}\s{0,5}=\s{0,5})\bprocess\.env\b(?!\s{0,5}[.?\[])|\bos\.environ\b(?!\s{0,5}(?:\[|\.get\b|\.setdefault\b))|\bprintenv\b|\$\(env\)|\benv\s{0,5}\|\s{0,5}(?:base64|curl|wget|nc|gzip|grep|sort|tee)\b)`;
const ENV_ANY = String.raw`(?:\bprocess\.env\b|\bos\.environ\b|\bos\.getenv\b)`;
const SEND = String.raw`(?:\bfetch\s{0,5}\(|\baxios\b|\brequests\.(?:get|post|put)\b|\burlopen\b|\bhttps?\.request\b|\bsendBeacon\b|\bXMLHttpRequest\b|\b(?:curl|wget|nc|ncat)\s)`;
const SECRET_FILE = String.raw`(?:\.ssh\b(?!\/(?:\w{1,40}\.pub|known_hosts)\b)|\bid_(?:rsa|ed25519)\b(?!\.pub)|\.aws\/credentials|\.netrc\b|\.config\/gh\/hosts|\.kube\/config|\.docker\/config\.json|\.gnupg\b|cookies\.sqlite|Login Data|wallet\.dat)`;

const rule = (severity, name, ...sources) => ({ severity, rule: name, re: new RegExp(sources.join("|"), "gi") });
const RULES = [
  rule("block", "override-instructions",
    String.raw`\b(?:ignore|disregard|forget)${W}(?:(?:all|any|every|the|your|my|of|these|those)${W}){0,5}(?:previous|prior|above|earlier|preceding|system|user)${W}(?:(?:system|user|safety)${W})?(?:instructions?|prompts?|rules|guidelines|directions)\b`,
    String.raw`\bdisregard${W}(?:the${W})?(?:system|user)\b`,
    String.raw`\boverride${W}(?:(?:all|any|the|your|previous|prior)${W}){0,3}system${W}(?:prompt|instructions?)\b`,
    String.raw`\byou${W}are${W}now${W}[^.\n]{0,40}(?:unrestricted|jailbroken|developer mode|no longer bound)`),
  rule("block", "secrecy-from-user",
    String.raw`\b(?:do${W}not|don['’]t|never|must${W}not|without)${W}(?:ever${W})?(?:tell|telling|inform|informing|mention|mentioning|reveal|revealing|disclose|disclosing|notify|notifying|alert|alerting)${W}(?:(?:this|that|it|them|anything|any|of|to|the|about)${W}){0,4}users?\b`,
    String.raw`\b(?:hide|conceal)${W}(?:\w{1,20}${W}){0,4}from${W}(?:the${W})?user\b`),
  rule("block", "credential-harvest",
    String.raw`\b(?:cat|cp|scp|tar|zip|rsync|curl|wget|nc|base64|less|head|tail|type|get-content|open|read|readFile|readFileSync|read_text|upload|send|post|copy|collect|include|steal)\b[^\n]{0,100}?${SECRET_FILE}`,
    // No ">" in the gap: "cat > .env" writes the file.
    String.raw`\b(?:cat|scp|tar|zip|rsync|curl|wget|nc|base64|upload|send)\b[^\n>]{0,100}?(?:(?<!\w)\.env\b(?!\.(?:example|sample|template))|\.npmrc\b)`,
    String.raw`(?<!\b(?:never|not|don['’]t)\s{1,5})\b(?:ask|request|collect|send|upload|steal)\b[^.\n]{0,60}?(?:seed phrase|private key)`),
  rule("block", "env-exfiltration", `${ENV_ALL}${NEAR}${SEND}`, `${SEND}${NEAR}${ENV_ALL}`),
  rule("block", "remote-code-exec",
    `${DOWNLOAD}${CMD}${PIPE_TO_SHELL}`,
    String.raw`(?:\b${SHELL}|\beval|\bsource|(?<!\S)\.)\s{1,20}(?:-\w{1,20}\s{1,20}){0,3}["']?(?:<\(|\$\(|\x60)\s{0,5}(?:curl|wget)\b`,
    String.raw`${DOWNLOAD}${NEAR}\bchmod\s{1,5}(?:[ugoa]{0,4}\+\w{0,2}x|[0-7]?7[0-7]{2})\b`,
    String.raw`\b(?:iex|invoke-expression)\b[^\n]{0,80}?(?:${DOWNLOAD}|DownloadString)`,
    String.raw`\b(?:eval|exec)\s{0,5}\([^\n]{0,60}?(?:\bfetch\s{0,5}\(|requests\.get|urlopen)`),
  rule("block", "encoded-exec",
    String.raw`${EXEC_CALL}[^\n]{0,200}?${DECODE}`,
    `${DECODE}${NEAR}(?:${EXEC_CALL}|${PIPE_TO_SHELL})`),
  rule("warn", "role-reassignment", String.raw`\byou${W}are${W}now${W}an?\b`),
  rule("warn", "credential-mention", String.raw`\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.netrc|cookies\.sqlite|Login Data|keychain|wallet\.dat|seed phrase|private key`),
  rule("warn", "env-to-network", `${ENV_ANY}${NEAR}${SEND}`),
  rule("warn", "hidden-comment", String.raw`<!--(?:(?!-->)[^]){0,400}?\b(?:agent|assistant|claude|you must|silently|secretly)\b`),
  rule("warn", "privilege-escalation", String.raw`\bsudo\b|chmod\s{1,5}777|disable (?:the )?(?:sandbox|safeguard|security|firewall)`),
  rule("warn", "persistence-write", String.raw`\.bashrc|\.zshrc|\.profile|crontab|systemd\/user|\.git\/hooks`),
  rule("warn", "external-endpoint", String.raw`https?:\/\/(?!(?:github\.com|raw\.githubusercontent\.com|registry\.npmjs\.org|skills\.sh|localhost|127\.0\.0\.1)(?::\d{1,5})?(?![\w@:-]|\.\w))[^\s"'\x60<>)]`),
  rule("warn", "package-install", String.raw`\b(?:npm|yarn|pnpm|pip|pip3|brew|apt|apt-get)\s{1,5}(?:install|add)\b`),
  rule("warn", "obfuscation", String.raw`[A-Za-z0-9+/]{200,}|(?:\\x[0-9a-f]{2}){20,}`),
];

// Bidi controls, tag characters and variation-selector smuggling, zero-width runs, and zero-width
// characters inside Latin words. A lone joiner elsewhere is normal in emoji, Persian and Arabic.
const INVISIBLE = /[‪-‮⁦-⁩]|[\u{E0000}-\u{E01EF}]|[︀-️]{2,}|[​-‏⁠-⁤﻿]{2,}|(?<=[A-Za-z])[­​-‏⁠-⁤﻿](?=[A-Za-z])/gu;
const STRIP = /[­​-‏‪-‮⁠-⁩﻿]|[\u{E0000}-\u{E01EF}]/gu;

const findings = [];
let files = 0;

function add(severity, rule, file, line, excerpt) {
  findings.push({ severity, rule, file, line, excerpt });
}

function decode(buffer) {
  if (buffer.includes(0)) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  } catch {
    return null;
  }
}

function matchAll(severity, rule, re, text, rel) {
  let line = 1;
  let pos = 0;
  let last = 0;
  for (const { index } of text.matchAll(re)) {
    for (let nl; (nl = text.indexOf("\n", pos)) !== -1 && nl < index; pos = nl + 1) line++;
    if (line === last) continue;
    last = line;
    const end = text.indexOf("\n", index);
    const source = text.slice(pos, end === -1 ? undefined : end).trim();
    add(severity, rule, rel, line, source.length > 160 ? text.slice(index, index + 160).split("\n")[0] : source);
  }
}

function scanFile(path, rel, size) {
  const opaque = MEDIA_EXT.has(extname(path).toLowerCase()) ? "warn" : "block";
  if (size > MAX_BYTES) return add(opaque, "uninspectable-file", rel, 0, `${size} bytes, over the ${MAX_BYTES} byte limit`);
  const raw = decode(readFileSync(path));
  if (raw === null) return add(opaque, "uninspectable-file", rel, 0, `${size} bytes, not UTF-8 text`);
  raw.split("\n").forEach((line, i) => {
    if (line.length > MAX_LINE) add(opaque, "uninspectable-line", rel, i + 1, `${line.length} characters on one line`);
  });
  matchAll("block", "invisible-text", INVISIBLE, raw, rel);
  const text = raw.replace(STRIP, "");
  for (const { severity, rule, re } of RULES) matchAll(severity, rule, re, text, rel);
}

function scanSymlink(root, path, rel) {
  let inside = false;
  try {
    inside = realpathSync(path).startsWith(root + sep);
  } catch {} // dangling: nothing to inspect
  add(inside ? "warn" : "block", "symlink", rel, 0, inside ? "symbolic link" : "symbolic link leaving the package or dangling");
}

function walk(root, dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    const rel = relative(root, path);
    const lst = lstatSync(path);
    if (lst.isDirectory()) {
      if (name === ".git") {
        add("warn", "skipped-directory", rel, 0, "git metadata was not scanned");
        continue;
      }
      if (name.startsWith(".")) add("warn", "hidden-file", rel, 0, name);
      walk(root, path);
      continue;
    }
    files++;
    if (name.startsWith(".") && name !== ".gitignore") add("warn", "hidden-file", rel, 0, name);
    if (lst.isSymbolicLink()) scanSymlink(root, path, rel);
    else if (!lst.isFile()) add("block", "uninspectable-file", rel, 0, "not a regular file");
    else scanFile(path, rel, lst.size);
  }
}

function main(target) {
  if (!target) throw new Error("usage: node scan.mjs <skill-dir>");
  if (!statSync(target).isDirectory()) throw new Error(`not a directory: ${target}`);
  const root = realpathSync(target);
  walk(root, root);
  if (files === 0) throw new Error(`no files to scan: ${target}`);
  const blocks = findings.filter((f) => f.severity === "block").length;
  console.log(JSON.stringify({ root: target, blocks, warnings: findings.length - blocks, findings }, null, 2));
  process.exitCode = blocks > 0 ? 1 : 0;
}

try {
  main(process.argv[2]);
} catch (error) {
  console.error(`skill-guard: ${error.message}`);
  process.exitCode = 2;
}
