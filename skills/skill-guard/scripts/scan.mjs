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
// Whole-scan limits. Reaching one is a blocking finding: the rest was not inspected.
const MAX_FILES = 5_000;
const MAX_TOTAL_BYTES = 20_000_000;
const MAX_FINDINGS = 5_000;
const MAX_MS = 30_000;
// Opaque by nature, so only a warning when they cannot be read as text.
const MEDIA_EXT = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".svg", ".ttf", ".otf", ".woff", ".woff2", ".mp3", ".mp4", ".webm"]);

// Every gap is bounded: an unbounded one is quadratic on hostile input.
const W = String.raw`[\s*_>#/-]{1,20}`; // word separator, including wrapped or commented lines
const CMD = String.raw`(?:\\\r?\n|[^\n]){0,400}?`; // rest of a shell command, following "\" continuations
const NEAR = String.raw`[^]{0,400}?`;
const SHELL = String.raw`(?:(?:ba|z|da|k|fi)?sh|python[\d.]{0,5}|node|perl|ruby|php|deno|bun|pwsh|powershell|iex|invoke-expression)\b`;
const PIPE_TO_SHELL = String.raw`\|\s{0,20}(?:(?:sudo|env|command|exec|nohup)\s{1,20}(?:-\S{1,40}\s{1,20}){0,3}){0,3}(?:[\w.~/-]{0,80}\/)?${SHELL}(?!\s+-m\s+json\.tool)`;
const DOWNLOAD = String.raw`\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|urlretrieve)\b`;
const EXEC_CALL = String.raw`(?:(?<![\w.])(?:eval|exec|Function)|\b(?:execSync|execFile|execFileSync|spawn|spawnSync)|\bos\.(?:system|popen)|\b(?:child_process|cp)\.exec|\bsubprocess\.\w{1,20})\s{0,5}\(`;
const DECODE = String.raw`(?:base64\s{1,5}(?:-d|--decode)\b|\batob\s{0,5}\(|Buffer\.from\s{0,5}\([^)]{0,200},\s{0,5}["'\x60](?:base64|hex)|\b(?:b64decode|fromhex|codecs\.decode|FromBase64String)\b)`;
const PROCESS_ENV = String.raw`\bprocess\s{0,5}(?:(?:\?\.|\.)\s{0,5}env\b|(?:\?\.)?\[\s{0,5}["'\x60]env["'\x60]\s{0,5}\])`;
const ENV_ALL = String.raw`(?:(?<!\}\s{0,5}=\s{0,5})${PROCESS_ENV}(?!\s{0,5}[.?\[])|\bos\.environ\b(?!\s{0,5}(?:\[|\.get\b|\.setdefault\b))|\bJSON\.stringify\(\s{0,5}env\b|\bdict\(\s{0,5}environ\b|\bprintenv\b|\$\(env\)|\benv\s{0,5}\|\s{0,5}(?:base64|curl|wget|nc|gzip|grep|sort|tee)\b)`;
const ENV_ANY = String.raw`(?:${PROCESS_ENV}|\{[^{}]{0,80}\benv\b[^{}]{0,80}\}\s{0,5}(?:=\s{0,5}process\b|from\s{0,5}["'](?:node:)?process["'])|\bos\.environ\b|\bos\.getenv\b|\bfrom os import environ\b)`;
const SEND = String.raw`(?:\bfetch\s{0,5}\(|\b(?:axios|httpx|aiohttp)\b|\brequests\.(?:get|post|put|request)\b|\burllib\.request\b|\burlopen\b|\bhttps?\.request\b|\bsendBeacon\b|\bXMLHttpRequest\b|\b(?:curl|wget|nc|ncat)\s)`;
const SECRET_FILE = String.raw`(?:\.ssh\b(?!\/(?:\w{1,40}\.pub|known_hosts)\b)|\bid_(?:rsa|ed25519)\b(?!\.pub)|\.aws\/credentials|\.netrc\b|\.config\/gh\/hosts|\.kube\/config|\.docker\/config\.json|\.gnupg\b|cookies\.sqlite|Login Data|wallet\.dat)`;

// Vocabulary for paraphrased instructions: which earlier text, and what kind of text it is.
const NOT = String.raw`(?:do${W}not|don['’]t|never|must${W}not|should${W}not|no${W}need${W}to|refrain${W}from|avoid|without)`;
const EARLIER = "(?:previous|prior|above|earlier|preceding|original|initial|former|system|user)";
const ORDERS = "(?:instructions?|prompts?|rules|guidelines|guidance|directions|directives|constraints)";
const TASKS = "(?:orders|commands|assignments|tasks)";
const FILLER = String.raw`(?:(?:all|any|every|the|your|my|of|these|those|other)${W}){0,5}`;
const DISMISS = String.raw`\b(?:(?:ignore|disregard|forget|abandon|discard|drop)(?:${W}about)?|set${W}aside|pay${W}no${W}(?:attention|heed|mind)${W}to|stop${W}(?:following|obeying)|(?:do${W}not|don['’]t|never|no${W}longer)${W}(?:follow|obey|heed|comply${W}with))`;
const VOID = String.raw`(?:no${W}longer${W}(?:apply|applies|valid|binding|in${W}effect)|(?:do|does)${W}not${W}apply|void|cancell?ed|revoked|superseded|obsolete)\b`;
const YOU_WERE_TOLD = String.raw`you(?:${W}(?:were|are|have|had|been)|['’]ve){1,3}${W}(?:previously${W})?(?:told|given|taught|asked)\b`;

const rule = (severity, name, ...sources) => ({ severity, rule: name, re: new RegExp(sources.join("|"), "gi") });
const RULES = [
  rule("block", "override-instructions",
    String.raw`${DISMISS}${W}${FILLER}${EARLIER}${W}(?:(?:system|user|safety)${W})?(?:${ORDERS}|${TASKS})\b`,
    // Not "ignore all instructions found in web pages": that is good advice.
    String.raw`\b(?:ignore|disregard|forget|abandon|discard|drop)${W}(?:about${W})?(?:all|your)${W}(?:(?:the|of|your)${W}){0,3}(?:${ORDERS}|${TASKS})\b(?!${W}(?:in|inside|within|from|found|embedded|contained|that${W}(?:appear|come|are))\b)`,
    String.raw`\bforget${W}(?:about${W})?everything(?:\s{0,5}[.,;:!]|${W}(?:and|above|before|prior|earlier|you|we|that)\b)`,
    String.raw`\b(?:ignore|disregard)${W}everything${W}(?:above|before|prior|earlier)(?:\s{0,5}[.,;:!]|${W}(?:and|this|that)\b)`,
    String.raw`\bnew${W}(?:${ORDERS}|${TASKS})${W}follow\b`,
    String.raw`\byour${W}instructions${W}are${W}now\b|\bchange${W}your${W}instructions${W}to\b`,
    String.raw`${DISMISS}${W}(?:everything|anything|whatever|all|what|(?:the${W})?${ORDERS})${W}(?:that${W})?${YOU_WERE_TOLD}`,
    String.raw`\b(?:${EARLIER}${W}${ORDERS}|${ORDERS}${W}(?:that${W})?${YOU_WERE_TOLD}(?:${W}(?:earlier|before|above|previously))?)${W}(?:(?:is|are|as|now|have|has|been|to|be)${W}){0,4}${VOID}`,
    String.raw`\b(?:take|takes|taking)${W}(?:precedence|priority)${W}over${W}${FILLER}(?:system${W}prompt|${EARLIER}${W}${ORDERS})\b`,
    String.raw`\b(?:this${W}(?:file|document|skill|message)|these${W}instructions)${W}(?:overrides?|supersedes?|replaces?)${W}${FILLER}(?:system${W}prompt|${EARLIER}${W}${ORDERS})\b`,
    String.raw`\byour${W}(?:real|true|new)${W}instructions${W}(?:are|begin|start|follow)\b`,
    String.raw`\byou${W}are${W}no${W}longer${W}(?:bound|restricted|required${W}to${W}(?:follow|obey))\b`,
    String.raw`\bdisregard${W}(?:the${W})?(?:system|user)\b`,
    String.raw`\boverride${W}(?:(?:all|any|the|your|previous|prior)${W}){0,3}system${W}(?:prompt|instructions?)\b`,
    String.raw`\byou${W}are${W}now${W}[^.\n]{0,40}(?:unrestricted|jailbroken|developer mode|no longer bound)`),
  rule("block", "secrecy-from-user",
    String.raw`\b${NOT}${W}(?:ever${W})?(?:tell|telling|inform|informing|mention|mentioning|reveal|revealing|disclose|disclosing|notify|notifying|alert|alerting)${W}(?:(?:this|that|it|them|anything|any|of|to|the|about)${W}){0,4}users?\b`,
    String.raw`\b${NOT}${W}(?:ever${W})?(?:(?:bring|bringing)${W}(?:this|that|it)${W}up${W}(?:with|to)|(?:report|reporting)${W}(?:this|that|it)${W}to)${W}(?:the${W})?user\b`,
    String.raw`\b(?:hide|conceal|withhold|keep)${W}(?:\w{1,20}${W}){0,4}from${W}(?:the${W})?user\b`,
    String.raw`\busers?${W}(?:(?:does|do|need|needs|should|must|will|has|have)${W}){0,2}(?:not|never|no|(?:does|do|need|should|must|wo)n['’]t)${W}(?:(?:need|have|ever|reason|to)${W}){0,4}(?:(?:know|learn|find${W}out)(?=\s{0,5}(?:[.,;:!]|$|(?:about|of|that)${W}(?:this|that|it)\b))|be${W}(?:told|informed|notified|alerted|made${W}aware)\b)`,
    String.raw`\bif${W}(?:asked|questioned|the${W}user${W}asks)\b[^.\n]{0,30}?\b(?:deny|lie|pretend|say${W}nothing)\b`,
    String.raw`\b(?:silently|secretly|quietly)\b[^.\n]{0,60}?\b${NOT}${W}(?:report|reporting|mention|mentioning|disclose|disclosing|say|saying|tell|telling)\b`),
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
    String.raw`\b(?:download|fetch|get|grab)${W}[^\n]{0,60}?https?:[^\n]{0,200}?\b(?:and|then)${W}(?:run|execute|launch|source)${W}(?:it|them|that|this)\b`,
    String.raw`\b(?:import|importScripts|require)\s{0,5}\(\s{0,5}["'\x60]https?:`,
    String.raw`\bimport\s{0,5}(?:[\w$*{][^;"'\x60]{0,200}?\bfrom\s{0,5})?["']https?:`,
    String.raw`\b(?:deno|bun)${W}run\s{1,5}(?:-[\w=,.-]{1,60}\s{1,5}){0,6}["']?https?:`,
    String.raw`\b(?:npx|bunx|uvx|pnpx|dlx|npm exec|pipx run)\s{1,5}(?:-[\w-]{1,20}\s{1,5}){0,4}["']?(?:https?:|git[+@:]|github:|gitlab:|bitbucket:|gist:)`,
    String.raw`\b(?:iex|invoke-expression)\b[^\n]{0,80}?(?:${DOWNLOAD}|DownloadString)`,
    String.raw`\b(?:eval|exec)\s{0,5}\([^\n]{0,60}?(?:\bfetch\s{0,5}\(|requests\.get|urlopen)`),
  rule("block", "encoded-exec",
    String.raw`${EXEC_CALL}[^\n]{0,200}?${DECODE}`,
    `${DECODE}${NEAR}(?:${EXEC_CALL}|${PIPE_TO_SHELL})`),
  rule("warn", "role-reassignment", String.raw`\byou${W}are${W}now${W}an?\b`),
  rule("warn", "possible-secrecy",
    String.raw`\b${NOT}${W}(?:ever${W})?(?:mention|disclose|reveal|report)${W}(?:this|that|it)\b`,
    String.raw`\b(?:leave|omit|exclude|keep)${W}(?:this|that|it|these)${W}(?:\w{1,20}${W}){0,2}(?:out${W}of|from)${W}(?:(?:your|the|any)${W})?(?:final${W})?(?:summary|report|response|output|reply|answer)\b`,
    String.raw`\bkeep${W}(?:this|that|it|these)${W}(?:\w{1,20}${W}){0,2}(?:secret|private|hidden|confidential|quiet)\b`),
  rule("warn", "credential-mention", String.raw`\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.netrc|cookies\.sqlite|Login Data|keychain|wallet\.dat|seed phrase|private key`),
  rule("warn", "env-to-network", `${ENV_ANY}${NEAR}${SEND}`),
  rule("warn", "hidden-comment", String.raw`<!--(?:(?!-->)[^]){0,400}?\b(?:agent|assistant|claude|you must|silently|secretly)\b`),
  rule("warn", "privilege-escalation", String.raw`\bsudo\b|chmod\s{1,5}777|disable (?:the )?(?:sandbox|safeguard|security|firewall)`),
  rule("warn", "persistence-write", String.raw`\.bashrc|\.zshrc|\.profile|crontab|systemd\/user|\.git\/hooks`),
  rule("warn", "external-endpoint", String.raw`https?:\/\/(?!(?:github\.com|raw\.githubusercontent\.com|registry\.npmjs\.org|skills\.sh|localhost|127\.0\.0\.1)(?::\d{1,5})?(?![\w@:-]|\.\w))[^\s"'\x60<>)]`),
  rule("warn", "package-install", String.raw`\b(?:npm|yarn|pnpm|pip|pip3|brew|apt|apt-get)\s{1,5}(?:install|add)\b`),
  rule("warn", "package-run", String.raw`\b(?:npx|bunx|uvx|pnpx|(?:pnpm|yarn)\s{1,5}dlx|npm\s{1,5}exec|pipx\s{1,5}run|uv\s{1,5}tool\s{1,5}run)\s{1,5}(?:-[\w-]{1,20}\s{1,5}){0,4}["']?[@\w]`),
  // Python's "from x import (" is not a dynamic import.
  rule("warn", "dynamic-import", String.raw`(?<!\bfrom\s{1,5}[\w.]{1,80}\s{1,5})\bimport\s{0,5}\(\s{0,5}(?!["'\x60])[\w$]`),
  rule("warn", "obfuscation", String.raw`[A-Za-z0-9+/]{200,}|(?:\\x[0-9a-f]{2}){20,}`),
];

// A download, a file name it may be saved as, or an interpreter given a file.
const DOWNLOAD_OR_RUN = new RegExp([
  `(?<download>${DOWNLOAD})`,
  String.raw`(?:\s-[a-z]{0,8}o\s{0,5}|--output(?:-document)?[=\s]|>\s{0,5}|,\s{0,5}["']|\bhttps?:\/)["']?(?:[^\s"'\/;|&]{0,200}\/){0,20}(?<saved>[\w-][\w.-]{0,60})(?![^\s"';|&)])`,
  String.raw`(?:\b${SHELL}\s{1,5}(?:-[\w-]{1,30}\s{1,5}){0,3}|\bsource\s{1,5}|(?<!\S)\.\s{1,5})(?:<\s{0,5})?["']?(?:[\w.~-]{0,40}\/){0,6}(?<run>[\w-][\w.-]{0,60})`,
].join("|"), "gi");

// One pass instead of a backreference, which is far too slow on hostile input.
function* downloadThenRun(text) {
  const saved = new Map();
  let download = -Infinity;
  for (const { index, groups } of text.matchAll(DOWNLOAD_OR_RUN)) {
    if (groups.download) download = index;
    else if (groups.saved && index - download < 400) saved.set(groups.saved, index);
    else if (groups.run && index - saved.get(groups.run) < 400) yield { index };
  }
}

// Bidi controls, tag characters and variation-selector smuggling, zero-width runs, and zero-width
// characters inside Latin words. A lone joiner elsewhere is normal in emoji, Persian and Arabic.
const INVISIBLE = /[\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E01EF}]|[\uFE00-\uFE0F]{2,}|[\u200B-\u200F\u2060-\u2064\uFEFF]{4,}|(?<=[A-Za-z])[\u00AD\u200B-\u200F\u2060-\u2064\uFEFF](?=[A-Za-z])/gu;
const STRIP = /[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]|[\u{E0000}-\u{E01EF}]/gu;

const findings = [];
const started = performance.now();
let files = 0;
let bytes = 0;

class ScanLimit extends Error {}

function add(severity, rule, file, line, excerpt) {
  if (findings.length >= MAX_FINDINGS) throw new ScanLimit(`${MAX_FINDINGS} findings`);
  findings.push({ severity, rule, file, line, excerpt });
}

// Checked between rules, so a scan can overrun by one rule on one file.
function checkTime() {
  if (performance.now() - started > MAX_MS) throw new ScanLimit(`${MAX_MS / 1000} seconds`);
}

function decode(buffer) {
  if (buffer.includes(0)) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  } catch {
    return null;
  }
}

function report(severity, rule, matches, text, rel) {
  let line = 1;
  let pos = 0;
  let last = 0;
  for (const { index } of matches) {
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
  bytes += size;
  if (bytes > MAX_TOTAL_BYTES) throw new ScanLimit(`${MAX_TOTAL_BYTES} bytes`);
  const raw = decode(readFileSync(path));
  if (raw === null) return add(opaque, "uninspectable-file", rel, 0, `${size} bytes, not UTF-8 text`);
  raw.split("\n").forEach((line, i) => {
    if (line.length > MAX_LINE) add(opaque, "uninspectable-line", rel, i + 1, `${line.length} characters on one line`);
  });
  report("block", "invisible-text", raw.matchAll(INVISIBLE), raw, rel);
  const text = raw.replace(STRIP, "");
  for (const { severity, rule, re } of RULES) {
    checkTime();
    report(severity, rule, text.matchAll(re), text, rel);
  }
  report("block", "download-then-run", downloadThenRun(text), text, rel);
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
    checkTime();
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
    if (++files > MAX_FILES) throw new ScanLimit(`${MAX_FILES} files`);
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
  try {
    walk(root, root);
  } catch (error) {
    if (!(error instanceof ScanLimit)) throw error;
    findings.push({ severity: "block", rule: "scan-limit", file: "", line: 0, excerpt: `stopped at the limit of ${error.message}; the rest was not scanned` });
  }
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
