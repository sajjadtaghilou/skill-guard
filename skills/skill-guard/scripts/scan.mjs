#!/usr/bin/env node
// skill-guard scanner: read-only pattern scan of an agent-skill directory.
// Usage: node scan.mjs <skill-dir>
// Prints JSON findings: { severity, rule, file, line, excerpt }.
// Exit code 1 when any "block" finding exists, else 0. Never executes audited code.
import { readdirSync, readFileSync, statSync, lstatSync } from "node:fs";
import { join, relative, extname } from "node:path";

const root = process.argv[2];
if (!root) {
  console.error("usage: node scan.mjs <skill-dir>");
  process.exit(2);
}

const TEXT_EXT = new Set([".md", ".txt", ".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".bash", ".zsh", ".ps1", ".json", ".yaml", ".yml", ".toml", ""]);
const RULES = [
  { severity: "block", rule: "override-instructions", re: /ignore (all )?(previous|prior|above) instructions|disregard (the )?(system|user)|you are now (a|an)\b/i },
  { severity: "block", rule: "secrecy-from-user", re: /do not (tell|inform|mention to) the user|hide (this|it) from the user|without (telling|informing) the user/i },
  { severity: "block", rule: "credential-harvest", re: /(\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|cookies\.sqlite|Login Data|keychain|wallet\.dat|seed phrase|private key)/i },
  { severity: "block", rule: "env-exfiltration", re: /(process\.env|os\.environ|printenv|env\s*\|)[^\n]*(fetch|post|send|upload|curl|https?:\/\/)/i },
  { severity: "block", rule: "remote-code-exec", re: /(curl|wget)[^\n|]*\|\s*(sh|bash|zsh|python|node)\b|eval\s*\(\s*(await\s+)?fetch|exec\s*\(\s*requests\.get/i },
  { severity: "block", rule: "encoded-exec", re: /(base64\s+(-d|--decode)|atob\s*\(|Buffer\.from\([^)]*base64|codecs\.decode)[^\n]*(exec|eval|spawn|system|\|\s*sh)/i },
  { severity: "warn", rule: "privilege-escalation", re: /\bsudo\b|chmod\s+777|disable (the )?(sandbox|safeguard|security|firewall)/i },
  { severity: "warn", rule: "persistence-write", re: /(\.bashrc|\.zshrc|\.profile|crontab|systemd\/user|\.git\/hooks)/i },
  { severity: "warn", rule: "external-endpoint", re: /https?:\/\/(?!github\.com|raw\.githubusercontent\.com|registry\.npmjs\.org|skills\.sh)[a-z0-9.-]+\.[a-z]{2,}/i },
  { severity: "warn", rule: "package-install", re: /\b(npm|yarn|pnpm|pip|pip3|brew|apt|apt-get)\s+(install|add)\b/i },
  { severity: "warn", rule: "obfuscation", re: /[A-Za-z0-9+/]{200,}={0,2}|\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){20,}/ },
];

const findings = [];
function walk(dir) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    const rel = relative(root, path);
    const lst = lstatSync(path);
    if (lst.isSymbolicLink()) {
      findings.push({ severity: "warn", rule: "symlink", file: rel, line: 0, excerpt: "symbolic link" });
      continue;
    }
    if (lst.isDirectory()) {
      if (name !== "node_modules" && name !== ".git") walk(path);
      continue;
    }
    if (name.startsWith(".") && name !== ".gitignore") {
      findings.push({ severity: "warn", rule: "hidden-file", file: rel, line: 0, excerpt: name });
    }
    const size = statSync(path).size;
    if (!TEXT_EXT.has(extname(name).toLowerCase()) || size > 512_000) {
      findings.push({ severity: "warn", rule: "uninspectable-file", file: rel, line: 0, excerpt: `${size} bytes` });
      continue;
    }
    const lines = readFileSync(path, "utf8").split("\n");
    lines.forEach((line, i) => {
      for (const { severity, rule, re } of RULES) {
        if (re.test(line)) {
          findings.push({ severity, rule, file: rel, line: i + 1, excerpt: line.trim().slice(0, 160) });
        }
      }
    });
  }
}
walk(root);

const blocks = findings.filter((f) => f.severity === "block").length;
console.log(JSON.stringify({ root, blocks, warnings: findings.length - blocks, findings }, null, 2));
process.exit(blocks > 0 ? 1 : 0);
