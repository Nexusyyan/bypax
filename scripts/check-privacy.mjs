#!/usr/bin/env node
// Generic repository privacy & secret hygiene scanner (pure 7-bit ASCII, zero external deps).
// Scans tracked/workspace text files for private keys, token prefixes, non-generic local user
// home paths, personal email domains, local agent skill paths, and concrete CGNAT host IPs.

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const ROOT = process.cwd();

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "target",
  "dist",
  "core",
  "runtime",
  "bypax-data",
]);

const IGNORED_FILES = new Set([
  "pnpm-lock.yaml",
  "Cargo.lock",
]);

const BINARY_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".icns",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".exe",
  ".dll",
  ".sys",
  ".so",
  ".dylib",
  ".db",
  ".sqlite",
  ".sqlite3",
  ".srs",
  ".zip",
  ".tar",
  ".gz",
  ".7z",
  ".pdf",
]);

const ALLOWED_GENERIC_USERS = new Set([
  "demo",
  "dev",
  "test",
  "alice",
  "bob",
  "user",
  "example",
  "runner",
  "admin",
  "guest",
  "public",
  "default",
  "username",
  "yourname",
  "someone",
]);

const ALLOWED_EMAIL_LOCALS = new Set([
  "example",
  "user",
  "test",
  "demo",
  "alice",
  "bob",
  "noreply",
]);

const PEM_KEY_RE = new RegExp(
  "-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE" + " KEY-----",
  "g",
);

const TOKEN_PATTERNS = [
  { name: "GitHub token prefix", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { name: "GitHub fine-grained PAT", re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { name: "API secret key prefix", re: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: "AWS access key ID", re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "Slack token prefix", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: "Google API key prefix", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
];

const MAC_USER_PATH_RE = /\/Users\/([A-Za-z0-9][A-Za-z0-9._-]*)(?=[/\s"'`)\]}]|$)/g;
const WIN_USER_PATH_RE = /(?:^|[^A-Za-z])C:(?:\\|\\\\|\/)Users(?:\\|\\\\|\/)([A-Za-z0-9][A-Za-z0-9._-]*)(?=[\\/\s"'`)\]}]|$)/gi;
const PERSONAL_EMAIL_RE = /\b([A-Za-z0-9._%+-]+)@(?:gmail\.com|qq\.com|163\.com|126\.com|icloud\.com|me\.com|hotmail\.com|outlook\.com|yahoo\.com|foxmail\.com)\b/gi;
const CGNAT_100_64_RE = /\b100\.64\.(\d{1,3})\.(\d{1,3})(\/\d{1,2})?\b/g;
const LOCAL_AGENT_SKILL_RE = new RegExp("\\.agents[\\\\/]skills\\b", "gi");

function listCandidateFiles() {
  try {
    const out = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
      cwd: ROOT,
      encoding: "utf8",
      maxBuffer: 32 * 1024 * 1024,
    });
    return out
      .split("\0")
      .filter(Boolean)
      .filter((rel) => {
        const base = path.basename(rel);
        if (IGNORED_FILES.has(base)) return false;
        const ext = path.extname(rel).toLowerCase();
        if (BINARY_EXTS.has(ext)) return false;
        return fs.existsSync(path.join(ROOT, rel));
      });
  } catch {
    const files = [];
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.isDirectory()) {
          if (IGNORED_DIRS.has(entry.name)) continue;
          walk(path.join(dir, entry.name));
        } else if (entry.isFile()) {
          if (IGNORED_FILES.has(entry.name)) continue;
          const ext = path.extname(entry.name).toLowerCase();
          if (BINARY_EXTS.has(ext)) continue;
          files.push(path.relative(ROOT, path.join(dir, entry.name)));
        }
      }
    };
    walk(ROOT);
    return files;
  }
}

function scanFile(relPath) {
  const fullPath = path.join(ROOT, relPath);
  const buf = fs.readFileSync(fullPath);
  // Skip binary buffers containing NUL bytes
  if (buf.includes(0)) return [];

  const text = buf.toString("utf8");
  const lines = text.split(/\r?\n/);
  const hits = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;

    PEM_KEY_RE.lastIndex = 0;
    if (PEM_KEY_RE.test(line)) {
      hits.push({ file: relPath, line: lineNo, kind: "PEM private key header" });
    }

    for (const pat of TOKEN_PATTERNS) {
      pat.re.lastIndex = 0;
      if (pat.re.test(line)) {
        hits.push({ file: relPath, line: lineNo, kind: pat.name });
      }
    }

    MAC_USER_PATH_RE.lastIndex = 0;
    for (const m of line.matchAll(MAC_USER_PATH_RE)) {
      const user = m[1].toLowerCase();
      if (!ALLOWED_GENERIC_USERS.has(user)) {
        hits.push({
          file: relPath,
          line: lineNo,
          kind: `Non-generic macOS user path (/Users/${m[1]})`,
        });
      }
    }

    WIN_USER_PATH_RE.lastIndex = 0;
    for (const m of line.matchAll(WIN_USER_PATH_RE)) {
      const user = m[1].toLowerCase();
      if (!ALLOWED_GENERIC_USERS.has(user)) {
        hits.push({
          file: relPath,
          line: lineNo,
          kind: `Non-generic Windows user path (C:\\Users\\${m[1]})`,
        });
      }
    }

    PERSONAL_EMAIL_RE.lastIndex = 0;
    for (const m of line.matchAll(PERSONAL_EMAIL_RE)) {
      const local = m[1].toLowerCase();
      if (!ALLOWED_EMAIL_LOCALS.has(local)) {
        hits.push({
          file: relPath,
          line: lineNo,
          kind: `Personal email address (${m[0]})`,
        });
      }
    }

    CGNAT_100_64_RE.lastIndex = 0;
    for (const m of line.matchAll(CGNAT_100_64_RE)) {
      const o3 = m[1];
      const o4 = m[2];
      const cidr = m[3] || "";
      // Allow RFC 6598 CGNAT range CIDR constant 100.64.0.0/10
      if (o3 === "0" && o4 === "0" && cidr === "/10") {
        continue;
      }
      hits.push({
        file: relPath,
        line: lineNo,
        kind: `Concrete CGNAT host IP (${m[0]})`,
      });
    }

    LOCAL_AGENT_SKILL_RE.lastIndex = 0;
    if (LOCAL_AGENT_SKILL_RE.test(line)) {
      hits.push({
        file: relPath,
        line: lineNo,
        kind: "Local agent skills path reference",
      });
    }
  }

  return hits;
}

const files = listCandidateFiles();
const allHits = [];
for (const rel of files) {
  allHits.push(...scanFile(rel));
}

if (allHits.length > 0) {
  console.error(`FAIL: privacy hygiene check found ${allHits.length} issue(s):`);
  for (const h of allHits) {
    console.error(`  - ${h.file}:${h.line} [${h.kind}]`);
  }
  process.exit(1);
}

console.log(`OK: privacy hygiene check passed (${files.length} files scanned)`);
