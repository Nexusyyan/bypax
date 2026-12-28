#!/usr/bin/env node
/**
 * Bypax macOS dual-arch Release Packager (Plan B local Apple Silicon builder).
 *
 * Builds (unless --skip-build) aarch64 and/or x86_64 Bypax.app + bypax-cli +
 * bypax-service, downloads SHA-256-verified official sing-box v1.14.11, checks
 * Mach-O exports, signs via scripts/sign_macos_local.sh, and emits:
 *   - bypax-v{version}-aarch64-macos.dmg
 *   - bypax-v{version}-aarch64-macos.app.tar.gz
 *   - bypax-v{version}-x86_64-macos.dmg
 *   - bypax-v{version}-x86_64-macos.app.tar.gz
 *   - SHA256SUMS.txt
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");

const SINGBOX_VERSION = "v1.14.11";
const ARCH_TARGETS = {
  arm64: {
    arch: "aarch64",
    rustTarget: "aarch64-apple-darwin",
    singboxArch: "darwin-arm64",
    singboxSha256: "d0a70b99f597a6c8fdda1e74f3d378f534dea04c2ca43517f25717545b33f01a",
  },
  x64: {
    arch: "x86_64",
    rustTarget: "x86_64-apple-darwin",
    singboxArch: "darwin-amd64",
    singboxSha256: "b279108c39f7ad7c5c949e41abf451277df2ef6b09c5561739d2df63eb53607b",
  },
};

function parseArgs(argv) {
  const opts = {
    skipBuild: false,
    outDir: path.join(ROOT, "dist-release"),
    identity: process.env.BYPAX_CODESIGN_IDENTITY || "",
    version: "",
    arch: "all",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      console.log(
        "Usage: node scripts/package-macos.mjs [--out-dir DIR] [--version X.Y.Z] [--arch all|arm64|x64] [--skip-build] [--identity ID]",
      );
      process.exit(0);
    } else if (arg === "--skip-build") {
      opts.skipBuild = true;
    } else if (arg === "--out-dir" && argv[i + 1]) {
      opts.outDir = path.resolve(ROOT, argv[++i]);
    } else if (arg === "--identity" && argv[i + 1]) {
      opts.identity = argv[++i];
    } else if (arg === "--version" && argv[i + 1]) {
      opts.version = argv[++i].replace(/^v/, "");
    } else if (arg === "--arch" && argv[i + 1]) {
      opts.arch = argv[++i].toLowerCase();
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

function readWorkspaceVersion() {
  const cargoToml = fs.readFileSync(path.join(ROOT, "Cargo.toml"), "utf8");
  const match = cargoToml.match(/^\s*version\s*=\s*"([^"]+)"/m);
  if (!match) throw new Error("Could not parse version from Cargo.toml");
  const version = match[1].trim();
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(ROOT, "src-tauri", "tauri.conf.json"), "utf8"),
  );
  if (pkg.version !== version || tauriConf.version !== version) {
    throw new Error(
      `Version mismatch: Cargo.toml=${version}, package.json=${pkg.version}, tauri.conf.json=${tauriConf.version}`,
    );
  }
  return version;
}

function run(cmd, args, options = {}) {
  console.log(`[package-macos] $ ${cmd} ${args.join(" ")}`);
  execFileSync(cmd, args, { cwd: ROOT, stdio: "inherit", ...options });
}

function sha256File(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function verifyExportsOnlyMain(binaryPath) {
  const out = execFileSync("dyld_info", ["-exports", binaryPath], { encoding: "utf8" });
  const exported = [];
  for (const line of out.split(/\r?\n/)) {
    const m = line.match(/^\s*0x[0-9A-Fa-f]+\s+(\S+)/);
    if (m && m[1] !== "__mh_execute_header") {
      exported.push(m[1]);
    }
  }
  if (exported.length !== 1 || exported[0] !== "_main") {
    throw new Error(
      `Expected dyld_info -exports in ${binaryPath} to contain ONLY _main, found: [${exported.join(", ")}]`,
    );
  }
}

function createUlmoDmg(volname, srcDir, dmgPath) {
  const maxAttempts = 3;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    fs.rmSync(dmgPath, { force: true });
    try {
      run("hdiutil", [
        "create",
        "-volname",
        volname,
        "-srcfolder",
        srcDir,
        "-ov",
        "-format",
        "ULMO",
        dmgPath,
      ]);
      return;
    } catch (err) {
      if (attempt === maxAttempts) throw err;
      console.warn(`[package-macos] hdiutil create attempt ${attempt} failed; retrying in 2s...`);
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000);
    }
  }
}

function ensureOfficialSingbox(targetSpec) {
  const verNum = SINGBOX_VERSION.replace(/^v/, "");
  const tarName = `sing-box-${verNum}-${targetSpec.singboxArch}.tar.gz`;
  const cacheDir = path.join(os.tmpdir(), "bypax-singbox-cache");
  fs.mkdirSync(cacheDir, { recursive: true });
  const tarPath = path.join(cacheDir, tarName);

  if (!fs.existsSync(tarPath) || sha256File(tarPath) !== targetSpec.singboxSha256) {
    const url = `https://github.com/SagerNet/sing-box/releases/download/${SINGBOX_VERSION}/${tarName}`;
    run("curl", ["-fSL", "--retry", "3", "--retry-delay", "3", "-o", tarPath, url]);
    const gotSha = sha256File(tarPath);
    if (gotSha !== targetSpec.singboxSha256) {
      fs.rmSync(tarPath, { force: true });
      throw new Error(
        `sing-box SHA-256 mismatch for ${tarName}: expected ${targetSpec.singboxSha256}, got ${gotSha}`,
      );
    }
  }

  const extractDir = fs.mkdtempSync(path.join(os.tmpdir(), "bypax-sb-extract-"));
  run("tar", ["-xzf", tarPath, "-C", extractDir]);
  const found = execFileSync("find", [extractDir, "-type", "f", "-name", "sing-box"], {
    encoding: "utf8",
  })
    .trim()
    .split(/\r?\n/)
    .find(Boolean);
  if (!found || !fs.existsSync(found)) {
    fs.rmSync(extractDir, { recursive: true, force: true });
    throw new Error(`Failed to locate sing-box binary inside ${tarName}`);
  }
  return { binPath: found, cleanupDir: extractDir };
}

function selectTargets(archOpt) {
  if (archOpt === "all") return [ARCH_TARGETS.arm64, ARCH_TARGETS.x64];
  if (archOpt === "arm64" || archOpt === "aarch64") return [ARCH_TARGETS.arm64];
  if (archOpt === "x64" || archOpt === "x86_64" || archOpt === "amd64") return [ARCH_TARGETS.x64];
  throw new Error(`Unsupported --arch value '${archOpt}'. Expected all, arm64, or x64.`);
}

function main() {
  if (process.platform !== "darwin") {
    throw new Error("scripts/package-macos.mjs must run on macOS.");
  }

  const opts = parseArgs(process.argv.slice(2));
  const version = opts.version || readWorkspaceVersion();
  const tag = `v${version}`;
  const targets = selectTargets(opts.arch);

  const skillSrc = path.join(ROOT, "skills", "bypax-agent", "SKILL.md");
  if (!fs.existsSync(skillSrc)) {
    throw new Error(`Required skill file missing: ${skillSrc}`);
  }

  fs.mkdirSync(opts.outDir, { recursive: true });
  const produced = [];

  for (const spec of targets) {
    console.log(`[package-macos] === Packaging Bypax ${tag} (${spec.rustTarget}) ===`);
    if (!opts.skipBuild) {
      run("cargo", [
        "build",
        "--release",
        "--target",
        spec.rustTarget,
        "-p",
        "bypax-cli",
        "-p",
        "bypax-service",
      ]);
      run("pnpm", ["tauri", "build", "--target", spec.rustTarget, "--bundles", "app"]);
    }

    const appSrc = path.join(ROOT, "target", spec.rustTarget, "release", "bundle", "macos", "Bypax.app");
    const cliSrc = path.join(ROOT, "target", spec.rustTarget, "release", "bypax-cli");
    const svcSrc = path.join(ROOT, "target", spec.rustTarget, "release", "bypax-service");
    for (const reqPath of [appSrc, cliSrc, svcSrc]) {
      if (!fs.existsSync(reqPath)) {
        throw new Error(`Expected build output missing: ${reqPath}`);
      }
    }

    const sb = ensureOfficialSingbox(spec);
    const stageRoot = fs.mkdtempSync(path.join(os.tmpdir(), `bypax-dmg-${spec.arch}-`));
    try {
      const appDst = path.join(stageRoot, "Bypax.app");
      run("ditto", [appSrc, appDst]);

      const coreDir = path.join(appDst, "Contents", "MacOS", "core");
      const skillsDstDir = path.join(appDst, "Contents", "Resources", "skills", "bypax-agent");
      fs.mkdirSync(coreDir, { recursive: true });
      fs.mkdirSync(skillsDstDir, { recursive: true });

      const cliDst = path.join(appDst, "Contents", "MacOS", "bypax-cli");
      const svcDst = path.join(appDst, "Contents", "MacOS", "bypax-service");
      const sbDst = path.join(coreDir, "sing-box");
      fs.copyFileSync(cliSrc, cliDst);
      fs.copyFileSync(svcSrc, svcDst);
      fs.copyFileSync(sb.binPath, sbDst);
      fs.chmodSync(cliDst, 0o755);
      fs.chmodSync(svcDst, 0o755);
      fs.chmodSync(sbDst, 0o755);

      fs.copyFileSync(skillSrc, path.join(skillsDstDir, "SKILL.md"));
      for (const doc of ["LICENSE", "THIRD_PARTY_NOTICES.md"]) {
        const src = path.join(ROOT, doc);
        if (fs.existsSync(src)) {
          fs.copyFileSync(src, path.join(appDst, "Contents", "Resources", doc));
          fs.copyFileSync(src, path.join(stageRoot, doc));
        }
      }

      verifyExportsOnlyMain(path.join(appDst, "Contents", "MacOS", "bypax"));
      verifyExportsOnlyMain(cliDst);
      verifyExportsOnlyMain(svcDst);

      const localSignScript = path.join(ROOT, "scripts", "sign_macos_local.sh");
      if (!opts.identity && fs.existsSync(localSignScript)) {
        run("bash", [localSignScript, appDst]);
      } else {
        const id = opts.identity || "-";
        for (const nested of [cliDst, svcDst, sbDst]) {
          run("codesign", ["--force", "--sign", id, nested]);
        }
        run("codesign", ["--force", "--deep", "--sign", id, appDst]);
        run("codesign", ["--verify", "--deep", "--strict", "--verbose=2", appDst]);
      }

      fs.symlinkSync("/Applications", path.join(stageRoot, "Applications"));
      const dmgSkillDir = path.join(stageRoot, "skills", "bypax-agent");
      fs.mkdirSync(dmgSkillDir, { recursive: true });
      fs.copyFileSync(skillSrc, path.join(dmgSkillDir, "SKILL.md"));

      const dmgName = `bypax-${tag}-${spec.arch}-macos.dmg`;
      const tarName = `bypax-${tag}-${spec.arch}-macos.app.tar.gz`;
      const dmgPath = path.join(opts.outDir, dmgName);
      const tarPath = path.join(opts.outDir, tarName);
      fs.rmSync(tarPath, { force: true });

      createUlmoDmg(`Bypax ${tag}`, stageRoot, dmgPath);
      run("tar", ["-czf", tarPath, "-C", stageRoot, "Bypax.app"], {
        env: { ...process.env, COPYFILE_DISABLE: "1" },
      });

      produced.push(dmgName, tarName);
    } finally {
      fs.rmSync(stageRoot, { recursive: true, force: true });
      fs.rmSync(sb.cleanupDir, { recursive: true, force: true });
    }
  }

  produced.sort();
  const sums = produced.map((name) => `${sha256File(path.join(opts.outDir, name))}  ${name}`);
  fs.writeFileSync(path.join(opts.outDir, "SHA256SUMS.txt"), `${sums.join("\n")}\n`, "utf8");
  for (const name of produced) {
    const stat = fs.statSync(path.join(opts.outDir, name));
    console.log(`[package-macos] Artifact: ${name} (${(stat.size / (1024 * 1024)).toFixed(2)} MB)`);
  }
}

main();
