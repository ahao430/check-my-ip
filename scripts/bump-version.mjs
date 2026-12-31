#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { execSync } from "node:child_process";

const args = process.argv.slice(2);
const printOnly = args.includes("--print-version");
const targetArg = args.find((a) => !a.startsWith("--")) ?? "patch";

const root = process.cwd();
const pkgPath = path.join(root, "package.json");
const tauriConfPath = path.join(root, "src-tauri", "tauri.conf.json");
const cargoTomlPath = path.join(root, "src-tauri", "Cargo.toml");
const cargoLockPath = path.join(root, "src-tauri", "Cargo.lock");

function parseSemver(ver) {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(ver.trim());
  if (!m) {
    throw new Error(`Invalid semver version: "${ver}"`);
  }
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function nextVersion(current, bump) {
  if (/^\d+\.\d+\.\d+$/.test(bump)) {
    return bump;
  }
  const [major, minor, patch] = parseSemver(current);
  switch (bump) {
    case "major":
      return `${major + 1}.0.0`;
    case "minor":
      return `${major}.${minor + 1}.0`;
    case "patch":
      return `${major}.${minor}.${patch + 1}`;
    default:
      throw new Error(`Unknown bump type "${bump}". Use patch | minor | major | X.Y.Z`);
  }
}

const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
const oldVersion = pkg.version;
const newVersion = nextVersion(oldVersion, targetArg);

// 1. Update package.json
pkg.version = newVersion;
fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n", "utf8");

// 2. Update src-tauri/tauri.conf.json
const tauriConf = JSON.parse(fs.readFileSync(tauriConfPath, "utf8"));
tauriConf.version = newVersion;
fs.writeFileSync(tauriConfPath, JSON.stringify(tauriConf, null, 2) + "\n", "utf8");

// 3. Update version ONLY inside [package] section of src-tauri/Cargo.toml
const cargoToml = fs.readFileSync(cargoTomlPath, "utf8");
const lines = cargoToml.split(/\r?\n/);
let inPackage = false;
let updatedCargo = false;
const newLines = lines.map((line) => {
  const trimmed = line.trim();
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    inPackage = trimmed === "[package]";
    return line;
  }
  if (inPackage && !updatedCargo && /^version\s*=\s*"[^"]+"/.test(trimmed)) {
    updatedCargo = true;
    return `version = "${newVersion}"`;
  }
  return line;
});
if (!updatedCargo) {
  throw new Error("Could not find version field under [package] in src-tauri/Cargo.toml");
}
fs.writeFileSync(cargoTomlPath, newLines.join("\n"), "utf8");

// 4. Refresh Cargo.lock entry for check-my-ip if lockfile exists
if (fs.existsSync(cargoLockPath)) {
  let refreshed = false;
  try {
    execSync("cargo update -p check-my-ip --offline", {
      cwd: path.join(root, "src-tauri"),
      stdio: "ignore",
    });
    refreshed = true;
  } catch {
    refreshed = false;
  }
  if (!refreshed) {
    const lock = fs.readFileSync(cargoLockPath, "utf8");
    const pkgBlockRegex = /(\[\[package\]\]\s+name\s*=\s*"check-my-ip"\s+version\s*=\s*")[^"]+(")/;
    if (pkgBlockRegex.test(lock)) {
      fs.writeFileSync(cargoLockPath, lock.replace(pkgBlockRegex, `$1${newVersion}$2`), "utf8");
    }
  }
}

if (printOnly) {
  process.stdout.write(newVersion);
} else {
  console.log(`${oldVersion} -> ${newVersion}`);
}
