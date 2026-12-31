#!/usr/bin/env node
import { execSync } from "node:child_process";

const bump = process.argv[2] ?? "patch";

function run(cmd) {
  return execSync(cmd, { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }).trim();
}

const dirty = run("git status --porcelain");
if (dirty) {
  console.error("工作区存在未提交改动，请先提交或暂存后再执行发布。");
  process.exit(1);
}

const newVersion = run(`node scripts/bump-version.mjs ${bump} --print-version`);
const tag = `v${newVersion}`;

console.log(`准备发布 ${tag} ...`);
execSync("git add package.json src-tauri/tauri.conf.json src-tauri/Cargo.toml", { stdio: "inherit" });
try {
  execSync("git add src-tauri/Cargo.lock", { stdio: "ignore" });
} catch {
  // Cargo.lock may not exist yet
}
execSync(`git commit -m "chore(release): ${tag}"`, { stdio: "inherit" });
execSync(`git tag -a ${tag} -m "Release ${tag}"`, { stdio: "inherit" });
execSync(`git push origin HEAD && git push origin ${tag}`, { stdio: "inherit" });
console.log(`已推送 ${tag}，GitHub Actions 将自动构建并发布多端安装包。`);
