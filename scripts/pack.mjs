import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";

const root = process.cwd();
const distDir = path.join(root, "dist");
const stageDir = path.join(distDir, "package");
const zipPath = path.join(distDir, "komari-plugin-cpu-steal.zip");

fs.rmSync(stageDir, { recursive: true, force: true });
fs.mkdirSync(path.join(stageDir, "assets"), { recursive: true });

fs.copyFileSync(path.join(root, "komari-plugin.json"), path.join(stageDir, "komari-plugin.json"));
fs.copyFileSync(path.join(distDir, "script.js"), path.join(stageDir, "script.js"));
fs.copyFileSync(path.join(root, "assets", "icon.svg"), path.join(stageDir, "assets", "icon.svg"));

if (fs.existsSync(zipPath)) fs.unlinkSync(zipPath);
execFileSync("zip", ["-rq", zipPath, "."], { cwd: stageDir, stdio: "inherit" });
console.log(`[pack] Created ${zipPath}`);
