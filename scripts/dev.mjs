import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

const viteBin = path.join(rootDir, "node_modules", ".bin", "vite");
const hasRealReact = fs.existsSync(path.join(rootDir, "node_modules", "react"));

// Ensure crypto and server (and offline web bundle if Vite isn't installed) are built
await import("./build.mjs");

const children = [];

// 1. Start Blind Cloud Server on port 4000
const serverProc = spawn(
  process.execPath,
  ["--no-warnings", path.join(rootDir, "apps/server/dist/index.js")],
  {
    cwd: path.join(rootDir, "apps/server"),
    stdio: "inherit",
    env: { ...process.env, PORT: process.env.PORT ?? "4000" },
  },
);
children.push(serverProc);

// 2. Start Vite dev server on port 5173 when installed
if (fs.existsSync(viteBin) && hasRealReact) {
  const webProc = spawn(viteBin, ["--port", "5173"], {
    cwd: path.join(rootDir, "apps/web"),
    stdio: "inherit",
  });
  children.push(webProc);
} else {
  console.log(
    "[blind-db] Full-stack Split-Screen UI + Blind API available at http://localhost:4000",
  );
}

function shutdown() {
  for (const child of children) {
    child.kill("SIGTERM");
  }
  process.exit(0);
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
