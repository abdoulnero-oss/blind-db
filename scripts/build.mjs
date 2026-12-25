import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

function resolveBinary(binName) {
  const candidates = [
    path.join(rootDir, "node_modules", ".bin", binName),
    path.resolve(rootDir, "..", "pg-sandbox-mcp", "node_modules", ".bin", binName),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return binName;
}

const tscBin = resolveBinary("tsc");
const esbuildBin = resolveBinary("esbuild");

console.log("[blind-db] 1/5 Building @blind-db/crypto...");
execFileSync(tscBin, ["-p", path.join(rootDir, "packages/crypto/tsconfig.json")], {
  stdio: "inherit",
});

console.log("[blind-db] 2/5 Building @blind-db/pg...");
execFileSync(tscBin, ["-p", path.join(rootDir, "packages/pg-sdk/tsconfig.json")], {
  stdio: "inherit",
});

console.log("[blind-db] 3/5 Building @blind-db/pg-proxy...");
execFileSync(tscBin, ["-p", path.join(rootDir, "packages/pg-proxy/tsconfig.json")], {
  stdio: "inherit",
});

console.log("[blind-db] 4/5 Building @blind-db/server...");
execFileSync(tscBin, ["-p", path.join(rootDir, "apps/server/tsconfig.json")], {
  stdio: "inherit",
});

console.log("[blind-db] 5/5 Building @blind-db/web...");
const viteBin = path.join(rootDir, "node_modules", ".bin", "vite");
const hasRealReact = fs.existsSync(path.join(rootDir, "node_modules", "react"));

if (fs.existsSync(viteBin) && hasRealReact) {
  execFileSync(viteBin, ["build"], {
    cwd: path.join(rootDir, "apps/web"),
    stdio: "inherit",
  });
} else {
  const webDist = path.join(rootDir, "apps/web/dist");
  fs.mkdirSync(path.join(webDist, "assets"), { recursive: true });

  const shimDir = path.join(rootDir, "scripts/offline-react");
  const cryptoBrowserSrc = path.join(rootDir, "packages/crypto/src/browser.ts");

  execFileSync(
    esbuildBin,
    [
      path.join(rootDir, "apps/web/src/main.tsx"),
      "--bundle",
      "--format=esm",
      "--target=es2022",
      "--jsx=automatic",
      `--alias:react=${shimDir}`,
      `--alias:react-dom=${shimDir}`,
      `--alias:@blind-db/crypto/browser=${cryptoBrowserSrc}`,
      `--outfile=${path.join(webDist, "assets/app.js")}`,
    ],
    { stdio: "inherit" },
  );

  const htmlTemplate = fs.readFileSync(
    path.join(rootDir, "apps/web/index.html"),
    "utf8",
  );
  const builtHtml = htmlTemplate
    .replace(
      "</head>",
      '    <link rel="stylesheet" href="/assets/app.css" />\n  </head>',
    )
    .replace('src="/src/main.tsx"', 'src="/assets/app.js"');

  fs.writeFileSync(path.join(webDist, "index.html"), builtHtml, "utf8");
  console.log("[blind-db] Web bundle built cleanly into apps/web/dist.");
}
