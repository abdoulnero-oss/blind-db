import { register } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

const rootDir = path.resolve(import.meta.dirname, "..");
const shimUrl = pathToFileURL(path.join(rootDir, "scripts/vitest-shim.mjs")).href;
const cryptoIndexUrl = pathToFileURL(path.join(rootDir, "packages/crypto/dist/index.js")).href;
const cryptoBrowserUrl = pathToFileURL(path.join(rootDir, "packages/crypto/dist/browser.js")).href;
const pgSdkIndexUrl = pathToFileURL(path.join(rootDir, "packages/pg-sdk/dist/index.js")).href;
const pgProxyIndexUrl = pathToFileURL(path.join(rootDir, "packages/pg-proxy/dist/index.js")).href;

const hookSource = `
export async function resolve(specifier, context, nextResolve) {
  if (specifier === "vitest") {
    return { url: ${JSON.stringify(shimUrl)}, shortCircuit: true };
  }
  if (specifier === "@blind-db/crypto") {
    return { url: ${JSON.stringify(cryptoIndexUrl)}, shortCircuit: true };
  }
  if (specifier === "@blind-db/crypto/browser") {
    return { url: ${JSON.stringify(cryptoBrowserUrl)}, shortCircuit: true };
  }
  if (specifier === "@blind-db/pg") {
    return { url: ${JSON.stringify(pgSdkIndexUrl)}, shortCircuit: true };
  }
  if (specifier === "@blind-db/pg-proxy") {
    return { url: ${JSON.stringify(pgProxyIndexUrl)}, shortCircuit: true };
  }
  return nextResolve(specifier, context);
}
`;

register(`data:text/javascript,${encodeURIComponent(hookSource)}`);
