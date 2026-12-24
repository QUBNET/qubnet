// Serves the built web app in production with security headers and real 404s.
import { createServer } from "node:http";
import { readFileSync, readdirSync } from "node:fs";
import { extname, join, relative, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { gzipSync } from "node:zlib";

// Keep in step with the routes in src/App.tsx.
export const APP_ROUTES = ["/", "/programs", "/accounts", "/transactions", "/ascii", "/standards", "/observatory", "/signing", "/watch", "/about", "/docs"];

// i.replit.com is the analytics script Replit adds to published pages.
export const SECURITY_HEADERS = {
  "Content-Security-Policy": [
    "default-src 'self'",
    "script-src 'self' https://i.replit.com",
    "connect-src 'self' https://i.replit.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: blob:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; "),
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
};

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".txt": "text/plain; charset=utf-8",
  ".json": "application/json; charset=utf-8",
};

export function createStaticServer(root) {
  // Only files present at startup can be served, so request paths never reach the disk.
  const files = new Map();
  for (const entry of readdirSync(root, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const path = join(entry.parentPath, entry.name);
    const body = readFileSync(path);
    const type = TYPES[extname(path)] ?? "application/octet-stream";
    files.set("/" + relative(root, path).split(sep).join("/"), {
      body,
      type,
      gzip: /^(text|application\/json|image\/svg)/.test(type) ? gzipSync(body) : null,
    });
  }
  const index = files.get("/index.html");
  if (!index) throw new Error("Build the app before starting the server.");

  return createServer((req, res) => {
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, { Allow: "GET, HEAD" }).end();
      return;
    }
    const path = (req.url ?? "/").split("?")[0];
    const route = path.length > 1 ? path.replace(/\/$/, "") : path;
    const file = files.get(path) ?? (APP_ROUTES.includes(route) ? index : null);
    // Unknown paths still get the app's "not found" screen, with a 404 status.
    const { body, gzip, type } = file ?? index;
    const zipped = gzip && /\bgzip\b/.test(req.headers["accept-encoding"] ?? "");
    res.writeHead(file ? 200 : 404, {
      "Content-Type": type,
      "Content-Length": (zipped ? gzip : body).length,
      "Cache-Control": file && path.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache",
      Vary: "Accept-Encoding",
      ...(zipped ? { "Content-Encoding": "gzip" } : {}),
    });
    res.end(req.method === "HEAD" ? undefined : zipped ? gzip : body);
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const port = Number(process.env.PORT);
  if (!port) throw new Error("PORT environment variable is required.");
  createStaticServer(fileURLToPath(new URL("./dist/public/", import.meta.url))).listen(port, "0.0.0.0");
}
