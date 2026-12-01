import http from "node:http";
import { pathToFileURL } from "node:url";

export * from "../../control-api/src/index.js";

const isMainEntry =
  typeof process !== "undefined" &&
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMainEntry) {
  const host = process.env["BOUNDARY_HOST"] || "0.0.0.0";
  const port = Number(process.env["PORT"] || process.env["DASHBOARD_PORT"] || 5173);
  const controlApiUrl = (process.env["CONTROL_API_URL"] || "http://127.0.0.1:8080").replace(/\/+$/, "");

  const server = http.createServer(async (req, res) => {
    try {
      const targetUrl = `${controlApiUrl}${req.url ?? "/"}`;
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
      const headers: Record<string, string> = {};
      if (req.headers["content-type"]) headers["content-type"] = String(req.headers["content-type"]);
      if (req.headers["authorization"]) headers["authorization"] = String(req.headers["authorization"]);

      const upstream = await fetch(targetUrl, {
        method: req.method ?? "GET",
        headers,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
        signal: AbortSignal.timeout(5000),
      });

      const outHeaders: Record<string, string> = {};
      const ct = upstream.headers.get("content-type");
      if (ct) outHeaders["content-type"] = ct;
      res.writeHead(upstream.status, outHeaders);
      res.end(Buffer.from(await upstream.arrayBuffer()));
    } catch (err: any) {
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: `Dashboard upstream unreachable: ${err.message}` }));
    }
  });

  server.listen(port, host, () => {
    console.log(`[BOUNDARY Dashboard] Listening on http://${host}:${port} -> ${controlApiUrl}`);
  });
}
