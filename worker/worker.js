// Cloudflare Worker: decrypts AES-256-GCM dist/nodes.enc on the edge and
// injects nodes into public skeleton configs from purecores/Config (PUBLIC).

const OWNER = "purecores";
const REPO = "Config";
const RAW_BASE = `https://raw.githubusercontent.com/${OWNER}/${REPO}/main`;
const PLACEHOLDER = "# __ENCRYPTED_PROXIES__";

const ROUTES = {
  "mihomo":           { file: "dist/config.yaml",         name: "config.yaml",         ct: "application/yaml; charset=utf-8", encrypted: true },
  "mihomo-android":   { file: "dist/config-android.yaml", name: "config-android.yaml", ct: "application/yaml; charset=utf-8", encrypted: true },
  "mihomo-win":       { file: "dist/config-win.yaml",     name: "config-win.yaml",     ct: "application/yaml; charset=utf-8", encrypted: true },
  "mihomo-dat":       { file: "dist/config-dat.yaml",     name: "config-dat.yaml",     ct: "application/yaml; charset=utf-8", encrypted: true },
  "shadowrocket":     { file: "shadowrocket.conf",        name: "shadowrocket.conf",   ct: "text/plain; charset=utf-8",       encrypted: false },
  "shadowrocket-sub": { file: null,                       name: "shadowrocket-sub.txt",ct: "text/plain; charset=utf-8",       encrypted: true, subOnly: true },
};

async function decryptNodes(encText, secret) {
  const trimmed = encText.trim();
  if (!trimmed.startsWith("v1:")) throw new Error("Invalid nodes.enc format");
  const raw = Uint8Array.from(atob(trimmed.slice(3)), c => c.charCodeAt(0));
  const keyBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12) }, key, raw.slice(12));
  return JSON.parse(new TextDecoder().decode(plain));
}

async function fetchRaw(path, env) {
  const headers = { "User-Agent": "CF-Worker-Config/2.0" };
  if (env.GITHUB_TOKEN) headers["Authorization"] = `Bearer ${env.GITHUB_TOKEN}`;
  const res = await fetch(`${RAW_BASE}/${path}`, { headers, cf: { cacheTtl: 60, cacheEverything: true } });
  if (!res.ok) throw new Error(`Upstream ${path} HTTP ${res.status}`);
  return res.text();
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET,HEAD,OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type,Authorization",
          "Access-Control-Max-Age": "86400",
        },
      });
    }

    const url = new URL(request.url);
    // Restrict decryption to your private custom domain (blocks *.workers.dev scanning)
    if (env.ALLOWED_HOST && url.hostname.toLowerCase() !== env.ALLOWED_HOST.toLowerCase()) {
      return new Response("Forbidden", { status: 403 });
    }
    if (env.ACCESS_TOKEN && url.searchParams.get("token") !== env.ACCESS_TOKEN) {
      return new Response("Unauthorized", { status: 401 });
    }

    let type = url.pathname.replace(/^\/+|\/+$/g, "") || url.searchParams.get("type") || "";
    type = type.trim().toLowerCase();
    if (!type) return Response.redirect(`${url.origin}/mihomo-android`, 302);

    const route = ROUTES[type];
    if (!route) return new Response(`Invalid type: ${type}`, { status: 403, headers: { "Content-Type": "text/plain; charset=utf-8" } });

    try {
      let body;
      if (!route.encrypted) {
        body = await fetchRaw(route.file, env);
      } else {
        if (!env.NODES_CRYPTO_KEY) return new Response("NODES_CRYPTO_KEY not configured", { status: 500 });
        if (route.subOnly) {
          const nodes = await decryptNodes(await fetchRaw("dist/nodes.enc", env), env.NODES_CRYPTO_KEY);
          body = nodes.shadowrocket_sub;
        } else {
          const [skel, enc] = await Promise.all([fetchRaw(route.file, env), fetchRaw("dist/nodes.enc", env)]);
          const nodes = await decryptNodes(enc, env.NODES_CRYPTO_KEY);
          body = skel.replace(PLACEHOLDER, nodes.proxies_yaml);
        }
      }

      const isBrowser = /Mozilla|Chrome|Safari|Edge|AppleWebKit/i.test(request.headers.get("User-Agent") || "");
      return new Response(body, {
        status: 200,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Cache-Control": "no-store",
          "Content-Type": isBrowser ? "text/plain; charset=utf-8" : route.ct,
          "Content-Disposition": `inline; filename="${route.name}"`,
        },
      });
    } catch (err) {
      return new Response(`Worker error: ${err.message}`, { status: 502, headers: { "Content-Type": "text/plain; charset=utf-8" } });
    }
  },
};
