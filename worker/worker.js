// Cloudflare Worker: decrypts AES-256-GCM dist/nodes.enc on the edge, injects
// nodes into public skeletons from purecores/Config, proxies fresh rulesets via
// /rules/* (60s edge cache + ETag/304), and forwards live quota headers.

const OWNER = "purecores";
const REPO = "Config";
const RAW_BASE = `https://raw.githubusercontent.com/${OWNER}/${REPO}/main`;
const META_GEOIP_RAW = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip";
const JSD_SELF_PREFIX = `https://testingcf.jsdelivr.net/gh/${OWNER}/${REPO}@main/compilation/`;
const JSD_META_GEOIP_PREFIX = "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/";
const PLACEHOLDER = "# __ENCRYPTED_PROXIES__";

const ROUTES = {
  "mihomo":           { file: "dist/config.yaml",         name: "config.yaml",         ct: "application/yaml; charset=utf-8", encrypted: true },
  "mihomo-android":   { file: "dist/config-android.yaml", name: "config-android.yaml", ct: "application/yaml; charset=utf-8", encrypted: true },
  "mihomo-win":       { file: "dist/config-win.yaml",     name: "config-win.yaml",     ct: "application/yaml; charset=utf-8", encrypted: true },
  "mihomo-dat":       { file: "dist/config-dat.yaml",     name: "config-dat.yaml",     ct: "application/yaml; charset=utf-8", encrypted: true },
  "shadowrocket":     { file: "shadowrocket.conf",        name: "shadowrocket.conf",   ct: "text/plain; charset=utf-8",       encrypted: false },
  "shadowrocket-sub": { file: null,                       name: "shadowrocket-sub.txt",ct: "text/plain; charset=utf-8",       encrypted: true, subOnly: true },
};

const SELF_RULE_RE = /^(?:mihomo\/[A-Za-z0-9_-]+\.(?:mrs|yaml)|shadowrocket\/[A-Za-z0-9_-]+\.list|(?:GeoSite|GeoIP)\.dat)$/;
const META_GEOIP_RE = /^geoip\/([A-Za-z0-9_-]+\.mrs)$/;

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
  const headers = { "User-Agent": "CF-Worker-Config/2.1" };
  if (env.GITHUB_TOKEN) headers["Authorization"] = `Bearer ${env.GITHUB_TOKEN}`;
  const res = await fetch(`${RAW_BASE}/${path}`, { headers, cf: { cacheTtl: 60, cacheEverything: true } });
  if (!res.ok) throw new Error(`Upstream ${path} HTTP ${res.status}`);
  return res.text();
}

async function fetchLiveQuota(env) {
  if (!env.SUB_URL_SHANHAI) return {};
  try {
    const res = await fetch(env.SUB_URL_SHANHAI, {
      method: "HEAD",
      headers: { "User-Agent": "clash.meta" },
      signal: AbortSignal.timeout(2500),
      cf: { cacheTtl: 300, cacheEverything: true },
    });
    if (!res.ok) return {};
    return {
      userinfo: res.headers.get("subscription-userinfo") || "",
      update_interval: res.headers.get("profile-update-interval") || "",
    };
  } catch {
    return {};
  }
}

async function handleRuleProxy(subpath, request, env) {
  let upstream = "";
  let ttl = 60;
  if (SELF_RULE_RE.test(subpath)) {
    upstream = `${RAW_BASE}/compilation/${subpath}`;
    ttl = 60;
  } else {
    const m = META_GEOIP_RE.exec(subpath);
    if (!m) return new Response(`Forbidden rule path: ${subpath}`, { status: 403 });
    upstream = `${META_GEOIP_RAW}/${m[1]}`;
    ttl = 3600;
  }

  const reqHeaders = { "User-Agent": "CF-Worker-Config/2.1" };
  if (env.GITHUB_TOKEN && upstream.startsWith(RAW_BASE)) {
    reqHeaders["Authorization"] = `Bearer ${env.GITHUB_TOKEN}`;
  }
  const inm = request.headers.get("If-None-Match");
  if (inm) reqHeaders["If-None-Match"] = inm;

  const res = await fetch(upstream, {
    method: "GET",
    headers: reqHeaders,
    cf: { cacheTtl: ttl, cacheEverything: true },
  });

  if (res.status === 304) {
    const h304 = { "Access-Control-Allow-Origin": "*", "Cache-Control": `public, max-age=${ttl}` };
    const etag = res.headers.get("ETag");
    if (etag) h304["ETag"] = etag;
    return new Response(null, { status: 304, headers: h304 });
  }
  if (!res.ok) return new Response(`Upstream rule HTTP ${res.status}`, { status: 502 });

  const isBinary = subpath.endsWith(".mrs") || subpath.endsWith(".dat");
  const respHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Cache-Control": `public, max-age=${ttl}`,
    "Content-Type": isBinary ? "application/octet-stream" : "text/plain; charset=utf-8",
  };
  for (const h of ["ETag", "Content-Length", "Last-Modified"]) {
    const val = res.headers.get(h);
    if (val) respHeaders[h] = val;
  }
  return new Response(request.method === "HEAD" ? null : res.body, { status: 200, headers: respHeaders });
}

function rewriteRuleUrls(body, origin, env) {
  let out = body
    .replaceAll(JSD_SELF_PREFIX, `${origin}/rules/`)
    .replaceAll(JSD_META_GEOIP_PREFIX, `${origin}/rules/geoip/`);
  if (env.ACCESS_TOKEN) {
    const tok = encodeURIComponent(env.ACCESS_TOKEN);
    const esc = origin.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    out = out.replace(new RegExp(`(${esc}/rules/[A-Za-z0-9_./-]+)`, "g"), `$1?token=${tok}`);
  }
  return out;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET,HEAD,OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type,Authorization,If-None-Match",
          "Access-Control-Max-Age": "86400",
        },
      });
    }

    const url = new URL(request.url);
    if (env.ALLOWED_HOST && url.hostname.toLowerCase() !== env.ALLOWED_HOST.toLowerCase()) {
      return new Response("Forbidden", { status: 403 });
    }
    if (env.ACCESS_TOKEN && url.searchParams.get("token") !== env.ACCESS_TOKEN) {
      return new Response("Unauthorized", { status: 401 });
    }

    const rawPath = url.pathname.replace(/^\/+|\/+$/g, "");
    if (rawPath.startsWith("rules/")) {
      try {
        return await handleRuleProxy(rawPath.slice("rules/".length), request, env);
      } catch (err) {
        return new Response(`Worker rule error: ${err.message}`, { status: 502, headers: { "Content-Type": "text/plain; charset=utf-8" } });
      }
    }

    let type = rawPath || url.searchParams.get("type") || "";
    type = type.trim().toLowerCase();
    if (!type) return Response.redirect(`${url.origin}/mihomo-android`, 302);

    const route = ROUTES[type];
    if (!route) return new Response(`Invalid type: ${type}`, { status: 403, headers: { "Content-Type": "text/plain; charset=utf-8" } });

    try {
      let body;
      let userinfo = "";
      let updateInterval = "";

      if (!route.encrypted) {
        body = rewriteRuleUrls(await fetchRaw(route.file, env), url.origin, env);
      } else {
        if (!env.NODES_CRYPTO_KEY) return new Response("NODES_CRYPTO_KEY not configured", { status: 500 });
        if (route.subOnly) {
          const [enc, live] = await Promise.all([fetchRaw("dist/nodes.enc", env), fetchLiveQuota(env)]);
          const nodes = await decryptNodes(enc, env.NODES_CRYPTO_KEY);
          body = nodes.shadowrocket_sub;
          userinfo = live.userinfo || nodes.userinfo || "";
          updateInterval = live.update_interval || nodes.update_interval || "";
        } else {
          const [skel, enc, live] = await Promise.all([
            fetchRaw(route.file, env),
            fetchRaw("dist/nodes.enc", env),
            fetchLiveQuota(env),
          ]);
          const nodes = await decryptNodes(enc, env.NODES_CRYPTO_KEY);
          body = rewriteRuleUrls(skel.replace(PLACEHOLDER, nodes.proxies_yaml), url.origin, env);
          userinfo = live.userinfo || nodes.userinfo || "";
          updateInterval = live.update_interval || nodes.update_interval || "";
        }
      }

      const isBrowser = /Mozilla|Chrome|Safari|Edge|AppleWebKit/i.test(request.headers.get("User-Agent") || "");
      const headers = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Expose-Headers": "Subscription-Userinfo, Profile-Update-Interval, Content-Disposition",
        "Cache-Control": "no-store",
        "Content-Type": isBrowser ? "text/plain; charset=utf-8" : route.ct,
        "Content-Disposition": `inline; filename="${route.name}"`,
      };
      if (userinfo) headers["Subscription-Userinfo"] = userinfo;
      if (updateInterval) headers["Profile-Update-Interval"] = updateInterval;

      return new Response(request.method === "HEAD" ? null : body, { status: 200, headers });
    } catch (err) {
      return new Response(`Worker error: ${err.message}`, { status: 502, headers: { "Content-Type": "text/plain; charset=utf-8" } });
    }
  },
};
