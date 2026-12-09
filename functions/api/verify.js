// Cloudflare Pages Function  —  POST /api/verify
// -----------------------------------------------------------------------------
// Verifies a Cloudflare Turnstile token on the server using your SECRET key.
// This is the step a static site (plain GitHub Pages) can't do on its own.
//
// SETUP (one time):
//   1. Deploy this repo on Cloudflare Pages (dash.cloudflare.com -> Workers & Pages
//      -> Create -> Pages -> Connect to Git -> pick your repo -> Save and Deploy).
//      This file must live at exactly:  functions/api/verify.js
//   2. In that Pages project: Settings -> Variables and Secrets -> add
//        TURNSTILE_SECRET   = your widget's SECRET key (Turnstile dashboard -> your
//                             widget -> Settings). This is NOT the sitekey.
//      (optional) ALLOWED_HOSTNAMES = yourname.pages.dev,yourdomain.com
//   3. In the Turnstile dashboard, add your Pages hostname (e.g. yourname.pages.dev)
//      to the widget's allowed domains.
//
// NEVER put the secret key in this file or anywhere in the repo. It is read from
// the environment at runtime (env.TURNSTILE_SECRET).
// -----------------------------------------------------------------------------

const ALLOWED_ACTIONS = ["admin-login"];
const SITEVERIFY = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

export async function onRequestPost(context) {
  const { request, env } = context;

  if (!env.TURNSTILE_SECRET) return json({ success: false, error: "server-not-configured" }, 500);

  let body;
  try { body = await request.json(); } catch (e) { return json({ success: false, error: "bad-request" }, 400); }

  const token = body && body.token;
  const action = body && body.action;
  if (!token) return json({ success: false, error: "missing-token" }, 400);

  // forward the visitor's IP (optional but recommended by Cloudflare)
  const ip = request.headers.get("CF-Connecting-IP") || "";

  const form = new FormData();
  form.append("secret", env.TURNSTILE_SECRET);
  form.append("response", token);
  if (ip) form.append("remoteip", ip);

  let data;
  try {
    const r = await fetch(SITEVERIFY, { method: "POST", body: form });
    data = await r.json();
  } catch (e) {
    return json({ success: false, error: "verify-unreachable" }, 502);
  }

  // 1) Cloudflare must say the token is valid
  if (!data.success) {
    return json({ success: false, error: "failed", codes: data["error-codes"] || [] }, 403);
  }
  // 2) the action baked into the token must be one we expect
  if (action && data.action && !ALLOWED_ACTIONS.includes(data.action)) {
    return json({ success: false, error: "bad-action" }, 403);
  }
  // 3) optional hostname allowlist (set ALLOWED_HOSTNAMES to turn this on)
  const allow = (env.ALLOWED_HOSTNAMES || "").split(",").map((x) => x.trim()).filter(Boolean);
  if (allow.length && data.hostname && !allow.includes(data.hostname)) {
    return json({ success: false, error: "bad-hostname", hostname: data.hostname }, 403);
  }

  // token is single-use; Cloudflare will reject a replay of the same token
  return json({ success: true, action: data.action, hostname: data.hostname, ts: data.challenge_ts });
}

// A plain GET is handy to confirm the function deployed: visit /api/verify in a browser.
export async function onRequestGet() {
  return json({ ok: true, endpoint: "turnstile verify", method: "POST" });
}
