const SETUP_HTML = `<b>Action Button / Shortcut Button Setup (Full Step-by-Step)</b>
        <div class="muted" style="margin-top:4px">
          Goal: <b>Single touch</b> takes a screenshot &amp; copies it · <b>Double tap</b> toggles to your gig app · <b>Long hold</b> opens DrivzMe.
        </div>
        <ol class="guide-list" style="margin-top:6px">
          <li><b>Step 1 — Build the 3 Shortcuts in Apple Shortcuts (iPhone Action Button / AssistiveTouch):</b>
            <ul>
              <li><b>Shot + Copy:</b> Create <em>Take Screenshot</em> → add <em>Copy to Clipboard</em> (name it <code>WolfShot</code>).</li>
              <li><b>Toggle Gig App:</b> Create <em>Open App</em> → pick your gig app (Instacart Shopper, DoorDash Dasher, Uber Driver, etc.; name it <code>GigToggle</code>).</li>
              <li><b>Open DrivzMe:</b> Create <em>Open URLs</em> → paste your DrivzMe link (name it <code>DrivzMeOpen</code>).</li>
            </ul>
          </li>
          <li><b>Step 2 — Map Single Touch (Screenshot &amp; Copy):</b>
            <ul>
              <li>Open <b>Settings → Action Button</b> → swipe to <b>Shortcut</b> → select <code>WolfShot</code>.</li>
              <li><em>No Action Button?</em> Enable <b>Settings → Accessibility → Touch → AssistiveTouch</b>, set <b>Single-Tap</b> to <code>WolfShot</code>, and park the floating button near your thumb.</li>
            </ul>
          </li>
          <li><b>Step 3 — Map Double Tap (Toggle to Gig App):</b>
            <ul>
              <li>In <b>AssistiveTouch</b>, set <b>Double-Tap</b> to <code>GigToggle</code>.</li>
              <li><em>Alternative (Back Tap):</em> <b>Settings → Accessibility → Touch → Back Tap → Double Tap</b> → <code>GigToggle</code>.</li>
            </ul>
          </li>
          <li><b>Step 4 — Map Long Hold (Open DrivzMe Page):</b>
            <ul>
              <li>In <b>AssistiveTouch</b>, set <b>Long Press</b> to <code>DrivzMeOpen</code> (or keep <code>DrivzMeOpen</code> pinned on your Dock/Home Screen for instant hold-to-open).</li>
            </ul>
          </li>
          <li><b>Step 5 — Android Equivalent (Samsung Modes &amp; Routines / Button Mapper):</b>
            <ul>
              <li><b>Single press:</b> Screenshot + Copy to clipboard.</li>
              <li><b>Double press:</b> Open/toggle your gig app.</li>
              <li><b>Long press:</b> Open your DrivzMe URL.</li>
            </ul>
          </li>
        </ol>`;

const SESSION_RE = /^cs_(test|live)_[A-Za-z0-9_]+$/;

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = (env.ALLOWED_ORIGIN || "").trim();
  const headers = {
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type,Authorization",
    "Access-Control-Max-Age": "86400",
  };
  if (allowed && origin === allowed) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Vary"] = "Origin";
  }
  return headers;
}

function jsonResponse(request, env, status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders(request, env),
    },
  });
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function verifyStripeSignature(rawBody, sigHeader, secret) {
  if (!sigHeader || !secret) return false;
  const parts = Object.fromEntries(
    sigHeader.split(",").map((kv) => {
      const idx = kv.indexOf("=");
      return idx === -1 ? [kv, ""] : [kv.slice(0, idx), kv.slice(idx + 1)];
    })
  );
  const timestamp = parts.t;
  const v1 = parts.v1;
  if (!timestamp || !v1) return false;

  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - Number(timestamp)) > 300) return false;

  const expected = await hmacSha256Hex(secret, `${timestamp}.${rawBody}`);
  return timingSafeEqual(expected, v1);
}

function randomToken() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function handleVerifySession(request, env) {
  let payload;
  try {
    payload = await request.json();
  } catch {
    return jsonResponse(request, env, 400, { ok: false, error: "Invalid JSON" });
  }

  const sessionId = typeof payload?.session_id === "string" ? payload.session_id.trim() : "";
  if (!SESSION_RE.test(sessionId)) {
    return jsonResponse(request, env, 400, { ok: false, error: "Invalid session_id" });
  }

  const stripeRes = await fetch(
    `https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(sessionId)}?expand[]=subscription`,
    {
      headers: { Authorization: `Bearer ${env.STRIPE_SECRET_KEY}` },
    }
  );

  if (!stripeRes.ok) {
    return jsonResponse(request, env, 402, { ok: false, error: "Session lookup failed" });
  }

  const session = await stripeRes.json();
  const sub = typeof session.subscription === "object" && session.subscription ? session.subscription : null;
  const subId = typeof session.subscription === "string" ? session.subscription : sub?.id || null;
  const subStatus = sub?.status || null;

  const entitled =
    session.status === "complete" &&
    (subStatus === "trialing" || subStatus === "active" || session.payment_status === "paid");

  if (!entitled) {
    return jsonResponse(request, env, 403, { ok: false, error: "Subscription not active or trialing" });
  }

  const ttl = Math.max(60, Number(env.TOKEN_TTL_SECONDS || 604800));
  const nowSec = Math.floor(Date.now() / 1000);
  const token = randomToken();

  const record = {
    status: subStatus || "active",
    customerId: session.customer || null,
    subscriptionId: subId,
    exp: nowSec + ttl,
  };

  await env.KV_BINDING.put(`tok_${token}`, JSON.stringify(record), { expirationTtl: ttl });
  if (subId) {
    await env.KV_BINDING.put(`sub_${subId}`, JSON.stringify({ status: record.status, updatedAt: nowSec }));
  }

  return jsonResponse(request, env, 200, { ok: true, token, status: record.status });
}

async function handleStripeWebhook(request, env) {
  const rawBody = await request.text();
  const sigHeader = request.headers.get("Stripe-Signature") || "";
  const valid = await verifyStripeSignature(rawBody, sigHeader, env.STRIPE_WEBHOOK_SECRET);
  if (!valid) {
    return new Response("Invalid signature", { status: 400 });
  }

  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return new Response("Invalid JSON", { status: 400 });
  }

  const evtKey = `evt_${event.id}`;
  const alreadySeen = await env.KV_BINDING.get(evtKey);
  if (alreadySeen) {
    return new Response("Duplicate event", { status: 200 });
  }
  await env.KV_BINDING.put(evtKey, "1", { expirationTtl: 86400 * 7 });

  const nowSec = Math.floor(Date.now() / 1000);
  const type = event.type;
  const obj = event.data?.object || {};

  if (type === "checkout.session.completed") {
    const subId = obj.subscription;
    if (subId) {
      await env.KV_BINDING.put(`sub_${subId}`, JSON.stringify({ status: "trialing_or_active", updatedAt: nowSec }));
    }
  } else if (type === "customer.subscription.updated") {
    const subId = obj.id;
    const status = obj.status || "inactive";
    if (subId) {
      await env.KV_BINDING.put(`sub_${subId}`, JSON.stringify({ status, updatedAt: nowSec }));
    }
  } else if (type === "customer.subscription.deleted") {
    const subId = obj.id;
    if (subId) {
      await env.KV_BINDING.put(`sub_${subId}`, JSON.stringify({ status: "canceled", updatedAt: nowSec }));
    }
  }

  return new Response("ok", { status: 200 });
}

async function handleSetup(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const match = auth.match(/^Bearer\s+([A-Za-z0-9]+)$/);
  if (!match) {
    return jsonResponse(request, env, 403, { unlocked: false, error: "Missing token" });
  }

  const token = match[1];
  const raw = await env.KV_BINDING.get(`tok_${token}`);
  if (!raw) {
    return jsonResponse(request, env, 403, { unlocked: false, error: "Invalid or expired token" });
  }

  const record = JSON.parse(raw);
  const nowSec = Math.floor(Date.now() / 1000);
  if (record.exp && nowSec >= record.exp) {
    return jsonResponse(request, env, 403, { unlocked: false, error: "Token expired" });
  }

  if (record.subscriptionId) {
    const subRaw = await env.KV_BINDING.get(`sub_${record.subscriptionId}`);
    if (subRaw) {
      const subRec = JSON.parse(subRaw);
      const allowedStatuses = new Set(["trialing", "active", "trialing_or_active"]);
      if (!allowedStatuses.has(subRec.status)) {
        return jsonResponse(request, env, 403, { unlocked: false, error: "Subscription inactive" });
      }
    }
  }

  return jsonResponse(request, env, 200, { unlocked: true, html: SETUP_HTML });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    if (url.pathname === "/api/verify-session" && request.method === "POST") {
      return handleVerifySession(request, env);
    }
    if (url.pathname === "/api/stripe-webhook" && request.method === "POST") {
      return handleStripeWebhook(request, env);
    }
    if (url.pathname === "/api/setup" && request.method === "GET") {
      return handleSetup(request, env);
    }

    return jsonResponse(request, env, 404, { error: "Not found" });
  },
};
