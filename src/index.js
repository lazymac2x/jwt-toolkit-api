// api.lazy-mac.com/jwt-toolkit — JWT decode, verify, and inspect
export default {
  async fetch(request, env) {
    const CORS = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    };
    if (request.method === "OPTIONS") return new Response(null, { headers: CORS });

    const url = new URL(request.url);
    const path = url.pathname.replace(/^\/jwt-toolkit\/?/, "") || "";

    // GET /jwt-toolkit → API info
    if (request.method === "GET" && !path) {
      return json({ name: "JWT Toolkit API", version: "1.0", endpoints: [
        { path: "/jwt-toolkit/decode", method: "POST", body: { token: "string" }, desc: "Decode JWT without verification" },
        { path: "/jwt-toolkit/inspect", method: "POST", body: { token: "string" }, desc: "Inspect JWT claims, expiry, algorithm" },
        { path: "/jwt-toolkit/validate", method: "POST", body: { token: "string", secret: "string?" }, desc: "Validate JWT signature (HS256 only)" },
      ]}, CORS);
    }

    // POST /jwt-toolkit/decode or /jwt-toolkit/inspect
    if (request.method === "POST" && (path === "decode" || path === "inspect" || !path)) {
      const body = await request.json().catch(() => ({}));
      const token = body.token || "";
      if (!token) return json({ error: "token is required" }, CORS, 400);

      const parts = token.split(".");
      if (parts.length !== 3) return json({ error: "Invalid JWT format (expected 3 parts)" }, CORS, 400);

      const [rawHeader, rawPayload] = parts;
      let header, payload;
      try {
        header = JSON.parse(atob(rawHeader.replace(/-/g, "+").replace(/_/g, "/")));
        payload = JSON.parse(atob(rawPayload.replace(/-/g, "+").replace(/_/g, "/")));
      } catch (e) {
        return json({ error: "Failed to decode JWT: " + e.message }, CORS, 400);
      }

      const now = Math.floor(Date.now() / 1000);
      const exp = payload.exp;
      const iat = payload.iat;

      return json({
        ok: true,
        header,
        payload,
        meta: {
          algorithm: header.alg || "unknown",
          issued_at: iat ? new Date(iat * 1000).toISOString() : null,
          expires_at: exp ? new Date(exp * 1000).toISOString() : null,
          expired: exp ? now > exp : null,
          expires_in_seconds: exp ? exp - now : null,
          subject: payload.sub || null,
          issuer: payload.iss || null,
          audience: payload.aud || null,
        }
      }, CORS);
    }

    // POST /jwt-toolkit/validate
    if (request.method === "POST" && path === "validate") {
      const body = await request.json().catch(() => ({}));
      const token = body.token || "";
      const secret = body.secret || "";
      if (!token) return json({ error: "token is required" }, CORS, 400);
      if (!secret) return json({ error: "secret is required for validation" }, CORS, 400);

      const parts = token.split(".");
      if (parts.length !== 3) return json({ error: "Invalid JWT format" }, CORS, 400);

      const [rawHeader, rawPayload, sig] = parts;
      let header;
      try {
        header = JSON.parse(atob(rawHeader.replace(/-/g, "+").replace(/_/g, "/")));
      } catch (e) {
        return json({ error: "Invalid JWT header" }, CORS, 400);
      }

      if (header.alg !== "HS256") {
        return json({ ok: false, error: "Only HS256 supported for server-side validation", algorithm: header.alg }, CORS, 400);
      }

      const enc = new TextEncoder();
      const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const expected = await crypto.subtle.sign("HMAC", key, enc.encode(`${rawHeader}.${rawPayload}`));
      const expectedB64 = btoa(String.fromCharCode(...new Uint8Array(expected)))
        .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");

      const valid = expectedB64 === sig;
      return json({ ok: valid, signature_valid: valid, algorithm: "HS256" }, CORS);
    }

    return json({ error: "Not found", available: ["/decode", "/inspect", "/validate"] }, CORS, 404);
  }
};

function json(data, cors = {}, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json", ...cors }
  });
}
