function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
}
function readCookie(request, name) {
  for (const part of (request.headers.get("Cookie") || "").split(";")) {
    const i = part.indexOf("=");
    if (i >= 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
async function hashToken(token) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function configured(env) {
  return Boolean(env.FINCRA_API_KEY && env.FINCRA_PUBLIC_KEY && env.FINCRA_BUSINESS_ID);
}
export async function onRequestPost({ request, env }) {
  if (request.method !== "POST") return json({ success: false, error: "Method not allowed." }, 405);
  if (!env.DB) return json({ success: false, error: "Database is not configured." }, 500);
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin) return json({ success: false, error: "Invalid request origin." }, 403);
  if (!configured(env)) return json({ success: false, error: "Fincra production credentials are not configured on the server." }, 503);

  const token = readCookie(request, "trainai_session");
  if (!token) return json({ success: false, error: "Please sign in again." }, 401);
  const session = await env.DB.prepare("SELECT user_id, expires_at FROM sessions WHERE token_hash = ?")
    .bind(await hashToken(token)).first();
  if (!session || !session.expires_at || Date.parse(session.expires_at) <= Date.now()) {
    return json({ success: false, error: "Your session has expired. Please sign in again." }, 401);
  }
  const user = await env.DB.prepare(
    "SELECT id, full_name, email, phone_number FROM users WHERE id = ? AND account_status = 'active'"
  ).bind(session.user_id).first();
  if (!user) return json({ success: false, error: "Account not found or inactive." }, 403);

  let body;
  try { body = await request.json(); } catch { return json({ success: false, error: "Invalid request body." }, 400); }
  const amount = body.amount;
  if (!Number.isSafeInteger(amount) || amount < 1000 || amount > 7000000) {
    return json({ success: false, error: "Enter a whole-number deposit between 1,000 and 7,000,000 UGX." }, 400);
  }

  const id = crypto.randomUUID();
  const merchantReference = "TRAINAI-DEP-" + id.replace(/-/g, "").toUpperCase();
  await env.DB.prepare(
    "INSERT INTO wallet_deposits (id,user_id,amount_ugx,merchant_reference) VALUES (?,?,?,?)"
  ).bind(id, user.id, amount, merchantReference).run();

  try {
    const response = await fetch("https://api.fincra.com/checkout/payments", {
      method: "POST",
      headers: {
        "accept": "application/json",
        "Content-Type": "application/json",
        "api-key": env.FINCRA_API_KEY,
        "x-pub-key": env.FINCRA_PUBLIC_KEY,
      },
      body: JSON.stringify({
        amount,
        currency: "UGX",
        customer: { name: user.full_name, email: user.email, phoneNumber: user.phone_number || undefined },
        paymentMethods: ["mobile_money"],
        feeBearer: "customer",
        reference: merchantReference,
        redirectUrl: new URL("/wallet.html?deposit=return", request.url).toString(),
        settlementDestination: "wallet",
        metadata: { platform: "TrainAI.ug", depositId: id },
      }),
    });
    const result = await response.json().catch(() => ({}));
    const link = result?.data?.link;
    if (!response.ok || result?.status !== true || typeof link !== "string" || !link.startsWith("https://checkout.fincra.com/")) {
      await env.DB.prepare(
        "UPDATE wallet_deposits SET payment_status='failed', updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND payment_status='pending'"
      ).bind(id).run();
      return json({ success: false, error: "Fincra could not create the checkout session. No wallet credit was made." }, 502);
    }
    await env.DB.prepare(
      "UPDATE wallet_deposits SET checkout_url=?, provider_reference=?, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND payment_status='pending'"
    ).bind(link, result.data.reference || null, id).run();
    return json({ success: true, depositId: id, checkoutUrl: link, reference: merchantReference }, 201);
  } catch {
    // Keep the intent pending after a network timeout. Do not create another
    // checkout or credit the wallet until Fincra can be queried by this reference.
    return json({ success: false, error: "The checkout response could not be confirmed. Contact support with reference " + merchantReference + "; do not retry this deposit yet.", reference: merchantReference }, 502);
  }
}
