function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
}
function equalHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return mismatch === 0;
}
async function signPayload(secret, payload) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-512" }, false, ["sign"]);
  const bytes = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(JSON.stringify(payload)));
  return Array.from(new Uint8Array(bytes)).map(b => b.toString(16).padStart(2, "0")).join("");
}
async function sha256(value) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(bytes)).map(b => b.toString(16).padStart(2, "0")).join("");
}
async function verifyCollection(env, merchantReference) {
  const response = await fetch("https://api.fincra.com/checkout/payments/merchant-reference/" + encodeURIComponent(merchantReference), {
    headers: { "accept": "application/json", "api-key": env.FINCRA_API_KEY, "x-business-id": env.FINCRA_BUSINESS_ID },
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok || result?.status !== true || !result?.data) throw new Error("Fincra collection verification failed");
  return result.data;
}
async function applyPayoutResult(env, customerReference, payout) {
  const row = await env.DB.prepare(
    "SELECT id,user_id,amount_ugx,request_status,fincra_payout_status FROM withdrawal_requests WHERE fincra_customer_reference=?"
  ).bind(customerReference).first();
  if (!row || row.request_status !== "pending") return;
  const status = String(payout?.status || "").toLowerCase();
  const providerRef = payout?.reference ? String(payout.reference) : null;
  const payoutId = payout?.id != null ? String(payout.id) : null;
  const stamp = new Date().toISOString() + "-" + crypto.randomUUID();

  if (status === "successful") {
    const results = await env.DB.batch([
      env.DB.prepare("UPDATE withdrawal_requests SET fincra_payout_status='successful',fincra_reference=?,fincra_payout_id=?,fincra_payout_updated_at=?,request_status='paid',processed_at=? WHERE id=? AND request_status='pending' AND fincra_customer_reference=?")
        .bind(providerRef,payoutId,stamp,stamp,row.id,customerReference),
      env.DB.prepare("UPDATE wallet_transactions SET transaction_status='completed',notes=COALESCE(notes,'') || ' | Fincra payout verified successful.' WHERE reference='WITHDRAWAL-' || ? AND user_id=? AND transaction_type='withdrawal' AND transaction_status='pending' AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='paid' AND fincra_payout_status='successful' AND processed_at=?)")
        .bind(row.id,row.user_id,row.id,stamp),
    ]);
    if (results?.[0]?.meta?.changes !== 1 || results?.[1]?.meta?.changes !== 1) throw new Error("Payout settlement needs reconciliation");
    return;
  }
  if (status === "failed") {
    const refundReference = "WITHDRAWAL-REFUND-" + row.id;
    const results = await env.DB.batch([
      env.DB.prepare("UPDATE withdrawal_requests SET fincra_payout_status='failed',fincra_reference=?,fincra_payout_id=?,fincra_payout_updated_at=?,request_status='rejected',processed_at=?,admin_note='Fincra confirmed payout failure; wallet amount refunded.' WHERE id=? AND request_status='pending' AND fincra_customer_reference=?")
        .bind(providerRef,payoutId,stamp,stamp,row.id,customerReference),
      env.DB.prepare("UPDATE users SET available_balance_ugx=available_balance_ugx+?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND fincra_payout_status='failed' AND processed_at=?)")
        .bind(row.amount_ugx,row.user_id,row.id,stamp),
      env.DB.prepare("UPDATE wallet_transactions SET transaction_status='reversed',notes=COALESCE(notes,'') || ' | Fincra confirmed payout failure; amount refunded.' WHERE reference='WITHDRAWAL-' || ? AND user_id=? AND transaction_type='withdrawal' AND transaction_status='pending' AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND processed_at=?)")
        .bind(row.id,row.user_id,row.id,stamp),
      env.DB.prepare("INSERT INTO wallet_transactions (id,user_id,transaction_type,amount_ugx,balance_bucket,transaction_status,reference,notes) SELECT ?,?,'adjustment',?,'available','completed',?,'Refund for Fincra failed withdrawal' WHERE EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND processed_at=?) AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE reference=?)")
        .bind(crypto.randomUUID(),row.user_id,row.amount_ugx,refundReference,row.id,stamp,refundReference),
    ]);
    if (results?.some((r,i)=>r?.meta?.changes !== 1)) throw new Error("Payout refund needs reconciliation");
    return;
  }
  if (["processing","pending"].includes(status)) {
    await env.DB.prepare("UPDATE withdrawal_requests SET fincra_payout_status='processing',fincra_reference=COALESCE(?,fincra_reference),fincra_payout_id=COALESCE(?,fincra_payout_id),fincra_payout_updated_at=? WHERE id=? AND request_status='pending'")
      .bind(providerRef,payoutId,stamp,row.id).run();
  }
}
export async function onRequestPost({ request, env }) {
  if (request.method !== "POST") return json({ success: false, error: "Method not allowed." }, 405);
  if (!env.DB || !env.FINCRA_WEBHOOK_SECRET || !env.FINCRA_API_KEY || !env.FINCRA_BUSINESS_ID) {
    return json({ success: false, error: "Webhook configuration is incomplete." }, 503);
  }
  let payload;
  try { payload = await request.json(); } catch { return json({ success: false, error: "Invalid JSON." }, 400); }
  const supplied = request.headers.get("signature") || "";
  const expected = await signPayload(env.FINCRA_WEBHOOK_SECRET, payload);
  if (!equalHex(supplied.toLowerCase(), expected)) return json({ success: false, error: "Invalid signature." }, 401);

  const event = String(payload?.event || "");
  const data = payload?.data || {};
  const eventKey = await sha256(event + ":" + String(data.id || data.reference || data.merchantReference || data.customerReference || "") + ":" + String(data.status || ""));
  try {
    if (event === "charge.successful") {
      const callbackReference = String(data.merchantReference || data.reference || "");
      if (!callbackReference) return json({ success: true, ignored: true });
      const intent = await env.DB.prepare("SELECT id,user_id,amount_ugx,payment_status,merchant_reference FROM wallet_deposits WHERE merchant_reference=? OR provider_reference=?").bind(callbackReference, callbackReference).first();
      if (!intent || intent.payment_status !== "pending") return json({ success: true, ignored: true });
      const merchantReference = intent.merchant_reference;
      const verified = await verifyCollection(env, merchantReference);
      const paidAmount = Number(verified.amountReceived ?? verified.amount);
      if (String(verified.status).toLowerCase() !== "success" || String(verified.currency).toUpperCase() !== "UGX" || paidAmount !== intent.amount_ugx) {
        await env.DB.prepare("UPDATE wallet_deposits SET payment_status='failed',updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND payment_status='pending'").bind(intent.id).run();
        return json({ success: true, ignored: true, reason: "Verified amount or currency did not match." });
      }
      const stamp = new Date().toISOString() + "-" + crypto.randomUUID();
      const txRef = "FINCRA-DEPOSIT-" + intent.id;
      const results = await env.DB.batch([
        env.DB.prepare("UPDATE wallet_deposits SET payment_status='confirmed',provider_reference=?,provider_transaction_id=?,confirmed_at=?,updated_at=? WHERE id=? AND payment_status='pending'")
          .bind(String(verified.reference || data.reference || ""),String(verified.id || data.id || ""),stamp,stamp,intent.id),
        env.DB.prepare("INSERT INTO wallet_transactions (id,user_id,transaction_type,amount_ugx,balance_bucket,transaction_status,reference,notes) SELECT ?,?,'deposit',?,'available','completed',?,'Verified Fincra UGX mobile-money deposit' WHERE EXISTS (SELECT 1 FROM wallet_deposits WHERE id=? AND payment_status='confirmed' AND confirmed_at=?) AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE reference=?)")
          .bind(crypto.randomUUID(),intent.user_id,intent.amount_ugx,txRef,intent.id,stamp,txRef),
        env.DB.prepare("UPDATE users SET available_balance_ugx=available_balance_ugx+?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND EXISTS (SELECT 1 FROM wallet_transactions WHERE reference=?) AND EXISTS (SELECT 1 FROM wallet_deposits WHERE id=? AND confirmed_at=?) AND changes()=1")
          .bind(intent.amount_ugx,intent.user_id,txRef,intent.id,stamp),
      ]);
      if (results?.[0]?.meta?.changes === 1 && results?.[1]?.meta?.changes === 1 && results?.[2]?.meta?.changes !== 1) {
        throw new Error("Deposit wallet credit needs reconciliation");
      }
    } else if (event === "payout.successful" || event === "payout.failed") {
      const customerReference = String(data.customerReference || "");
      if (!customerReference) return json({ success: true, ignored: true });
      const response = await fetch("https://api.fincra.com/disbursements/payouts/customer-reference/" + encodeURIComponent(customerReference), {
        headers: { "accept": "application/json", "api-key": env.FINCRA_API_KEY },
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok || !result?.data) throw new Error("Could not verify payout webhook");
      await applyPayoutResult(env, customerReference, result.data);
    } else {
      await env.DB.prepare("INSERT OR IGNORE INTO fincra_webhook_events (id,event_key,event_type,provider_reference,merchant_reference,processing_status) VALUES (?,?,?,?,?,'ignored')")
        .bind(crypto.randomUUID(),eventKey,event,String(data.reference || ""),String(data.merchantReference || "")).run();
      return json({ success: true, ignored: true });
    }

    await env.DB.prepare("INSERT OR IGNORE INTO fincra_webhook_events (id,event_key,event_type,provider_reference,merchant_reference,processing_status,processed_at) VALUES (?,?,?,?,?,'processed',strftime('%Y-%m-%dT%H:%M:%fZ','now'))")
      .bind(crypto.randomUUID(),eventKey,event,String(data.reference || ""),String(data.merchantReference || data.customerReference || "")).run();
    return json({ success: true });
  } catch {
    return json({ success: false, error: "Webhook processing requires reconciliation." }, 500);
  }
}
