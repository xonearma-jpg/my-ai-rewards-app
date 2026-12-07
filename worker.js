// Preview compatibility guards. The Rust WASM build remains in CI; this
// dependency-free fallback keeps the existing Worker deployable until the
// compiled module is attached to the deployment bundle.
const securityRules = {
  valid_survey_choice(choice) { return Number.isInteger(choice) && choice >= 0 && choice <= 2 ? 1 : 0; },
  validate_withdrawal(amount, available, minimum) {
    return amount > 0n && minimum > 0n && amount >= minimum && available >= 0n && amount <= available ? 1 : 0;
  },
  valid_reward_ugx(amount, maximum) { return amount > 0n && maximum > 0n && amount <= maximum ? 1 : 0; },
  valid_session_ttl(seconds, maximum) { return seconds > 0n && seconds <= maximum ? 1 : 0; },
  valid_attempt_duration(elapsed, minimum, maximum) {
    return minimum <= maximum && elapsed >= minimum && elapsed <= maximum ? 1 : 0;
  }
};

function securityLog(event, request, details = {}) {
  console.log(JSON.stringify({
    event,
    timestamp: new Date().toISOString(),
    ray: request.headers.get("CF-Ray") || null,
    ...details
  }));
}

async function allowRateLimitedRequest(env, request, scope) {
  if (!env.AUTH_LIMITER) return true;
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  try {
    const result = await env.AUTH_LIMITER.limit({ key: scope + ":" + ip });
    return result.success === true;
  } catch {
    return false;
  }
}

const registerHandler=(()=>{const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...headers },
  });

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 310000, hash: "SHA-256" },
    key,
    256
  );
  return `pbkdf2_sha256$310000$${toBase64(salt)}$${toBase64(new Uint8Array(bits))}`;
}

async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return toBase64(new Uint8Array(digest));
}

async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) return json({ success: false, error: "Database is not configured." }, 500);

    const input = await request.json();
    const fullName = String(input.full_name || "").trim();
    const phone = String(input.phone_number || "").trim();
    const email = String(input.email || "").trim().toLowerCase();
    const password = String(input.password || "");

    if (fullName.length < 2 || fullName.length > 100) {
      return json({ success: false, error: "Enter your full name (2–100 characters)." }, 400);
    }
    const normalizedPhone = authTools.normalizePhone(phone);
    if (!normalizedPhone) {
      return json({ success: false, error: "Enter a valid Ugandan MTN or Airtel number." }, 400);
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      return json({ success: false, error: "Enter a valid email address." }, 400);
    }
    if (password.length < 4 || password.length > 128) {
      return json({ success: false, error: "Password must be at least 4 characters." }, 400);
    }

    // Check unique identifiers before the multi-table account-creation batch.
    // This gives a clear response when someone is trying to register an existing account.
    const existingAccount = await env.DB.prepare(
      "SELECT id FROM users WHERE email = ? COLLATE NOCASE OR phone_number = ? LIMIT 1"
    ).bind(email, normalizedPhone).first();
    if (existingAccount) {
      return json({
        success: false,
        error: "That email address or Mobile Money number is already registered. Try signing in instead."
      }, 409);
    }

    const referralInput = String(input.referral_code || "").trim().toUpperCase();
    let referredBy = null;
    if (referralInput) {
      const referrer = await env.DB.prepare("SELECT referral_code FROM users WHERE referral_code = ?").bind(referralInput).first();
      if (!referrer) return json({ success: false, error: "That referral code is not valid." }, 400);
      referredBy = referralInput;
    }
    const referralCode = "TAI-" + Array.from(crypto.getRandomValues(new Uint8Array(4))).map(x => x.toString(16).padStart(2,"0")).join("").toUpperCase();
    const userId = crypto.randomUUID();
    const sessionToken = toBase64(crypto.getRandomValues(new Uint8Array(32)))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    const tokenHash = await sha256(sessionToken);
    const passwordHash = await hashPassword(password);
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO users
          (id, full_name, email, phone_number, password_hash, account_status,
           locked_bonus_ugx, available_balance_ugx, referral_code, referred_by)
         VALUES (?, ?, ?, ?, ?, 'active', 5000, 0, ?, ?)`
      ).bind(userId, fullName, email, normalizedPhone, passwordHash, referralCode, referredBy),
      env.DB.prepare(
        `INSERT INTO sessions (token_hash, user_id, expires_at)
         VALUES (?, ?, ?)`
      ).bind(tokenHash, userId, expiresAt),
      env.DB.prepare(
        `INSERT INTO wallet_transactions
          (id, user_id, transaction_type, amount_ugx, balance_bucket,
           transaction_status, reference, notes)
         VALUES (?, ?, 'welcome_bonus_locked', 5000, 'locked', 'pending', ?, ?)`
      ).bind(crypto.randomUUID(), userId, `WELCOME-${userId}`, "Promotional welcome bonus; locked pending eligibility review")
    ]);

    return json(
      {
        success: true,
        userId,
        message: "Account created. Your 5,000 UGX welcome bonus is locked until eligibility is verified.",
      },
      201,
      {
        "Set-Cookie": `trainai_session=${sessionToken}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`,
        "Cache-Control": "no-store",
      }
    );
  } catch (error) {
    const message = String(error?.message || error || "Unknown registration error");
    const requestId = request.headers.get("CF-Ray") || crypto.randomUUID();
    console.error(JSON.stringify({
      event: "trainai_registration_failed",
      request_id: requestId,
      error: message.slice(0, 300)
    }));
    if (/UNIQUE constraint failed/i.test(message)) {
      return json({
        success: false,
        error: "That email address or Mobile Money number is already registered. Try signing in instead."
      }, 409);
    }
    if (/FOREIGN KEY constraint failed/i.test(message)) {
      return json({ success: false, error: "Account setup could not be completed because a linked record was rejected. Please contact support with reference " + requestId + "." }, 500);
    }
    return json({
      success: false,
      error: "Registration is temporarily unavailable. Please try again. Support reference: " + requestId + "."
    }, 500);
  }
}

return onRequestPost;})();
const userHandler=(()=>{function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function readCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  for (const part of cookieHeader.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      return part.slice(separator + 1).trim();
    }
  }
  return null;
}

async function hashToken(token) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token)
  );
  let binary = "";
  for (const byte of new Uint8Array(digest)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

async function onRequestGet({ request, env }) {
  try {
    if (!env.DB) {
      return json({ success: false, error: "Database is not configured." }, 500);
    }

    const token = readCookie(request, "trainai_session");
    if (!token) {
      return json({ success: false, error: "Please sign in again." }, 401);
    }

    const tokenHash = await hashToken(token);
    const session = await env.DB.prepare(
      "SELECT user_id, expires_at FROM sessions WHERE token_hash = ?"
    ).bind(tokenHash).first();

    if (!session || !session.expires_at || Date.parse(session.expires_at) <= Date.now()) {
      return json({ success: false, error: "Your session has expired. Please sign in again." }, 401);
    }

    const user = await env.DB.prepare(
      `SELECT id, full_name, email, phone_number, locked_bonus_ugx,
              available_balance_ugx, surveys_completed, payout_name,
              payout_number, payout_network, payout_locked, referral_code
       FROM users
       WHERE id = ? AND account_status = 'active'`
    ).bind(session.user_id).first();

    if (!user) {
      return json({ success: false, error: "Account not found or inactive." }, 404);
    }

    const [surveyResult, responseResult, transactionResult] = await Promise.all([
      env.DB.prepare(
        `SELECT id, title, description, reward_ugx, category,
                questions_json, is_onboarding
         FROM surveys
         WHERE is_active = 1
         ORDER BY is_onboarding DESC, created_at ASC`
      ).all(),
      env.DB.prepare(
        "SELECT survey_id, review_status, submitted_at FROM survey_responses WHERE user_id = ?"
      ).bind(user.id).all(),
      env.DB.prepare(
        `SELECT transaction_type, amount_ugx, transaction_status,
                balance_bucket, notes, reference, created_at
         FROM wallet_transactions
         WHERE user_id = ?
         ORDER BY created_at DESC
         LIMIT 50`
      ).bind(user.id).all(),
    ]);

    const surveys = surveyResult.results || [];
    const responseRows = responseResult.results || [];
    const completedIds = responseRows.map(row => row.survey_id);
    const approvedRows = responseRows.filter(row => row.review_status === "approved");
    const rejectedRows = responseRows.filter(row => row.review_status === "rejected");
    const reviewedCount = approvedRows.length + rejectedRows.length;
    const approvedDays = new Set(approvedRows.map(row => String(row.submitted_at || "").slice(0,10)));
    let currentStreak = 0;
    let day = new Date();
    let dayKey = day.toISOString().slice(0,10);
    if (!approvedDays.has(dayKey)) { day.setUTCDate(day.getUTCDate()-1); dayKey = day.toISOString().slice(0,10); }
    while (approvedDays.has(dayKey)) {
      currentStreak++;
      day.setUTCDate(day.getUTCDate()-1);
      dayKey = day.toISOString().slice(0,10);
    }
    const ledger = (transactionResult.results || []).map(row => ({
      type: row.transaction_type,
      status: row.transaction_status,
      amount_ugx: row.amount_ugx,
      balance_bucket: row.balance_bucket,
      details: row.notes,
      reference: row.reference,
      created_at: row.created_at,
    }));

    user.approved_task_count = approvedRows.length;
    user.rejected_task_count = rejectedRows.length;
    user.quality_score = reviewedCount ? Math.round(approvedRows.length / reviewedCount * 100) : null;
    user.current_streak = currentStreak;
    user.bonus_progress = Math.min(3, approvedRows.length);

    return json({
      success: true,
      user,
      surveys,
      completedIds,
      ledger,
      approved_task_count: approvedRows.length,
      rejected_task_count: rejectedRows.length,
      quality_score: reviewedCount ? Math.round(approvedRows.length / reviewedCount * 100) : null,
      current_streak: currentStreak,
      bonus_progress: Math.min(3, approvedRows.length),
    });
  } catch (error) {
    return json(
      { success: false, error: "Unable to load your dashboard right now." },
      500
    );
  }
}

return onRequestGet;})();
const submitHandler=(()=>{function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function readCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index >= 0 && part.slice(0, index).trim() === name) {
      return part.slice(index + 1).trim();
    }
  }
  return null;
}

async function hashToken(token) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  let binary = "";
  for (const byte of new Uint8Array(digest)) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) return json({ success: false, error: "Database is not configured." }, 500);

    const token = readCookie(request, "trainai_session");
    if (!token) return json({ success: false, error: "Please sign in again." }, 401);

    const tokenHash = await hashToken(token);
    const session = await env.DB.prepare(
      "SELECT user_id, expires_at FROM sessions WHERE token_hash = ?"
    ).bind(tokenHash).first();

    if (!session || Date.parse(session.expires_at) <= Date.now()) {
      return json({ success: false, error: "Your session has expired. Please sign in again." }, 401);
    }

    const user = await env.DB.prepare(
      "SELECT id, account_status FROM users WHERE id = ?"
    ).bind(session.user_id).first();

    if (!user || user.account_status !== "active") {
      return json({ success: false, error: "This account cannot submit surveys." }, 403);
    }

    const body = await request.json();
    const surveyId = String(body.surveyId || "");
    const answers = body.answers;

    if (!/^[a-zA-Z0-9_-]{1,80}$/.test(surveyId)) {
      return json({ success: false, error: "Invalid survey." }, 400);
    }
    if (!Array.isArray(answers) || answers.length < 1 || answers.length > 50) {
      return json({ success: false, error: "Please answer all survey questions." }, 400);
    }

    const survey = await env.DB.prepare(
      "SELECT id, questions_json, is_active FROM surveys WHERE id = ?"
    ).bind(surveyId).first();

    if (!survey || survey.is_active !== 1) {
      return json({ success: false, error: "This survey is not available." }, 404);
    }

    let questions;
    try {
      questions = JSON.parse(survey.questions_json || "[]");
    } catch {
      return json({ success: false, error: "This survey is not configured correctly." }, 500);
    }

    if (!Array.isArray(questions) || questions.length !== answers.length || questions.length === 0) {
      return json({ success: false, error: "Your answers do not match the survey questions." }, 400);
    }

    const normalized = [];
    for (let index = 0; index < questions.length; index++) {
      const answer = answers[index];
      if (!answer || answer.question !== index || securityRules.valid_survey_choice(answer.choice === "A" ? 0 : answer.choice === "B" ? 1 : answer.choice === "TIE" ? 2 : 255) !== 1) {
        return json({ success: false, error: "Please provide one valid answer to every question." }, 400);
      }
      const feedback = ["Accurate", "Natural Luganda", "Hallucination"].includes(answer.feedback) ? answer.feedback : null;
      normalized.push({ question: index, choice: answer.choice, feedback });
    }

    const existing = await env.DB.prepare(
      "SELECT id FROM survey_responses WHERE user_id = ? AND survey_id = ?"
    ).bind(user.id, surveyId).first();
    if (existing) {
      return json({ success: false, error: "You have already submitted this survey." }, 409);
    }

    await env.DB.prepare(
      `INSERT INTO survey_responses
        (id, user_id, survey_id, answers_json, review_status)
       VALUES (?, ?, ?, ?, 'pending')`
    ).bind(crypto.randomUUID(), user.id, surveyId, JSON.stringify(normalized)).run();

    return json({
      success: true,
      status: "pending",
      message: "Your answers have been received and are awaiting review. Any survey reward will only be credited if your submission is approved.",
    }, 201);
  } catch (error) {
    const message = String(error?.message || "");
    if (/UNIQUE constraint failed/i.test(message)) {
      return json({ success: false, error: "You have already submitted this survey." }, 409);
    }
    return json({ success: false, error: "We could not submit your answers. Please try again." }, 500);
  }
}

return onRequestPost;})();
const withdrawHandler=(()=>{function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function readCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index >= 0 && part.slice(0, index).trim() === name) {
      return part.slice(index + 1).trim();
    }
  }
  return null;
}

async function hashToken(token) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token)
  );
  let binary = "";
  for (const byte of new Uint8Array(digest)) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function normalizeUgandanPhone(value) {
  let national = String(value || "").replace(/[^0-9]/g, "");
  if (national.startsWith("256")) national = national.slice(3);
  else if (national.startsWith("0")) national = national.slice(1);
  if (!/^(70|74|75|76|77|78|39)\d{7}$/.test(national)) return null;
  return "+256" + national;
}

async function onRequestPost({ request, env }) {
  if (request.method !== "POST") return json({ success: false, error: "Method not allowed." }, 405);
  try {
    if (!env.DB) {
      return json({ success: false, error: "Database is not configured." }, 500);
    }

    // Reject cross-origin browser submissions. SameSite cookies provide an
    // additional layer of CSRF protection.
    const origin = request.headers.get("Origin");
    if (origin && origin !== new URL(request.url).origin) {
      return json({ success: false, error: "Invalid request origin." }, 403);
    }

    // The signed-in session, not a client-supplied userId, identifies the user.
    const token = readCookie(request, "trainai_session");
    if (!token) {
      return json({ success: false, error: "Please sign in again." }, 401);
    }

    const tokenHash = await hashToken(token);
    const session = await env.DB.prepare(
      "SELECT user_id, expires_at FROM sessions WHERE token_hash = ?"
    ).bind(tokenHash).first();

    if (!session || !session.expires_at || Date.parse(session.expires_at) <= Date.now()) {
      return json({ success: false, error: "Your session has expired. Please sign in again." }, 401);
    }

    const user = await env.DB.prepare(
      "SELECT id, available_balance_ugx, payout_name, payout_number, payout_network, payout_locked FROM users WHERE id = ? AND account_status = 'active'"
    ).bind(session.user_id).first();

    if (!user) {
      return json({ success: false, error: "Account not found or inactive." }, 403);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ success: false, error: "Invalid request body." }, 400);
    }

    const network = String(body.network || "").trim().toUpperCase();
    const phone = normalizeUgandanPhone(body.phone);
    const amount = body.amount;

    if (!["MTN", "AIRTEL"].includes(network)) {
      return json({ success: false, error: "Choose MTN or Airtel Money." }, 400);
    }
    if (!phone) {
      return json({ success: false, error: "Enter a valid Ugandan mobile number." }, 400);
    }
    if (!user.payout_locked || !user.payout_name || !user.payout_number || !user.payout_network) {
      return json({ success: false, error: "Verify and lock your Mobile Money payout account in Settings first." }, 409);
    }
    const prefix = phone.slice(4, 6);
    const recognizedPrefix = ["77", "78", "76", "39", "70", "74", "75", "20"].includes(prefix);
    // Prefix is only a suggestion; retain the manually confirmed network for ported numbers.
    if (!recognizedPrefix || network !== user.payout_network || phone !== user.payout_number) {
      return json({ success: false, error: "Withdrawal destination must match your locked payout account." }, 400);
    }
    if (!Number.isSafeInteger(amount) || !Number.isSafeInteger(Number(user.available_balance_ugx)) || securityRules.validate_withdrawal(BigInt(amount), BigInt(Number(user.available_balance_ugx)), 25000n) !== 1) {
      return json({ success: false, error: "Minimum withdrawal request is 25,000 UGX." }, 400);
    }
    if (amount > user.available_balance_ugx) {
      return json({ success: false, error: "Insufficient available balance." }, 400);
    }

    const withdrawalId = crypto.randomUUID();
    const transactionId = crypto.randomUUID();
    const reference = "WITHDRAWAL-" + withdrawalId;

    // D1 batch runs transactionally. The request and history row are only
    // inserted if the conditional balance deduction succeeds.
    const results = await env.DB.batch([
      env.DB.prepare(
        `UPDATE users
         SET available_balance_ugx = available_balance_ugx - ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
         WHERE id = ?
           AND account_status = 'active'
           AND available_balance_ugx >= ?`
      ).bind(amount, user.id, amount),

      env.DB.prepare(
        `INSERT INTO withdrawal_requests
          (id, user_id, amount_ugx, mobile_money_network,
           mobile_money_number, request_status)
         SELECT ?, ?, ?, ?, ?, 'pending'
         WHERE EXISTS (
           SELECT 1 FROM users
           WHERE id = ? AND available_balance_ugx >= 0
         )
           AND changes() = 1`
      ).bind(withdrawalId, user.id, amount, network, phone, user.id),

      env.DB.prepare(
        `INSERT INTO wallet_transactions
          (id, user_id, transaction_type, amount_ugx, balance_bucket,
           transaction_status, reference, notes)
         SELECT ?, ?, 'withdrawal', ?, 'available', 'pending', ?, ?
         WHERE EXISTS (
           SELECT 1 FROM withdrawal_requests
           WHERE id = ? AND user_id = ? AND request_status = 'pending'
         )`
      ).bind(
        transactionId,
        user.id,
        amount,
        reference,
        network + " withdrawal to " + phone + " (awaiting admin review)",
        withdrawalId,
        user.id
      ),
    ]);

    if (results?.[0]?.meta?.changes !== 1 || results?.[1]?.meta?.changes !== 1 || results?.[2]?.meta?.changes !== 1) {
      return json({ success: false, error: "Insufficient balance or withdrawal could not be created. Refresh your wallet and try again." }, 409);
    }

    const savedRequest = await env.DB.prepare(
      "SELECT created_at FROM withdrawal_requests WHERE id = ? AND user_id = ?"
    ).bind(withdrawalId, user.id).first();
    securityLog("withdrawal_request_created", request, { withdrawalId, amountUGX: amount, userId: user.id });
    return json({
      success: true,
      status: "pending",
      withdrawalId,
      reference: "WDL-" + withdrawalId.toUpperCase(),
      createdAt: savedRequest?.created_at || new Date().toISOString(),
      amountUGX: amount,
      payoutName: user.payout_name,
      network,
      phone,
      platformFeeUGX: 0,
      message: "Your withdrawal request has been received and is awaiting review. This is not a payment confirmation.",
    }, 201);
  } catch (error) {
    return json(
      { success: false, error: "We could not submit your withdrawal. Please try again." },
      500
    );
  }
}

return onRequestPost;})();
const adminReviewHandler=(()=>{function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
}

async function authorized(request, env) {
  const expected = String(env.ADMIN_API_KEY || "");
  const supplied = request.headers.get("Authorization") || "";
  if (expected.length < 32 || !supplied.startsWith("Bearer ")) return false;
  const actual = supplied.slice(7), encoder = new TextEncoder();
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
    crypto.subtle.digest("SHA-256", encoder.encode(actual))
  ]);
  const left = new Uint8Array(a), right = new Uint8Array(b);
  let mismatch = 0;
  for (let i = 0; i < left.length; i++) mismatch |= left[i] ^ right[i];
  return mismatch === 0 && actual.length >= 32;
}

async function onRequest({ request, env }) {
  if (!env.DB) return json({ success: false, error: "Database is not configured." }, 500);
  if (!(await authorized(request, env))) return json({ success: false, error: "Admin credentials are missing or incorrect." }, 401);

  if (request.method === "GET") {
    try {
      const { results } = await env.DB.prepare(
        `SELECT r.id, r.user_id, r.survey_id, r.answers_json, r.submitted_at,
                s.title AS survey_title, s.reward_ugx, s.questions_json,
                u.full_name, u.email
         FROM survey_responses r
         JOIN surveys s ON s.id = r.survey_id
         JOIN users u ON u.id = r.user_id
         WHERE r.review_status = 'pending'
         ORDER BY r.submitted_at ASC
         LIMIT 100`
      ).all();
      return json({ success: true, submissions: results || [] });
    } catch {
      return json({ success: false, error: "Could not load pending submissions." }, 500);
    }
  }

  if (request.method !== "POST") {
    return json({ success: false, error: "Method not allowed." }, 405);
  }

  try {
    const body = await request.json();
    const responseId = String(body.responseId || "");
    const decision = String(body.decision || "");
    if (!/^[0-9a-f-]{36}$/i.test(responseId) || !["approve", "reject"].includes(decision)) {
      return json({ success: false, error: "Choose a valid submission and decision." }, 400);
    }

    const reviewedAt = new Date().toISOString() + "-" + crypto.randomUUID();
    const pending = await env.DB.prepare(
      `SELECT r.id, r.user_id, r.survey_id, r.review_status, s.reward_ugx, s.title
       FROM survey_responses r JOIN surveys s ON s.id = r.survey_id
       WHERE r.id = ?`
    ).bind(responseId).first();

    if (!pending) return json({ success: false, error: "Submission not found." }, 404);
    if (pending.review_status !== "pending") {
      return json({ success: false, error: "This submission has already been reviewed." }, 409);
    }
    if (decision === "reject") {
      const result = await env.DB.prepare(
        "UPDATE survey_responses SET review_status = 'rejected', reviewed_at = ? WHERE id = ? AND review_status = 'pending'"
      ).bind(reviewedAt, responseId).run();
      if (!result.meta || result.meta.changes !== 1) {
        return json({ success: false, error: "Another administrator has already reviewed this submission." }, 409);
      }
      securityLog("survey_submission_rejected", request, { responseId });
      return json({ success: true, decision: "rejected", message: "Submission rejected. No reward was credited." });
    }

    const rewardAmount = Number(pending.reward_ugx);
    if (!Number.isSafeInteger(rewardAmount) || securityRules.valid_reward_ugx(BigInt(rewardAmount), 1000000n) !== 1) {
      return json({ success: false, error: "The configured survey reward is invalid or exceeds the safety limit. Contact an administrator." }, 409);
    }

    // One atomic D1 batch: claim this pending review, then credit only that unique review claim.
    const reference = "SURVEY-APPROVED-" + responseId;
    const batch = await env.DB.batch([
      env.DB.prepare(
        "UPDATE survey_responses SET review_status = 'approved', reviewed_at = ? WHERE id = ? AND review_status = 'pending'"
      ).bind(reviewedAt, responseId),
      env.DB.prepare(
        `UPDATE users
         SET available_balance_ugx = available_balance_ugx + (
           SELECT reward_ugx FROM surveys WHERE id = ?
         ),
         surveys_completed = surveys_completed + 1,
         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
         WHERE id = ?
           AND EXISTS (
             SELECT 1 FROM survey_responses
             WHERE id = ? AND review_status = 'approved' AND reviewed_at = ?
           )`
      ).bind(pending.survey_id, pending.user_id, responseId, reviewedAt),
      env.DB.prepare(
        `INSERT INTO wallet_transactions
          (id, user_id, transaction_type, amount_ugx, balance_bucket,
           transaction_status, reference, notes)
         SELECT ?, ?, 'survey_reward', reward_ugx, 'available',
                'completed', ?, ?
         FROM surveys
         WHERE id = ?
           AND EXISTS (
             SELECT 1 FROM survey_responses
             WHERE id = ? AND review_status = 'approved' AND reviewed_at = ?
           )
           AND NOT EXISTS (
             SELECT 1 FROM wallet_transactions WHERE reference = ?
           )`
      ).bind(crypto.randomUUID(), pending.user_id, reference,
        "Approved survey: " + pending.title, pending.survey_id, responseId, reviewedAt, reference),
    ]);

    const claimChanges = batch?.[0]?.meta?.changes;
    if (claimChanges !== 1) {
      return json({ success: false, error: "Another administrator has already reviewed this submission." }, 409);
    }
    if (batch?.[1]?.meta?.changes !== 1 || batch?.[2]?.meta?.changes !== 1) {
      console.error(JSON.stringify({
        event: "survey_reward_integrity_error",
        responseId,
        balanceUpdateChanges: batch?.[1]?.meta?.changes ?? null,
        ledgerInsertChanges: batch?.[2]?.meta?.changes ?? null,
        ray: request.headers.get("CF-Ray") || null
      }));
      return json({ success: false, error: "The submission was approved but reward accounting needs administrator investigation. Do not retry this review." }, 500);
    }
    securityLog("survey_submission_approved", request, { responseId, rewardUGX: rewardAmount });
    return json({
      success: true,
      decision: "approved",
      creditedUGX: pending.reward_ugx,
      message: "Submission approved. The survey reward was added to the user's available balance.",
    });
  } catch (error) {
    return json({ success: false, error: "The review could not be completed. Please try again." }, 500);
  }
}

return onRequest;})();
const adminWithdrawalsHandler=(()=>{function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

async function authorized(request, env) {
  const expected = String(env.ADMIN_API_KEY || "");
  const supplied = request.headers.get("Authorization") || "";
  if (expected.length < 32 || !supplied.startsWith("Bearer ")) return false;
  const actual = supplied.slice(7), encoder = new TextEncoder();
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
    crypto.subtle.digest("SHA-256", encoder.encode(actual))
  ]);
  const left = new Uint8Array(a), right = new Uint8Array(b);
  let mismatch = 0;
  for (let i = 0; i < left.length; i++) mismatch |= left[i] ^ right[i];
  return mismatch === 0 && actual.length >= 32;
}

async function onRequest({ request, env }) {
  if (!env.DB) return json({ success: false, error: "Database is not configured." }, 500);
  if (!(await authorized(request, env))) {
    return json({ success: false, error: "Admin credentials are missing or incorrect." }, 401);
  }

  if (request.method === "GET") {
    try {
      const { results } = await env.DB.prepare(
        `SELECT w.id, w.user_id, w.amount_ugx, w.mobile_money_network,
                w.mobile_money_number, w.request_status, w.created_at,
                u.full_name, u.email
         FROM withdrawal_requests w
         JOIN users u ON u.id = w.user_id
         WHERE w.request_status = 'pending'
         ORDER BY w.created_at ASC
         LIMIT 100`
      ).all();

      return json({ success: true, withdrawals: results || [] });
    } catch {
      return json({ success: false, error: "Could not load pending withdrawals." }, 500);
    }
  }

  if (request.method !== "POST") {
    return json({ success: false, error: "Method not allowed." }, 405);
  }

  try {
    const body = await request.json();
    const withdrawalId = String(body.withdrawalId || "");
    const decision = String(body.decision || "");

    if (!/^[0-9a-f-]{36}$/i.test(withdrawalId) ||
        !["paid", "reject"].includes(decision)) {
      return json({ success: false, error: "Choose a valid withdrawal and decision." }, 400);
    }

    const withdrawal = await env.DB.prepare(
      `SELECT w.id, w.user_id, w.amount_ugx, w.request_status,
              EXISTS (
                SELECT 1 FROM wallet_transactions t
                WHERE t.reference = 'WITHDRAWAL-' || w.id
                  AND t.user_id = w.user_id
                  AND t.transaction_type = 'withdrawal'
                  AND t.transaction_status = 'pending'
              ) AS has_pending_transaction,
              EXISTS (SELECT 1 FROM users u WHERE u.id = w.user_id) AS has_user
       FROM withdrawal_requests w WHERE w.id = ?`
    ).bind(withdrawalId).first();

    if (!withdrawal) return json({ success: false, error: "Withdrawal not found." }, 404);
    if (withdrawal.request_status !== "pending") {
      return json({ success: false, error: "This withdrawal has already been processed." }, 409);
    }
    if (!withdrawal.has_pending_transaction || !withdrawal.has_user) {
      return json({ success: false, error: "This request is missing a matching wallet transaction or user record. Please investigate before processing." }, 409);
    }

    const marker = new Date().toISOString() + "-" + crypto.randomUUID();
    const reference = "WITHDRAWAL-" + withdrawalId;

    if (decision === "paid") {
      // Only use this action after the Mobile Money transfer has actually succeeded.
      const results = await env.DB.batch([
        env.DB.prepare(
          `UPDATE withdrawal_requests
           SET request_status = 'paid', processed_at = ?
           WHERE id = ? AND request_status = 'pending'`
        ).bind(marker, withdrawalId),

        env.DB.prepare(
          `UPDATE wallet_transactions
           SET transaction_status = 'completed',
               notes = COALESCE(notes, '') || ' | Marked paid by admin after manual payment confirmation.'
           WHERE reference = ? AND user_id = ?
             AND transaction_type = 'withdrawal'
             AND transaction_status = 'pending'
             AND EXISTS (
               SELECT 1 FROM withdrawal_requests
               WHERE id = ? AND request_status = 'paid' AND processed_at = ?
             )`
        ).bind(reference, withdrawal.user_id, withdrawalId, marker),
      ]);

      if (results?.[0]?.meta?.changes !== 1) {
        return json({ success: false, error: "Another administrator has already processed this withdrawal." }, 409);
      }
      if (results?.[1]?.meta?.changes !== 1) {
        return json({ success: false, error: "Withdrawal status changed, but its wallet transaction needs investigation. Do not pay again." }, 500);
      }

      securityLog("withdrawal_marked_paid_after_manual_confirmation", request, { withdrawalId, amountUGX: withdrawal.amount_ugx });
      return json({
        success: true,
        decision: "paid",
        message: "Withdrawal marked as paid. Confirm that the Mobile Money transfer was successful.",
      });
    }

    // Rejection restores the amount to available balance and records a refund.
    // The unique reference and conditional status change prevent double refunds.
    const refundReference = "WITHDRAWAL-REFUND-" + withdrawalId;
    const results = await env.DB.batch([
      env.DB.prepare(
        `UPDATE withdrawal_requests
         SET request_status = 'rejected', processed_at = ?,
             admin_note = 'Rejected by administrator; funds refunded to available balance.'
         WHERE id = ? AND request_status = 'pending'`
      ).bind(marker, withdrawalId),

      env.DB.prepare(
        `UPDATE users
         SET available_balance_ugx = available_balance_ugx + ?,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')
         WHERE id = ?
           AND EXISTS (
             SELECT 1 FROM withdrawal_requests
             WHERE id = ? AND request_status = 'rejected' AND processed_at = ?
           )`
      ).bind(withdrawal.amount_ugx, withdrawal.user_id, withdrawalId, marker),

      env.DB.prepare(
        `UPDATE wallet_transactions
         SET transaction_status = 'reversed',
             notes = COALESCE(notes, '') || ' | Rejected; amount refunded to available balance.'
         WHERE reference = ? AND user_id = ?
           AND transaction_type = 'withdrawal'
           AND transaction_status = 'pending'
           AND EXISTS (
             SELECT 1 FROM withdrawal_requests
             WHERE id = ? AND request_status = 'rejected' AND processed_at = ?
           )`
      ).bind(reference, withdrawal.user_id, withdrawalId, marker),

      env.DB.prepare(
        `INSERT INTO wallet_transactions
          (id, user_id, transaction_type, amount_ugx, balance_bucket,
           transaction_status, reference, notes)
         SELECT ?, ?, 'adjustment', ?, 'available', 'completed', ?,
                'Refund for rejected withdrawal'
         WHERE EXISTS (
           SELECT 1 FROM withdrawal_requests
           WHERE id = ? AND request_status = 'rejected' AND processed_at = ?
         )
           AND NOT EXISTS (
             SELECT 1 FROM wallet_transactions WHERE reference = ?
           )`
      ).bind(
        crypto.randomUUID(), withdrawal.user_id, withdrawal.amount_ugx,
        refundReference, withdrawalId, marker, refundReference
      ),
    ]);

    if (results?.[0]?.meta?.changes !== 1) {
      return json({ success: false, error: "Another administrator has already processed this withdrawal." }, 409);
    }
    if (results?.[1]?.meta?.changes !== 1 ||
        results?.[2]?.meta?.changes !== 1 ||
        results?.[3]?.meta?.changes !== 1) {
      return json({ success: false, error: "The refund needs investigation. Do not retry or manually adjust the balance." }, 500);
    }

    securityLog("withdrawal_rejected_and_refunded", request, { withdrawalId, amountUGX: withdrawal.amount_ugx });
    return json({
      success: true,
      decision: "rejected",
      refundedUGX: withdrawal.amount_ugx,
      message: "Withdrawal rejected. The amount has been returned to the user's available balance.",
    });
  } catch {
    return json({ success: false, error: "The withdrawal could not be processed. Please try again." }, 500);
  }
}

return onRequest;})();

const authTools = (() => {
  function readToken(request) {
    const header = request.headers.get("Cookie") || "";
    for (const part of header.split(";")) {
      const i = part.indexOf("=");
      if (i >= 0 && part.slice(0, i).trim() === "trainai_session") return part.slice(i + 1).trim();
    }
    return null;
  }
  async function tokenHash(token) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
    let binary = "";
    for (const byte of new Uint8Array(digest)) binary += String.fromCharCode(byte);
    return btoa(binary);
  }
  async function userFor(request, env) {
    const token = readToken(request);
    if (!token) return null;
    const hash = await tokenHash(token);
    const row = await env.DB.prepare(
      "SELECT s.user_id, s.expires_at, u.account_status FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?"
    ).bind(hash).first();
    if (!row || row.account_status !== "active" || Date.parse(row.expires_at) <= Date.now()) return null;
    return { id: row.user_id, token, hash };
  }
  function normalizePhone(value) {
    let digits = String(value || "").replace(/[^0-9]/g, "");
    if (digits.startsWith("256")) digits = digits.slice(3);
    else if (digits.startsWith("0")) digits = digits.slice(1);
    if (!/^(20|70|74|75|76|77|78|39)\d{7}$/.test(digits)) return null;
    return "+256" + digits;
  }
  function detectNetwork(phone) {
    const national = String(phone || "").replace(/^\+256/, "");
    if (/^(76|77|78|39)/.test(national)) return "MTN";
    if (/^(70|74|75|20)/.test(national)) return "AIRTEL";
    return null;
  }
  function json(body, status = 200, headers = {}) {
    return new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers }
    });
  }
  return { readToken, tokenHash, userFor, normalizePhone, detectNetwork, json };
})();

const loginHandler = (() => {
  async function verifyPassword(password, stored) {
    const parts = String(stored || "").split("$");
    if (parts.length !== 4 || parts[0] !== "pbkdf2_sha256") return false;
    const iterations = Number(parts[1]);
    if (!Number.isSafeInteger(iterations) || iterations < 10000 || iterations > 1000000) return false;
    const decode = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
    const salt = decode(parts[2]), expected = decode(parts[3]);
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, 256));
    if (bits.length !== expected.length) return false;
    let mismatch = 0;
    for (let i = 0; i < bits.length; i++) mismatch |= bits[i] ^ expected[i];
    return mismatch === 0;
  }
  async function rehashPassword(password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 310000, hash: "SHA-256" }, key, 256));
    const toBase64 = bytes => {
      let binary = "";
      for (const byte of bytes) binary += String.fromCharCode(byte);
      return btoa(binary);
    };
    return "pbkdf2_sha256$310000$" + toBase64(salt) + "$" + toBase64(bits);
  }
  return async ({ request, env }) => {
    if (request.method !== "POST") return authTools.json({ success: false, error: "Method not allowed." }, 405);
    if (!env.DB) return authTools.json({ success: false, error: "Database is not configured." }, 500);
    const origin = request.headers.get("Origin");
    if (origin && origin !== new URL(request.url).origin) return authTools.json({ success: false, error: "Invalid request origin." }, 403);
    try {
      const body = await request.json();
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 4 || password.length > 128) {
        return authTools.json({ success: false, error: "Enter a valid email and password." }, 400);
      }
      const user = await env.DB.prepare("SELECT id, password_hash, account_status FROM users WHERE email=?").bind(email).first();
      if (!user || user.account_status !== "active" || !(await verifyPassword(password, user.password_hash))) {
        return authTools.json({ success: false, error: "Email or password is incorrect." }, 401);
      }
      const storedIterations = Number(String(user.password_hash || "").split("$")[1] || 0);
      if (storedIterations < 310000) {
        const upgradedHash = await rehashPassword(password);
        await env.DB.prepare("UPDATE users SET password_hash=? WHERE id=? AND password_hash=?")
          .bind(upgradedHash, user.id, user.password_hash).run();
      }
      const token = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
        .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
      const hash = await authTools.tokenHash(token);
      const sessionTtlSeconds = 604800;
      if (securityRules.valid_session_ttl(BigInt(sessionTtlSeconds), 604800n) !== 1) throw new Error("Invalid session lifetime.");
      const expires = new Date(Date.now() + sessionTtlSeconds * 1000).toISOString();
      await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(hash, user.id, expires).run();
      return authTools.json({ success: true, message: "Signed in successfully." }, 200, {
        "Set-Cookie": "trainai_session=" + token + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800"
      });
    } catch {
      return authTools.json({ success: false, error: "Sign-in could not be completed. Please try again." }, 500);
    }
  };
})();

const authHandler = async ({ request, env }) => {
  if (request.method !== "POST") return authTools.json({ success: false, error: "Method not allowed." }, 405);
  try {
    const body = await request.clone().json();
    if (String(body.action || "").toLowerCase() === "register") return registerHandler({ request, env });
    return loginHandler({ request, env });
  } catch {
    return authTools.json({ success: false, error: "Invalid authentication request." }, 400);
  }
};

const logoutHandler = async ({ request, env }) => {
  const token = authTools.readToken(request);
  if (token && env.DB) {
    const hash = await authTools.tokenHash(token);
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(hash).run();
  }
  return authTools.json({ success: true }, 200, {
    "Set-Cookie": "trainai_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
  });
};

const profileHandler = async ({ request, env }) => {
  const auth = await authTools.userFor(request, env);
  if (!auth) return authTools.json({ success: false, error: "Please sign in again." }, 401);
  if (request.method === "GET") {
    const user = await env.DB.prepare(
      "SELECT full_name,email,phone_number,payout_name,payout_number,payout_network,payout_locked FROM users WHERE id=?"
    ).bind(auth.id).first();
    return authTools.json({ success: true, profile: user });
  }
  if (request.method !== "POST") return authTools.json({ success: false, error: "Method not allowed." }, 405);
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin) return authTools.json({ success: false, error: "Invalid request origin." }, 403);
  try {
    const body = await request.json();
    const name = String(body.payout_name || "").trim();
    const network = String(body.payout_network || "").trim().toUpperCase();
    const phone = authTools.normalizePhone(body.payout_number);
    if (name.length < 2 || name.length > 120) return authTools.json({ success: false, error: "Enter the Mobile Money account holder name." }, 400);
    if (!phone || !["MTN","AIRTEL"].includes(network)) return authTools.json({ success: false, error: "Enter a valid Ugandan MTN or Airtel number." }, 400);
    if (!authTools.detectNetwork(phone)) return authTools.json({ success: false, error: "Choose a supported Ugandan mobile prefix. If your number was ported, select the network currently serving it." }, 400);
    const result = await env.DB.prepare(
      "UPDATE users SET payout_name=?,payout_number=?,payout_network=?,payout_locked=1,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND payout_locked=0"
    ).bind(name, phone, network, auth.id).run();
    if (result.meta?.changes !== 1) return authTools.json({ success: false, error: "Your payout account is already locked. Contact support for a correction." }, 409);
    return authTools.json({ success: true, message: "Payout account saved and locked. TrainAI cannot verify account ownership with the Mobile Money operator." });
  } catch {
    return authTools.json({ success: false, error: "Payout details could not be saved." }, 500);
  }
};

const tasksStartHandler = async ({ request, env }) => {
  const auth = await authTools.userFor(request, env);
  if (!auth) return authTools.json({ success: false, error: "Please sign in again." }, 401);
  if (request.method !== "POST") return authTools.json({ success: false, error: "Method not allowed." }, 405);
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin) return authTools.json({ success: false, error: "Invalid request origin." }, 403);
  try {
    const body = await request.json();
    const surveyId = String(body.surveyId || "");
    if (!/^[a-zA-Z0-9_-]{1,80}$/.test(surveyId)) return authTools.json({ success: false, error: "Choose a valid task." }, 400);
    const survey = await env.DB.prepare("SELECT id FROM surveys WHERE id=? AND is_active=1").bind(surveyId).first();
    if (!survey) return authTools.json({ success: false, error: "This task is not available." }, 404);
    const existing = await env.DB.prepare("SELECT id FROM survey_responses WHERE user_id=? AND survey_id=?").bind(auth.id, surveyId).first();
    if (existing) return authTools.json({ success: false, error: "You have already submitted this task." }, 409);
    const attemptId = crypto.randomUUID();
    const started = new Date().toISOString();
    const expires = new Date(Date.now() + 30 * 60 * 1000).toISOString();
    await env.DB.prepare("INSERT INTO task_attempts(id,user_id,survey_id,started_at,expires_at) VALUES(?,?,?,?,?)")
      .bind(attemptId, auth.id, surveyId, started, expires).run();
    return authTools.json({ success: true, attemptId, startedAt: started, minimumSeconds: 10 });
  } catch {
    return authTools.json({ success: false, error: "Could not start this task. Please try again." }, 500);
  }
};

const submissionHandler = async ({ request, env }) => {
  const auth = await authTools.userFor(request, env);
  if (!auth) return authTools.json({ success: false, error: "Please sign in again." }, 401);
  if (request.method !== "POST") return authTools.json({ success: false, error: "Method not allowed." }, 405);
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin) return authTools.json({ success: false, error: "Invalid request origin." }, 403);
  let claimAt = null, attemptId = null;
  try {
    const body = await request.json();
    attemptId = String(body.attemptId || "");
    const surveyId = String(body.surveyId || "");
    if (!/^[0-9a-f-]{36}$/i.test(attemptId)) return authTools.json({ success: false, error: "Start the task before submitting." }, 400);
    const attempt = await env.DB.prepare(
      "SELECT started_at,expires_at,submitted_at FROM task_attempts WHERE id=? AND user_id=? AND survey_id=?"
    ).bind(attemptId, auth.id, surveyId).first();
    if (!attempt) return authTools.json({ success: false, error: "Task attempt not found. Reopen the task." }, 404);
    if (attempt.submitted_at) return authTools.json({ success: false, error: "This task attempt has already been submitted." }, 409);
    if (Date.parse(attempt.expires_at) <= Date.now()) return authTools.json({ success: false, error: "This task attempt expired. Start the task again." }, 410);
    const elapsedSeconds = Math.max(0, Math.floor((Date.now() - Date.parse(attempt.started_at)) / 1000));
    if (securityRules.valid_attempt_duration(BigInt(elapsedSeconds), 10n, 1800n) !== 1) return authTools.json({ success: false, error: "Please spend at least 10 seconds reviewing the task and submit before it expires." }, 429);
    claimAt = new Date().toISOString();
    const claim = await env.DB.prepare("UPDATE task_attempts SET submitted_at=? WHERE id=? AND user_id=? AND submitted_at IS NULL AND expires_at>? AND started_at<=?")
      .bind(claimAt, attemptId, auth.id, claimAt, new Date(Date.now() - 10000).toISOString()).run();
    if (claim.meta?.changes !== 1) return authTools.json({ success: false, error: "This task attempt has already been submitted or expired." }, 409);
    const forwarded = new Request(request.url, {
      method: "POST",
      headers: request.headers,
      body: JSON.stringify({ surveyId, answers: body.answers })
    });
    const result = await submitHandler({ request: forwarded, env });
    if (result.status < 200 || result.status >= 300) {
      await env.DB.prepare("UPDATE task_attempts SET submitted_at=NULL WHERE id=? AND user_id=? AND submitted_at=?")
        .bind(attemptId, auth.id, claimAt).run();
    }
    return result;
  } catch {
    if (claimAt) {
      try {
        await env.DB.prepare("UPDATE task_attempts SET submitted_at=NULL WHERE id=? AND user_id=? AND submitted_at=?")
          .bind(attemptId, auth.id, claimAt).run();
      } catch {}
    }
    return authTools.json({ success: false, error: "Submission could not be completed." }, 500);
  }
};

const supportHandler = async ({ request, env }) => {
  const auth = await authTools.userFor(request, env);
  if (!auth) return authTools.json({ success: false, error: "Please sign in again." }, 401);
  if (request.method === "GET") {
    const rows = await env.DB.prepare(
      "SELECT id,subject,message,ticket_status,created_at,updated_at FROM support_tickets WHERE user_id=? ORDER BY created_at DESC LIMIT 50"
    ).bind(auth.id).all();
    return authTools.json({ success: true, tickets: rows.results || [] });
  }
  if (request.method !== "POST") return authTools.json({ success: false, error: "Method not allowed." }, 405);
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin) return authTools.json({ success: false, error: "Invalid request origin." }, 403);
  try {
    const body = await request.json();
    const subject = String(body.subject || "").trim();
    const message = String(body.message || "").trim();
    if (subject.length < 4 || subject.length > 120 || message.length < 10 || message.length > 3000) {
      return authTools.json({ success: false, error: "Enter a subject and a message of at least 10 characters." }, 400);
    }
    const id = crypto.randomUUID();
    await env.DB.prepare("INSERT INTO support_tickets(id,user_id,subject,message) VALUES(?,?,?,?)")
      .bind(id, auth.id, subject, message).run();
    return authTools.json({ success: true, ticketId: id, message: "Your support ticket has been received." }, 201);
  } catch {
    return authTools.json({ success: false, error: "Support ticket could not be submitted." }, 500);
  }
};

const referralsHandler = async ({ request, env }) => {
  const auth = await authTools.userFor(request, env);
  if (!auth) return authTools.json({ success: false, error: "Please sign in again." }, 401);
  const row = await env.DB.prepare(
    "SELECT referral_code,(SELECT COUNT(*) FROM users referred WHERE referred.referred_by=users.referral_code) AS referral_count FROM users WHERE id=?"
  ).bind(auth.id).first();
  return authTools.json({ success: true, referral_code: row?.referral_code || null, referral_count: Number(row?.referral_count || 0) });
};

const PAGES={"index.html":"<!DOCTYPE html>\n<html lang=\"en\" class=\"dark\">\n<head>\n  <meta charset=\"UTF-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n  <meta name=\"description\" content=\"Help evaluate AI answers, check Luganda translations, and take part in AI training surveys with TrainAI Uganda.\" />\n  <meta name=\"theme-color\" content=\"#020617\" />\n  <title>TrainAI Uganda — Teach AI & Earn UGX</title>\n  <script src=\"https://cdn.tailwindcss.com\"></script>\n</head>\n<body class=\"bg-slate-950 text-slate-100 font-sans antialiased\">\n  <nav class=\"border-b border-slate-800 bg-slate-900/80 backdrop-blur sticky top-0 z-50\">\n    <div class=\"max-w-5xl mx-auto px-6 py-4 flex justify-between items-center\">\n      <a href=\"/\" class=\"text-xl font-bold tracking-tight text-sky-400\">TrainAI<span class=\"text-slate-100\">.ug</span></a>\n      <div class=\"flex items-center gap-4\">\n        <a href=\"/dashboard.html\" class=\"text-sm text-slate-300 hover:text-white\">Dashboard</a>\n        <a href=\"/register.html\" class=\"bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold px-4 py-2 rounded-lg text-sm transition\">Get Started</a>\n      </div>\n    </div>\n  </nav>\n\n  <main class=\"max-w-4xl mx-auto px-6 py-20 text-center\">\n    <span class=\"inline-block bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 text-xs font-semibold px-3 py-1 rounded-full mb-6\">\n      5,000 UGX WELCOME BONUS — LOCKED UNTIL ELIGIBILITY IS MET\n    </span>\n    <h1 class=\"text-4xl md:text-6xl font-extrabold tracking-tight mb-6 leading-tight\">\n      Train Smarter AI Models. <br><span class=\"text-sky-400\">Earn Rewards in UGX.</span>\n    </h1>\n    <p class=\"text-slate-400 text-lg max-w-2xl mx-auto mb-10\">\n      Help improve artificial intelligence by rating AI responses, checking local-language translations, and completing feedback surveys from your phone or computer.\n    </p>\n    <div class=\"flex flex-col sm:flex-row justify-center gap-4\">\n      <a href=\"/register.html\" class=\"bg-sky-500 hover:bg-sky-400 text-slate-950 font-bold px-8 py-4 rounded-xl text-lg shadow-lg shadow-sky-500/20 transition\">\n        Create a Free Account\n      </a>\n      <a href=\"#how-it-works\" class=\"bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold px-8 py-4 rounded-xl text-lg transition\">\n        How It Works\n      </a>\n    </div>\n\n    <div id=\"how-it-works\" class=\"grid md:grid-cols-3 gap-6 mt-24 text-left\">\n      <div class=\"bg-slate-900 border border-slate-800 p-6 rounded-2xl\">\n        <div class=\"text-sky-400 font-bold text-sm mb-2\">STEP 01</div>\n        <h2 class=\"text-lg font-bold mb-2\">Create a Free Account</h2>\n        <p class=\"text-slate-400 text-sm\">Register with your details. A 5,000 UGX promotional bonus is recorded as locked and is not immediately withdrawable.</p>\n      </div>\n      <div class=\"bg-slate-900 border border-slate-800 p-6 rounded-2xl\">\n        <div class=\"text-sky-400 font-bold text-sm mb-2\">STEP 02</div>\n        <h2 class=\"text-lg font-bold mb-2\">Complete AI Surveys</h2>\n        <p class=\"text-slate-400 text-sm\">Compare AI answers, assess factual accuracy, and review translations. Advertised task rewards are subject to valid submission and review.</p>\n      </div>\n      <div class=\"bg-slate-900 border border-slate-800 p-6 rounded-2xl\">\n        <div class=\"text-sky-400 font-bold text-sm mb-2\">STEP 03</div>\n        <h2 class=\"text-lg font-bold mb-2\">Request a Withdrawal</h2>\n        <p class=\"text-slate-400 text-sm\">Eligible available balances may be requested through MTN MoMo or Airtel Money once payment processing is configured and funded.</p>\n      </div>\n    </div>\n\n    <p class=\"text-slate-500 text-xs leading-relaxed max-w-2xl mx-auto mt-10\">\n      Rewards are promotional or task-based and are not guaranteed income. The welcome bonus is locked until the published eligibility conditions are met. Survey submissions may be reviewed before rewards become available. Withdrawals are not available until the payment system is operational and funds are available.\n    </p>\n  </main>\n</body>\n</html>\n","register.html":"<!DOCTYPE html>\n<html lang=\"en\" class=\"dark\">\n<head>\n  <meta charset=\"UTF-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n  <meta name=\"theme-color\" content=\"#020617\" />\n  <title>Register — TrainAI Uganda</title>\n  <script src=\"https://cdn.tailwindcss.com\"></script>\n</head>\n<body class=\"bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center px-4 py-10\">\n  <main class=\"max-w-md w-full bg-slate-900 border border-slate-800 rounded-2xl p-8 shadow-xl\">\n    <div class=\"text-center mb-6\">\n      <span class=\"bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-xs font-bold px-3 py-1 rounded-full\">5,000 UGX LOCKED WELCOME BONUS</span>\n      <h1 class=\"text-2xl font-bold mt-4\">Create Your Trainer Account</h1>\n      <p class=\"text-slate-400 text-sm mt-2\">Register to get started with AI training surveys.</p>\n    </div>\n\n    <form id=\"registerForm\" class=\"space-y-4\">\n      <div>\n        <label for=\"fullName\" class=\"block text-xs font-medium text-slate-400 mb-1\">Full Name</label>\n        <input type=\"text\" id=\"fullName\" name=\"full_name\" required autocomplete=\"name\" maxlength=\"120\" placeholder=\"e.g. Kato Mukasa\"\n          class=\"w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 text-sm focus:outline-none focus:border-sky-400\" />\n      </div>\n      <div>\n        <label for=\"phone\" class=\"block text-xs font-medium text-slate-400 mb-1\">Mobile Money Number (MTN / Airtel)</label>\n        <input type=\"tel\" id=\"phone\" name=\"phone_number\" required autocomplete=\"tel\" inputmode=\"tel\" maxlength=\"20\" placeholder=\"0770000000\"\n          class=\"w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 text-sm focus:outline-none focus:border-sky-400\" />\n      </div>\n      <div>\n        <label for=\"email\" class=\"block text-xs font-medium text-slate-400 mb-1\">Email Address</label>\n        <input type=\"email\" id=\"email\" name=\"email\" required autocomplete=\"email\" maxlength=\"254\" placeholder=\"you@example.com\"\n          class=\"w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 text-sm focus:outline-none focus:border-sky-400\" />\n      </div>\n      <div>\n        <label for=\"password\" class=\"block text-xs font-medium text-slate-400 mb-1\">Password</label>\n        <input type=\"password\" id=\"password\" name=\"password\" required autocomplete=\"new-password\" minlength=\"4\" maxlength=\"128\" placeholder=\"At least 4 characters\"\n          class=\"w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 text-sm focus:outline-none focus:border-sky-400\" />\n        <p class=\"text-slate-500 text-xs mt-1\">Use at least 4 characters. Never reuse your email password.</p>\n      </div>\n\n      <p id=\"errorMsg\" role=\"alert\" aria-live=\"polite\" class=\"text-rose-400 text-xs hidden\"></p>\n      <p id=\"successMsg\" role=\"status\" aria-live=\"polite\" class=\"text-emerald-400 text-xs hidden\"></p>\n\n      <button type=\"submit\" id=\"submitBtn\"\n        class=\"w-full bg-sky-500 hover:bg-sky-400 disabled:opacity-60 disabled:cursor-not-allowed text-slate-950 font-bold py-3 rounded-lg transition mt-2\">\n        Register & Start Survey →\n      </button>\n    </form>\n\n    <p class=\"text-slate-500 text-xs leading-relaxed mt-5\">\n      The welcome bonus is promotional and locked until the published eligibility conditions are met. It is not immediately withdrawable. Task rewards are subject to valid submission and review.\n    </p>\n    <p class=\"text-center text-sm text-slate-400 mt-5\">Already registered? <a href=\"/dashboard.html\" class=\"text-sky-400 hover:text-sky-300\">Go to dashboard</a></p>\n  </main>\n\n  <script>\n    const form = document.getElementById(\"registerForm\");\n    const button = document.getElementById(\"submitBtn\");\n    const errorMessage = document.getElementById(\"errorMsg\");\n    const successMessage = document.getElementById(\"successMsg\");\n\n    form.addEventListener(\"submit\", async (event) => {\n      event.preventDefault();\n      errorMessage.classList.add(\"hidden\");\n      successMessage.classList.add(\"hidden\");\n\n      if (!form.reportValidity()) return;\n\n      button.disabled = true;\n      button.textContent = \"Creating your account...\";\n\n      try {\n        const response = await fetch(\"/api/register\", {\n          method: \"POST\",\n          headers: { \"Content-Type\": \"application/json\" },\n          body: JSON.stringify({\n            full_name: document.getElementById(\"fullName\").value.trim(),\n            phone_number: document.getElementById(\"phone\").value.trim(),\n            email: document.getElementById(\"email\").value.trim(),\n            password: document.getElementById(\"password\").value\n          })\n        });\n\n        const data = await response.json().catch(() => ({}));\n        if (!response.ok || !data.success || !data.userId) {\n          throw new Error(data.error || \"We couldn't create your account. Please try again.\");\n        }\n\n        localStorage.setItem(\"trainai_user_id\", data.userId);\n        successMessage.textContent = \"Account created. Opening your first survey...\";\n        successMessage.classList.remove(\"hidden\");\n        window.location.href = \"/survey.html?id=onboarding\";\n      } catch (error) {\n        errorMessage.textContent = error.message || \"Something went wrong. Please try again.\";\n        errorMessage.classList.remove(\"hidden\");\n        button.disabled = false;\n        button.textContent = \"Register & Start Survey →\";\n      }\n    });\n  </script>\n</body>\n</html>\n","dashboard.html":"<!DOCTYPE html>\n<html lang=\"en\" class=\"dark\">\n<head>\n  <meta charset=\"UTF-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n  <meta name=\"theme-color\" content=\"#020617\" />\n  <title>Dashboard — TrainAI Uganda</title>\n  <script src=\"https://cdn.tailwindcss.com\"></script>\n</head>\n<body class=\"bg-slate-950 text-slate-100 min-h-screen\">\n  <nav class=\"border-b border-slate-800 bg-slate-900\">\n    <div class=\"max-w-5xl mx-auto px-6 py-4 flex justify-between items-center gap-4\">\n      <a href=\"/dashboard.html\" class=\"text-xl font-bold text-sky-400\">TrainAI<span class=\"text-white\">.ug</span></a>\n      <div class=\"flex items-center gap-4\">\n        <a href=\"/wallet.html\" class=\"bg-slate-800 hover:bg-slate-700 px-4 py-2 rounded-lg text-sm font-medium\">Wallet</a>\n        <button type=\"button\" id=\"logoutBtn\" class=\"text-xs text-slate-400 hover:text-white\">Logout</button>\n      </div>\n    </div>\n  </nav>\n\n  <main class=\"max-w-5xl mx-auto px-6 py-10\">\n    <div class=\"mb-8\">\n      <h1 class=\"text-2xl font-bold\" id=\"welcomeText\">Welcome, Trainer</h1>\n      <p class=\"text-slate-400 text-sm mt-1\">Complete available AI surveys. Rewards are credited after valid submissions are reviewed.</p>\n    </div>\n\n    <section aria-label=\"Account summary\" class=\"grid md:grid-cols-3 gap-6 mb-10\">\n      <div class=\"bg-slate-900 border border-slate-800 p-6 rounded-2xl\">\n        <div class=\"text-xs text-slate-400 uppercase font-semibold\">Available Balance</div>\n        <div class=\"text-3xl font-extrabold text-emerald-400 mt-2\" id=\"availBalance\">— UGX</div>\n        <a href=\"/wallet.html\" class=\"inline-block text-xs text-sky-400 mt-3 hover:underline\">Wallet and withdrawals →</a>\n      </div>\n      <div class=\"bg-slate-900 border border-slate-800 p-6 rounded-2xl\">\n        <div class=\"text-xs text-slate-400 uppercase font-semibold\">Locked Welcome Bonus</div>\n        <div class=\"text-3xl font-extrabold text-amber-400 mt-2\" id=\"lockedBalance\">— UGX</div>\n        <p class=\"text-xs text-slate-400 mt-3\" id=\"unlockHint\">Locked until eligibility requirements are met.</p>\n      </div>\n      <div class=\"bg-slate-900 border border-slate-800 p-6 rounded-2xl\">\n        <div class=\"text-xs text-slate-400 uppercase font-semibold\">Surveys Completed</div>\n        <div class=\"text-3xl font-extrabold text-sky-400 mt-2\" id=\"surveyCount\">—</div>\n        <div class=\"w-full bg-slate-800 h-2 rounded-full mt-3 overflow-hidden\">\n          <div id=\"progressBar\" class=\"bg-sky-400 h-full transition-all\" style=\"width:0%\"></div>\n        </div>\n      </div>\n    </section>\n\n    <section>\n      <h2 class=\"text-lg font-bold mb-4\">Available AI Training Surveys</h2>\n      <div id=\"surveyList\" class=\"grid md:grid-cols-2 gap-4\" aria-live=\"polite\">\n        <p class=\"text-slate-400 text-sm\">Loading surveys...</p>\n      </div>\n      <p id=\"pageError\" role=\"alert\" class=\"text-rose-400 text-sm mt-4 hidden\"></p>\n    </section>\n  </main>\n\n  <script>\n    const userId = localStorage.getItem(\"trainai_user_id\");\n    const surveyList = document.getElementById(\"surveyList\");\n    const pageError = document.getElementById(\"pageError\");\n\n    function logout() {\n      localStorage.removeItem(\"trainai_user_id\");\n      window.location.href = \"/index.html\";\n    }\n\n    document.getElementById(\"logoutBtn\").addEventListener(\"click\", logout);\n\n    function formatUGX(value) {\n      const amount = Number(value);\n      return (Number.isFinite(amount) ? amount : 0).toLocaleString(\"en-UG\") + \" UGX\";\n    }\n\n    function escapeHTML(value) {\n      return String(value ?? \"\").replace(/[&<>\"']/g, (char) => ({\n        \"&\": \"&amp;\", \"<\": \"&lt;\", \">\": \"&gt;\", '\"': \"&quot;\", \"'\": \"&#39;\"\n      })[char]);\n    }\n\n    function showError(message) {\n      pageError.textContent = message;\n      pageError.classList.remove(\"hidden\");\n    }\n\n    async function loadDashboard() {\n      if (!userId) {\n        window.location.href = \"/register.html\";\n        return;\n      }\n\n      try {\n        const res = await fetch(\"/api/user?userId=\" + encodeURIComponent(userId), {\n          headers: { \"Accept\": \"application/json\" }\n        });\n        const data = await res.json().catch(() => ({}));\n\n        if (res.status === 401 || res.status === 403 || !data.success) {\n          logout();\n          return;\n        }\n        if (!res.ok) throw new Error(data.error || \"Could not load your account.\");\n\n        const user = data.user || {};\n        const surveys = Array.isArray(data.surveys) ? data.surveys : [];\n        const completedIds = Array.isArray(data.completedIds) ? data.completedIds : [];\n        const completedCount = Number(user.surveys_completed) || 0;\n\n        document.getElementById(\"welcomeText\").textContent =\n          \"Welcome, \" + (user.full_name || \"Trainer\");\n        document.getElementById(\"availBalance\").textContent =\n          formatUGX(user.available_balance_ugx);\n        document.getElementById(\"lockedBalance\").textContent =\n          formatUGX(user.locked_bonus_ugx);\n        document.getElementById(\"surveyCount\").textContent =\n          completedCount + \" / \" + surveys.length;\n\n        const progress = surveys.length\n          ? Math.min(100, Math.round((completedCount / surveys.length) * 100))\n          : 0;\n        document.getElementById(\"progressBar\").style.width = progress + \"%\";\n\n        document.getElementById(\"unlockHint\").textContent =\n          Number(user.locked_bonus_ugx) === 0\n            ? \"Your bonus has been unlocked.\"\n            : \"Bonus remains locked until the eligibility requirements are verified.\";\n\n        if (!surveys.length) {\n          surveyList.innerHTML = '<p class=\"text-slate-400 text-sm\">There are no active surveys right now. Please check again later.</p>';\n          return;\n        }\n\n        surveyList.innerHTML = surveys.map((survey) => {\n          const done = completedIds.includes(survey.id);\n          const surveyId = encodeURIComponent(String(survey.id));\n          return `\n            <article class=\"bg-slate-900 border border-slate-800 p-6 rounded-2xl flex justify-between items-center gap-4\">\n              <div class=\"min-w-0\">\n                <span class=\"text-xs font-semibold text-sky-400 uppercase\">${escapeHTML(survey.category || \"General\")}</span>\n                <h3 class=\"font-bold text-base mt-1\">${escapeHTML(survey.title || \"AI survey\")}</h3>\n                <div class=\"text-emerald-400 font-bold text-sm mt-2\">Up to ${formatUGX(survey.reward_ugx)}</div>\n                <p class=\"text-slate-500 text-xs mt-1\">Reward subject to valid completion and review.</p>\n              </div>\n              ${done\n                ? '<span class=\"shrink-0 bg-slate-800 text-slate-400 text-xs font-semibold px-4 py-2 rounded-lg\">Submitted ✓</span>'\n                : '<a href=\"/survey.html?id=' + surveyId + '\" class=\"shrink-0 bg-sky-500 hover:bg-sky-400 text-slate-950 font-bold text-sm px-5 py-2.5 rounded-lg transition\">Start</a>'\n              }\n            </article>\n          `;\n        }).join(\"\");\n      } catch (error) {\n        showError(error.message || \"Something went wrong while loading your dashboard.\");\n        surveyList.innerHTML = \"\";\n      }\n    }\n\n    loadDashboard();\n  </script>\n</body>\n</html>\n","survey.html":"<!DOCTYPE html>\n<html lang=\"en\" class=\"dark\">\n<head>\n  <meta charset=\"UTF-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n  <meta name=\"theme-color\" content=\"#020617\" />\n  <title>AI Training Survey — TrainAI Uganda</title>\n  <script src=\"https://cdn.tailwindcss.com\"></script>\n</head>\n<body class=\"min-h-screen bg-slate-950 text-slate-100\">\n  <nav class=\"border-b border-slate-800 bg-slate-900\">\n    <div class=\"mx-auto flex max-w-4xl items-center justify-between px-5 py-4\">\n      <a href=\"/dashboard.html\" class=\"text-sm text-sky-400 hover:underline\">← Back to Dashboard</a>\n      <span class=\"font-bold text-sky-400\">TrainAI<span class=\"text-white\">.ug</span></span>\n    </div>\n  </nav>\n\n  <main class=\"mx-auto max-w-3xl px-4 py-8 sm:px-6\">\n    <div class=\"mb-6 flex flex-wrap items-center justify-between gap-3\">\n      <span id=\"categoryBadge\" class=\"rounded-full bg-sky-500/10 px-3 py-1 text-xs font-bold uppercase text-sky-300\">AI TRAINING</span>\n      <span id=\"rewardBadge\" class=\"rounded-full bg-emerald-500/10 px-3 py-1 text-xs font-bold text-emerald-300\">Potential reward: — UGX</span>\n    </div>\n\n    <section class=\"rounded-2xl border border-slate-800 bg-slate-900 p-5 shadow-xl sm:p-8\">\n      <h1 id=\"surveyTitle\" class=\"text-2xl font-bold\">Loading survey…</h1>\n      <p id=\"surveyDescription\" class=\"mt-2 text-sm leading-6 text-slate-400\">Please wait while we load the task.</p>\n\n      <div class=\"mt-5 rounded-xl border border-amber-500/20 bg-amber-500/5 p-4 text-xs leading-5 text-amber-200\">\n        Your answers are submitted for review. A displayed reward is not credited until the submission is checked and approved. Do not submit personal or payment details in your answers.\n      </div>\n\n      <form id=\"surveyForm\" class=\"mt-7 space-y-7\">\n        <p id=\"loadingMessage\" class=\"text-sm text-slate-400\">Loading questions…</p>\n        <div id=\"questionList\" class=\"space-y-7\"></div>\n        <p id=\"formMessage\" role=\"status\" class=\"hidden rounded-lg p-3 text-sm\"></p>\n        <button id=\"submitButton\" type=\"submit\" disabled class=\"w-full rounded-xl bg-sky-500 px-5 py-4 font-bold text-slate-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50\">\n          Submit answers for review\n        </button>\n      </form>\n    </section>\n  </main>\n\n  <script>\n    const params = new URLSearchParams(window.location.search);\n    const surveyId = params.get(\"id\") || \"onboarding\";\n    const form = document.getElementById(\"surveyForm\");\n    const questionList = document.getElementById(\"questionList\");\n    const submitButton = document.getElementById(\"submitButton\");\n    const formMessage = document.getElementById(\"formMessage\");\n    let currentQuestions = [];\n\n    function showMessage(message, isError = true) {\n      formMessage.textContent = message;\n      formMessage.className = \"rounded-lg p-3 text-sm \" + (isError\n        ? \"border border-rose-500/30 bg-rose-500/10 text-rose-300\"\n        : \"border border-emerald-500/30 bg-emerald-500/10 text-emerald-300\");\n    }\n\n    function addChoice(container, questionIndex, choice, answerText) {\n      const label = document.createElement(\"label\");\n      label.className = \"flex cursor-pointer gap-3 rounded-xl border border-slate-700 bg-slate-950 p-4 transition hover:border-sky-400\";\n      const radio = document.createElement(\"input\");\n      radio.type = \"radio\";\n      radio.name = \"question_\" + questionIndex;\n      radio.value = choice;\n      radio.required = true;\n      radio.className = \"mt-1 accent-sky-400\";\n      const text = document.createElement(\"span\");\n      text.className = \"text-sm leading-6 text-slate-300\";\n      text.textContent = answerText;\n      label.append(radio, text);\n      container.append(label);\n    }\n\n    async function loadSurvey() {\n      try {\n        const response = await fetch(\"/api/user\", { credentials: \"same-origin\" });\n        const data = await response.json();\n        if (response.status === 401) {\n          window.location.href = \"/register.html\";\n          return;\n        }\n        if (!response.ok || !data.success) throw new Error(data.error || \"Could not load your account.\");\n        const survey = (data.surveys || []).find(item => item.id === surveyId);\n        if (!survey) throw new Error(\"This survey is unavailable or has already been removed.\");\n\n        document.getElementById(\"surveyTitle\").textContent = survey.title;\n        document.getElementById(\"surveyDescription\").textContent = survey.description || \"Compare the two AI responses and choose the one that best answers the prompt.\";\n        document.getElementById(\"categoryBadge\").textContent = survey.category || \"AI TRAINING\";\n        document.getElementById(\"rewardBadge\").textContent = \"Potential reward: \" + Number(survey.reward_ugx).toLocaleString() + \" UGX\";\n\n        if ((data.completedIds || []).includes(surveyId)) {\n          throw new Error(\"You have already submitted this survey.\");\n        }\n\n        currentQuestions = JSON.parse(survey.questions_json || \"[]\");\n        if (!Array.isArray(currentQuestions) || currentQuestions.length === 0) {\n          throw new Error(\"This survey has no questions yet. Please check back later.\");\n        }\n\n        questionList.replaceChildren();\n        currentQuestions.forEach((item, index) => {\n          const section = document.createElement(\"section\");\n          section.className = \"border-t border-slate-800 pt-6\";\n          const heading = document.createElement(\"h2\");\n          heading.className = \"mb-4 font-semibold leading-6\";\n          heading.textContent = (index + 1) + \". \" + item.q;\n          const choices = document.createElement(\"div\");\n          choices.className = \"grid gap-3 md:grid-cols-2\";\n          addChoice(choices, index, \"A\", item.a);\n          addChoice(choices, index, \"B\", item.b);\n          section.append(heading, choices);\n          questionList.append(section);\n        });\n        document.getElementById(\"loadingMessage\").remove();\n        submitButton.disabled = false;\n      } catch (error) {\n        document.getElementById(\"loadingMessage\").textContent = error.message;\n        submitButton.classList.add(\"hidden\");\n      }\n    }\n\n    form.addEventListener(\"submit\", async event => {\n      event.preventDefault();\n      const answers = [];\n      for (let index = 0; index < currentQuestions.length; index++) {\n        const selected = form.querySelector('input[name=\"question_' + index + '\"]:checked');\n        if (!selected) {\n          showMessage(\"Please answer every question before submitting.\");\n          return;\n        }\n        answers.push({ question: index, choice: selected.value });\n      }\n\n      submitButton.disabled = true;\n      submitButton.textContent = \"Submitting for review…\";\n      formMessage.classList.add(\"hidden\");\n\n      try {\n        const response = await fetch(\"/api/submit\", {\n          method: \"POST\",\n          credentials: \"same-origin\",\n          headers: { \"Content-Type\": \"application/json\" },\n          body: JSON.stringify({ surveyId, answers })\n        });\n        const result = await response.json();\n        if (!response.ok || !result.success) throw new Error(result.error || \"Submission failed.\");\n        showMessage(result.message || \"Your answers have been submitted for review.\", false);\n        submitButton.textContent = \"Submitted\";\n        const back = document.createElement(\"a\");\n        back.href = \"/dashboard.html\";\n        back.textContent = \"Return to dashboard\";\n        back.className = \"mt-4 inline-block font-semibold text-sky-400 hover:underline\";\n        form.append(back);\n      } catch (error) {\n        showMessage(error.message);\n        submitButton.disabled = false;\n        submitButton.textContent = \"Submit answers for review\";\n      }\n    });\n\n    loadSurvey();\n  </script>\n</body>\n</html>\n","wallet.html":"<!DOCTYPE html>\n<html lang=\"en\" class=\"dark\">\n<head>\n  <meta charset=\"UTF-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n  <meta name=\"theme-color\" content=\"#020617\" />\n  <title>Wallet & Withdrawals — TrainAI Uganda</title>\n  <script src=\"https://cdn.tailwindcss.com\"></script>\n</head>\n<body class=\"bg-slate-950 text-slate-100 min-h-screen\">\n  <nav class=\"border-b border-slate-800 bg-slate-900\">\n    <div class=\"max-w-4xl mx-auto px-6 py-4 flex justify-between items-center gap-4\">\n      <a href=\"/dashboard.html\" class=\"text-sm text-sky-400 hover:underline\">← Back to Dashboard</a>\n      <span class=\"font-bold\">Trainer Wallet</span>\n    </div>\n  </nav>\n\n  <main class=\"max-w-4xl mx-auto px-6 py-10 grid md:grid-cols-2 gap-8\">\n    <section class=\"bg-slate-900 border border-slate-800 p-6 rounded-2xl\">\n      <h1 class=\"text-lg font-bold mb-1\">Request Mobile Money Withdrawal</h1>\n      <p class=\"text-xs text-slate-400 mb-6\">Minimum request: 10,000 UGX. A request is not a guaranteed or instant payout.</p>\n\n      <div class=\"bg-slate-950 p-4 rounded-xl mb-6 border border-slate-800\">\n        <div class=\"text-xs text-slate-400\">Available Balance</div>\n        <div id=\"walletBalance\" class=\"text-2xl font-extrabold text-emerald-400 mt-1\">Loading...</div>\n      </div>\n\n      <form id=\"withdrawForm\" class=\"space-y-4\">\n        <div>\n          <label for=\"network\" class=\"block text-xs text-slate-400 mb-1\">Mobile Money Network</label>\n          <select id=\"network\" required class=\"w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 text-sm\">\n            <option value=\"MTN\">MTN Mobile Money</option>\n            <option value=\"AIRTEL\">Airtel Money</option>\n          </select>\n        </div>\n        <div>\n          <label for=\"payoutPhone\" class=\"block text-xs text-slate-400 mb-1\">Phone Number</label>\n          <input type=\"tel\" id=\"payoutPhone\" required autocomplete=\"tel\" inputmode=\"tel\" maxlength=\"20\" placeholder=\"0770000000\" class=\"w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 text-sm\" />\n        </div>\n        <div>\n          <label for=\"amount\" class=\"block text-xs text-slate-400 mb-1\">Amount (UGX)</label>\n          <input type=\"number\" id=\"amount\" min=\"10000\" step=\"1\" required placeholder=\"10000\" class=\"w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 text-sm\" />\n        </div>\n        <p id=\"formMessage\" role=\"alert\" aria-live=\"polite\" class=\"text-sm hidden\"></p>\n        <button id=\"withdrawButton\" type=\"submit\" class=\"w-full bg-emerald-500 hover:bg-emerald-400 disabled:opacity-60 disabled:cursor-not-allowed text-slate-950 font-bold py-3 rounded-lg transition\">\n          Submit Withdrawal Request\n        </button>\n      </form>\n      <p class=\"text-xs text-slate-500 leading-relaxed mt-5\">Withdrawals will only be processed when the platform's payment system is configured, funded and operational. Never pay a fee to unlock a withdrawal.</p>\n    </section>\n\n    <section class=\"bg-slate-900 border border-slate-800 p-6 rounded-2xl\">\n      <h2 class=\"text-lg font-bold mb-4\">Earnings & Transaction History</h2>\n      <div id=\"ledgerList\" class=\"space-y-3 text-sm\" aria-live=\"polite\">\n        <p class=\"text-slate-400\">Loading transactions...</p>\n      </div>\n      <p id=\"historyError\" role=\"alert\" class=\"text-rose-400 text-xs mt-4 hidden\"></p>\n    </section>\n  </main>\n\n  <script>\n    const userId = localStorage.getItem(\"trainai_user_id\");\n    const balanceElement = document.getElementById(\"walletBalance\");\n    const ledgerList = document.getElementById(\"ledgerList\");\n    const form = document.getElementById(\"withdrawForm\");\n    const submitButton = document.getElementById(\"withdrawButton\");\n    const formMessage = document.getElementById(\"formMessage\");\n    const historyError = document.getElementById(\"historyError\");\n\n    if (!userId) {\n      window.location.href = \"/register.html\";\n    }\n\n    function formatUGX(value) {\n      const amount = Number(value);\n      return (Number.isFinite(amount) ? amount : 0).toLocaleString(\"en-UG\") + \" UGX\";\n    }\n\n    function escapeHTML(value) {\n      return String(value ?? \"\").replace(/[&<>\"']/g, (char) => ({\n        \"&\": \"&amp;\", \"<\": \"&lt;\", \">\": \"&gt;\", '\"': \"&quot;\", \"'\": \"&#39;\"\n      })[char]);\n    }\n\n    function showFormMessage(message, success) {\n      formMessage.textContent = message;\n      formMessage.className = \"text-sm \" + (success ? \"text-emerald-400\" : \"text-rose-400\");\n    }\n\n    async function loadWallet() {\n      try {\n        const res = await fetch(\"/api/user?userId=\" + encodeURIComponent(userId), {\n          headers: { \"Accept\": \"application/json\" }\n        });\n        const data = await res.json().catch(() => ({}));\n        if (res.status === 401 || res.status === 403 || !data.success) {\n          localStorage.removeItem(\"trainai_user_id\");\n          window.location.href = \"/register.html\";\n          return;\n        }\n        if (!res.ok) throw new Error(data.error || \"Unable to load wallet.\");\n\n        const user = data.user || {};\n        balanceElement.textContent = formatUGX(user.available_balance_ugx);\n        document.getElementById(\"payoutPhone\").value = user.phone_number || \"\";\n\n        const ledger = Array.isArray(data.ledger) ? data.ledger : [];\n        if (!ledger.length) {\n          ledgerList.innerHTML = '<p class=\"text-slate-400\">No transactions yet.</p>';\n          return;\n        }\n\n        ledgerList.innerHTML = ledger.map((item) => {\n          const type = item.transaction_type || item.type || \"transaction\";\n          const status = item.transaction_status || item.status || \"pending\";\n          const amount = item.amount_ugx;\n          return `\n            <div class=\"bg-slate-950 border border-slate-800 p-3 rounded-xl flex justify-between items-center gap-3\">\n              <div class=\"min-w-0\">\n                <div class=\"font-semibold text-xs\">${escapeHTML(String(type).replace(/_/g, \" \"))}</div>\n                <div class=\"text-xs text-slate-500\">${escapeHTML(status)}</div>\n              </div>\n              <div class=\"font-bold text-emerald-400 whitespace-nowrap\">${formatUGX(amount)}</div>\n            </div>\n          `;\n        }).join(\"\");\n      } catch (error) {\n        balanceElement.textContent = \"Unavailable\";\n        ledgerList.innerHTML = \"\";\n        historyError.textContent = error.message || \"Could not load transaction history.\";\n        historyError.classList.remove(\"hidden\");\n      }\n    }\n\n    form.addEventListener(\"submit\", async (event) => {\n      event.preventDefault();\n      formMessage.className = \"text-sm hidden\";\n\n      const amount = Number(document.getElementById(\"amount\").value);\n      const phone = document.getElementById(\"payoutPhone\").value.trim();\n      const network = document.getElementById(\"network\").value;\n\n      if (!Number.isSafeInteger(amount) || amount < 10000) {\n        showFormMessage(\"The minimum withdrawal request is 10,000 UGX.\", false);\n        return;\n      }\n      if (!phone) {\n        showFormMessage(\"Enter the mobile money phone number.\", false);\n        return;\n      }\n\n      submitButton.disabled = true;\n      submitButton.textContent = \"Sending request...\";\n\n      try {\n        const res = await fetch(\"/api/withdraw\", {\n          method: \"POST\",\n          headers: { \"Content-Type\": \"application/json\" },\n          body: JSON.stringify({ userId, network, phone, amount })\n        });\n        const data = await res.json().catch(() => ({}));\n        if (!res.ok || !data.success) {\n          throw new Error(data.error || \"Withdrawal request could not be submitted.\");\n        }\n        showFormMessage(data.message || \"Your withdrawal request was received.\", true);\n        document.getElementById(\"amount\").value = \"\";\n        await loadWallet();\n      } catch (error) {\n        showFormMessage(error.message || \"Something went wrong. Please try again.\", false);\n      } finally {\n        submitButton.disabled = false;\n        submitButton.textContent = \"Submit Withdrawal Request\";\n      }\n    });\n\n    if (userId) loadWallet();\n  </script>\n</body>\n</html>\n","admin.html":"<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"UTF-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n  <meta name=\"theme-color\" content=\"#0b1220\" />\n  <title>Admin Review — TrainAI Uganda</title>\n  <script src=\"https://cdn.tailwindcss.com\"></script>\n</head>\n<body class=\"min-h-screen bg-slate-950 text-slate-100\">\n  <header class=\"border-b border-slate-800 bg-slate-900\">\n    <div class=\"mx-auto flex max-w-5xl items-center justify-between px-5 py-4\">\n      <a href=\"/\" class=\"font-bold text-sky-400\">TrainAI<span class=\"text-white\">.ug</span></a>\n      <nav class=\"flex items-center gap-4 text-xs font-semibold\"><a href=\"/admin.html\" class=\"text-slate-300 hover:text-sky-300\">Survey review</a><a href=\"/admin-withdrawals.html\" class=\"text-sky-300 hover:text-white\">Withdrawals</a></nav>\n    </div>\n  </header>\n  <main class=\"mx-auto max-w-5xl px-4 py-8 sm:px-6\">\n    <section class=\"mb-7 rounded-2xl border border-slate-800 bg-slate-900 p-5 sm:p-6\">\n      <h1 class=\"text-2xl font-bold\">Submission review</h1>\n      <p class=\"mt-2 text-sm leading-6 text-slate-400\">Enter the administrator key configured privately in Cloudflare. This page does not save the key in your browser.</p>\n      <form id=\"authForm\" class=\"mt-5 flex flex-col gap-3 sm:flex-row\">\n        <input id=\"adminKey\" type=\"password\" autocomplete=\"off\" required placeholder=\"Admin API key\" class=\"min-w-0 flex-1 rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 text-sm outline-none focus:border-sky-400\" />\n        <button class=\"rounded-xl bg-sky-500 px-5 py-3 text-sm font-bold text-slate-950 hover:bg-sky-400\" type=\"submit\">Load submissions</button>\n      </form>\n      <p id=\"status\" role=\"status\" class=\"mt-3 text-sm text-slate-400\">Admin access is required.</p>\n    </section>\n    <div class=\"mb-4 flex items-center justify-between\">\n      <h2 class=\"text-lg font-bold\">Pending submissions</h2>\n      <button id=\"refreshButton\" type=\"button\" class=\"hidden rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-300 hover:border-sky-400\">Refresh</button>\n    </div>\n    <section id=\"submissionList\" class=\"space-y-5\"></section>\n    <p class=\"mt-8 text-xs leading-5 text-slate-500\">Approve only after checking the submitted answers. Approval credits the survey reward once. Rejection does not credit a reward. The third approved task automatically unlocks the 5,000 UGX welcome bonus.</p>\n  </main>\n\n  <script>\n    let adminKey = \"\";\n    const list = document.getElementById(\"submissionList\");\n    const statusLine = document.getElementById(\"status\");\n    const refreshButton = document.getElementById(\"refreshButton\");\n\n    function node(tag, className, text) {\n      const element = document.createElement(tag);\n      if (className) element.className = className;\n      if (text !== undefined) element.textContent = text;\n      return element;\n    }\n\n    function setStatus(message, error = false) {\n      statusLine.textContent = message;\n      statusLine.className = \"mt-3 text-sm \" + (error ? \"text-rose-300\" : \"text-slate-400\");\n    }\n\n    async function loadSubmissions() {\n      if (!adminKey) return;\n      setStatus(\"Loading pending submissions…\");\n      refreshButton.disabled = true;\n      try {\n        const response = await fetch(\"/api/admin/review\", {\n          headers: { \"Authorization\": \"Bearer \" + adminKey },\n          cache: \"no-store\"\n        });\n        const data = await response.json();\n        if (!response.ok || !data.success) throw new Error(data.error || \"Could not load submissions.\");\n        list.replaceChildren();\n        const submissions = data.submissions || [];\n        if (!submissions.length) {\n          list.append(node(\"div\", \"rounded-2xl border border-slate-800 bg-slate-900 p-6 text-sm text-slate-400\", \"There are no pending submissions.\"));\n        }\n        submissions.forEach(item => renderSubmission(item));\n        setStatus(submissions.length + \" pending submission(s) loaded.\");\n        refreshButton.classList.remove(\"hidden\");\n      } catch (error) {\n        setStatus(error.message, true);\n        if (responseUnauthorized(error)) {\n          adminKey = \"\";\n          document.getElementById(\"adminKey\").value = \"\";\n        }\n      } finally {\n        refreshButton.disabled = false;\n      }\n    }\n\n    function responseUnauthorized(error) {\n      return /key is missing or incorrect/i.test(error.message);\n    }\n\n    function renderSubmission(item) {\n      const card = node(\"article\", \"rounded-2xl border border-slate-800 bg-slate-900 p-5 sm:p-6\");\n      const top = node(\"div\", \"flex flex-wrap items-start justify-between gap-3\");\n      const details = node(\"div\", \"min-w-0\");\n      details.append(\n        node(\"h3\", \"text-lg font-bold\", item.survey_title || \"Survey\"),\n        node(\"p\", \"mt-1 text-sm text-slate-400\", (item.full_name || \"User\") + \" · \" + (item.email || \"No email\")),\n        node(\"p\", \"mt-1 text-xs text-slate-500\", \"Submitted: \" + (item.submitted_at || \"Unknown\"))\n      );\n      top.append(details, node(\"span\", \"rounded-full bg-emerald-500/10 px-3 py-1 text-sm font-semibold text-emerald-300\", Number(item.reward_ugx || 0).toLocaleString() + \" UGX potential reward\"));\n      card.append(top);\n\n      let questions = [];\n      let answers = [];\n      try { questions = JSON.parse(item.questions_json || \"[]\"); } catch {}\n      try { answers = JSON.parse(item.answers_json || \"[]\"); } catch {}\n      const answerBlock = node(\"div\", \"mt-5 space-y-4\");\n      questions.forEach((question, index) => {\n        const answer = answers.find(entry => entry.question === index);\n        const chosen = answer?.choice;\n        const chosenText = chosen === \"A\" ? question.a : chosen === \"B\" ? question.b : chosen === \"TIE\" ? \"Tie selected\" : \"No valid answer recorded\";\n        const section = node(\"div\", \"rounded-xl border border-slate-800 bg-slate-950 p-4\");\n        section.append(\n          node(\"p\", \"text-sm font-semibold text-slate-200\", (index + 1) + \". \" + (question.q || \"Question\")),\n          node(\"p\", \"mt-2 text-sm leading-6 text-sky-200\", \"Selected \" + (chosen || \"—\") + \": \" + chosenText)\n        );\n        answerBlock.append(section);\n      });\n      card.append(answerBlock);\n\n      const actions = node(\"div\", \"mt-5 flex flex-wrap gap-3\");\n      const approve = node(\"button\", \"rounded-xl bg-emerald-500 px-5 py-3 text-sm font-bold text-slate-950 hover:bg-emerald-400 disabled:opacity-50\", \"Approve and credit reward\");\n      const reject = node(\"button\", \"rounded-xl border border-rose-500/40 px-5 py-3 text-sm font-semibold text-rose-300 hover:bg-rose-500/10 disabled:opacity-50\", \"Reject\");\n      approve.type = reject.type = \"button\";\n      approve.addEventListener(\"click\", () => review(item.id, \"approve\", approve, reject));\n      reject.addEventListener(\"click\", () => review(item.id, \"reject\", approve, reject));\n      actions.append(approve, reject);\n      card.append(actions);\n      list.append(card);\n    }\n\n    async function review(responseId, decision, approveButton, rejectButton) {\n      const promptText = decision === \"approve\"\n        ? \"Approve this submission and credit its survey reward?\"\n        : \"Reject this submission? No reward will be credited.\";\n      if (!window.confirm(promptText)) return;\n      approveButton.disabled = rejectButton.disabled = true;\n      try {\n        const response = await fetch(\"/api/admin/review\", {\n          method: \"POST\",\n          headers: { \"Content-Type\": \"application/json\", \"Authorization\": \"Bearer \" + adminKey },\n          body: JSON.stringify({ responseId, decision })\n        });\n        const data = await response.json();\n        if (!response.ok || !data.success) throw new Error(data.error || \"Review failed.\");\n        setStatus(data.message || \"Review completed.\");\n        await loadSubmissions();\n      } catch (error) {\n        setStatus(error.message, true);\n        approveButton.disabled = rejectButton.disabled = false;\n      }\n    }\n\n    document.getElementById(\"authForm\").addEventListener(\"submit\", event => {\n      event.preventDefault();\n      adminKey = document.getElementById(\"adminKey\").value.trim();\n      loadSubmissions();\n    });\n    refreshButton.addEventListener(\"click\", loadSubmissions);\n  </script>\n</body>\n</html>\n","admin-withdrawals.html":"<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"UTF-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n  <meta name=\"theme-color\" content=\"#0b1220\" />\n  <title>Withdrawal Review — TrainAI Uganda</title>\n  <script src=\"https://cdn.tailwindcss.com\"></script>\n</head>\n<body class=\"min-h-screen bg-slate-950 text-slate-100\">\n  <header class=\"border-b border-slate-800 bg-slate-900\">\n    <div class=\"mx-auto flex max-w-5xl items-center justify-between px-5 py-4\">\n      <a href=\"/admin.html\" class=\"font-bold text-sky-400\">TrainAI<span class=\"text-white\">.ug</span></a>\n      <span class=\"text-xs font-semibold uppercase tracking-wider text-slate-400\">Withdrawal administration</span>\n    </div>\n  </header>\n\n  <main class=\"mx-auto max-w-5xl px-4 py-8 sm:px-6\">\n    <section class=\"mb-7 rounded-2xl border border-slate-800 bg-slate-900 p-5 sm:p-6\">\n      <h1 class=\"text-2xl font-bold\">Withdrawal requests</h1>\n      <p class=\"mt-2 text-sm leading-6 text-slate-400\">\n        Enter the private administrator key. This page does not save it in your browser.\n        Verify each transfer in your Mobile Money account before marking it paid.\n      </p>\n      <form id=\"authForm\" class=\"mt-5 flex flex-col gap-3 sm:flex-row\">\n        <input id=\"adminKey\" type=\"password\" autocomplete=\"off\" required placeholder=\"Admin API key\"\n          class=\"min-w-0 flex-1 rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 text-sm outline-none focus:border-sky-400\" />\n        <button class=\"rounded-xl bg-sky-500 px-5 py-3 text-sm font-bold text-slate-950 hover:bg-sky-400\" type=\"submit\">Load requests</button>\n      </form>\n      <p id=\"status\" role=\"status\" class=\"mt-3 text-sm text-slate-400\">Admin access is required.</p>\n    </section>\n\n    <div class=\"mb-4 flex items-center justify-between gap-3\">\n      <h2 class=\"text-lg font-bold\">Pending withdrawals</h2>\n      <button id=\"refreshButton\" type=\"button\" class=\"hidden rounded-lg border border-slate-700 px-3 py-2 text-sm text-slate-300 hover:border-sky-400\">Refresh</button>\n    </div>\n    <section id=\"withdrawalList\" class=\"space-y-4\"></section>\n    <p class=\"mt-8 rounded-xl border border-amber-500/20 bg-amber-500/5 p-4 text-xs leading-5 text-amber-200\">\n      Important: marking a request as paid only updates your app records. It does not send Mobile Money.\n      Send the payment manually through the correct MTN or Airtel channel, confirm success, then mark it paid.\n      Rejecting a request automatically refunds the amount to the user's available wallet balance.\n    </p>\n  </main>\n\n  <script>\n    let adminKey = \"\";\n    const list = document.getElementById(\"withdrawalList\");\n    const statusLine = document.getElementById(\"status\");\n    const refreshButton = document.getElementById(\"refreshButton\");\n\n    function node(tag, className, text) {\n      const element = document.createElement(tag);\n      if (className) element.className = className;\n      if (text !== undefined) element.textContent = text;\n      return element;\n    }\n\n    function setStatus(message, error = false) {\n      statusLine.textContent = message;\n      statusLine.className = \"mt-3 text-sm \" + (error ? \"text-rose-300\" : \"text-slate-400\");\n    }\n\n    async function loadWithdrawals() {\n      if (!adminKey) return;\n      setStatus(\"Loading pending withdrawals…\");\n      refreshButton.disabled = true;\n      try {\n        const response = await fetch(\"/api/admin/withdrawals\", {\n          headers: { \"Authorization\": \"Bearer \" + adminKey },\n          cache: \"no-store\"\n        });\n        const data = await response.json();\n        if (!response.ok || !data.success) throw new Error(data.error || \"Could not load withdrawals.\");\n        list.replaceChildren();\n        const withdrawals = data.withdrawals || [];\n        if (!withdrawals.length) {\n          list.append(node(\"div\", \"rounded-2xl border border-slate-800 bg-slate-900 p-6 text-sm text-slate-400\", \"There are no pending withdrawal requests.\"));\n        }\n        withdrawals.forEach(renderWithdrawal);\n        setStatus(withdrawals.length + \" pending withdrawal(s) loaded.\");\n        refreshButton.classList.remove(\"hidden\");\n      } catch (error) {\n        setStatus(error.message, true);\n        if (/key is missing or incorrect/i.test(error.message)) {\n          adminKey = \"\";\n          document.getElementById(\"adminKey\").value = \"\";\n        }\n      } finally {\n        refreshButton.disabled = false;\n      }\n    }\n\n    function renderWithdrawal(item) {\n      const card = node(\"article\", \"rounded-2xl border border-slate-800 bg-slate-900 p-5 sm:p-6\");\n      const top = node(\"div\", \"flex flex-wrap items-start justify-between gap-3\");\n      const info = node(\"div\", \"min-w-0\");\n      info.append(\n        node(\"h3\", \"text-lg font-bold\", (item.full_name || \"User\") + \" · \" + (item.email || \"No email\")),\n        node(\"p\", \"mt-1 text-sm text-slate-400\", \"Requested: \" + (item.created_at || \"Unknown\")),\n        node(\"p\", \"mt-1 text-xs text-slate-500 break-all\", \"Request ID: \" + item.id)\n      );\n      top.append(\n        info,\n        node(\"span\", \"rounded-full bg-amber-500/10 px-3 py-1 text-sm font-bold text-amber-300\",\n          Number(item.amount_ugx || 0).toLocaleString() + \" UGX\")\n      );\n      card.append(top);\n\n      const destination = node(\"div\", \"mt-4 rounded-xl border border-slate-800 bg-slate-950 p-4\");\n      destination.append(\n        node(\"p\", \"text-xs uppercase tracking-wider text-slate-500\", \"Payment destination\"),\n        node(\"p\", \"mt-1 text-base font-bold\", item.mobile_money_network + \" Money\"),\n        node(\"p\", \"mt-1 text-lg font-semibold text-sky-200\", item.mobile_money_number)\n      );\n      card.append(destination);\n\n      const actions = node(\"div\", \"mt-5 flex flex-wrap gap-3\");\n      const paid = node(\"button\", \"rounded-xl bg-emerald-500 px-5 py-3 text-sm font-bold text-slate-950 hover:bg-emerald-400 disabled:opacity-50\", \"Mark paid\");\n      const reject = node(\"button\", \"rounded-xl border border-rose-500/40 px-5 py-3 text-sm font-semibold text-rose-300 hover:bg-rose-500/10 disabled:opacity-50\", \"Reject and refund\");\n      paid.type = reject.type = \"button\";\n      paid.addEventListener(\"click\", () => processWithdrawal(item, \"paid\", paid, reject));\n      reject.addEventListener(\"click\", () => processWithdrawal(item, \"reject\", paid, reject));\n      actions.append(paid, reject);\n      card.append(actions);\n      list.append(card);\n    }\n\n    async function processWithdrawal(item, decision, paidButton, rejectButton) {\n      const message = decision === \"paid\"\n        ? \"Only continue if you have already sent and confirmed \" + Number(item.amount_ugx).toLocaleString() + \" UGX to \" + item.mobile_money_network + \" number \" + item.mobile_money_number + \". Mark this request as paid?\"\n        : \"Reject this withdrawal? \" + Number(item.amount_ugx).toLocaleString() + \" UGX will be refunded to the user's available wallet balance.\";\n      if (!window.confirm(message)) return;\n\n      paidButton.disabled = rejectButton.disabled = true;\n      try {\n        const response = await fetch(\"/api/admin/withdrawals\", {\n          method: \"POST\",\n          headers: {\n            \"Content-Type\": \"application/json\",\n            \"Authorization\": \"Bearer \" + adminKey\n          },\n          body: JSON.stringify({ withdrawalId: item.id, decision })\n        });\n        const data = await response.json();\n        if (!response.ok || !data.success) throw new Error(data.error || \"Could not process withdrawal.\");\n        setStatus(data.message || \"Withdrawal processed.\");\n        await loadWithdrawals();\n      } catch (error) {\n        setStatus(error.message, true);\n        paidButton.disabled = rejectButton.disabled = false;\n      }\n    }\n\n    document.getElementById(\"authForm\").addEventListener(\"submit\", event => {\n      event.preventDefault();\n      adminKey = document.getElementById(\"adminKey\").value.trim();\n      loadWithdrawals();\n    });\n    refreshButton.addEventListener(\"click\", loadWithdrawals);\n  </script>\n</body>\n</html>\n"};
const APP_SHELL = "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\n<meta name=\"theme-color\" content=\"#0E1117\">\n<meta name=\"description\" content=\"TrainAI Uganda — review AI responses, complete language tasks and track approved rewards in UGX.\">\n<title>TrainAI.ug — Contributor Workspace</title><link rel=\"preconnect\" href=\"https://fonts.googleapis.com\"><link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin><link href=\"https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&family=Manrope:wght@400;500;600;700;800&display=swap\" rel=\"stylesheet\">\n<style>\n:root{color-scheme:dark;--bg:#131314;--surface:#1e1f20;--surface2:#282a2c;--line:#333537;--muted:#a1a1aa;--text:#e3e3e3;--blue:#a8c7fa;--green:#81c995;--amber:#fdd663;--red:#f28b82;--grad:linear-gradient(135deg,#4285f4,#9b72cb,#d96570)}\n*{box-sizing:border-box}html{background:var(--bg);scroll-behavior:smooth}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,\"Segoe UI\",sans-serif}a{color:inherit;text-decoration:none}button,input,textarea,select{font:inherit}button,a,input,textarea,select{outline-offset:3px}button:focus-visible,a:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline:2px solid var(--blue)}button{cursor:pointer}.hidden{display:none!important}.muted{color:var(--muted)}.small{font-size:12px}.tiny{font-size:10px}.wrap{max-width:1200px;margin:auto;padding:28px 32px}.shell{min-height:100vh}.sidebar{position:fixed;inset:0 auto 0 0;width:248px;background:#131314;border-right:1px solid var(--line);padding:24px 16px;display:flex;flex-direction:column;z-index:30}.brand{font-size:22px;font-weight:800;letter-spacing:-.7px;padding:0 12px 30px}.brand b{color:var(--blue)}.nav-label{padding:0 12px 10px;color:#777;font-size:10px;letter-spacing:1.8px;font-weight:800;text-transform:uppercase}.nav-list{display:grid;gap:5px}.nav-link{display:flex;align-items:center;gap:13px;padding:11px 13px;border-radius:13px;color:#c2c5c9;font-size:13px;font-weight:600;transition:.18s}.nav-link:hover,.nav-link.active{background:var(--surface2);color:var(--blue)}.nav-icon{width:20px;text-align:center;font-size:17px}.sidebar-foot{margin-top:auto;border:1px solid var(--line);background:var(--surface);border-radius:17px;padding:15px}.ai-badge{display:inline-flex;align-items:center;gap:7px;border:1px solid #a8c7fa40;background:linear-gradient(110deg,#4285f420,#9b72cb20,#d9657020);color:var(--blue);border-radius:99px;padding:6px 11px;font-size:10px;font-weight:800;letter-spacing:.5px}.main{margin-left:248px;min-height:100vh}.topbar{height:70px;position:sticky;top:0;z-index:20;background:#131314ed;backdrop-filter:blur(18px);border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 32px}.top-brand{display:none;font-weight:800;color:var(--blue)}.balance-pill{display:inline-flex;align-items:center;gap:8px;background:var(--surface);border:1px solid var(--line);padding:8px 13px;border-radius:99px;font-size:12px;font-weight:700}.balance-pill strong{color:var(--green);font-variant-numeric:tabular-nums}.user-menu{display:flex;align-items:center;gap:12px}.avatar{width:32px;height:32px;border-radius:50%;background:#30343a;color:var(--blue);display:grid;place-items:center;font-size:12px;font-weight:800}.mobile-nav{display:none}.page-head{display:flex;align-items:flex-end;justify-content:space-between;gap:18px;margin:5px 0 26px}.eyebrow{font-size:10px;font-weight:800;letter-spacing:1.7px;text-transform:uppercase;color:var(--blue)}h1{font-size:31px;line-height:1.15;letter-spacing:-1.1px;margin:8px 0 8px}h2{font-size:18px;letter-spacing:-.3px;margin:0 0 14px}h3{font-size:15px;margin:0 0 7px}.lead{color:var(--muted);max-width:690px;font-size:14px}.surface{background:var(--surface);border:1px solid var(--line);border-radius:22px}.surface-pad{padding:22px}.grid{display:grid;gap:16px}.grid.two{grid-template-columns:1.2fr .8fr}.grid.three{grid-template-columns:repeat(3,minmax(0,1fr))}.metric{padding:22px}.metric-label{color:var(--muted);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1px}.metric-value{font-size:29px;font-weight:800;letter-spacing:-1px;margin:8px 0 4px;font-variant-numeric:tabular-nums}.green{color:var(--green)}.amber{color:var(--amber)}.blue{color:var(--blue)}.muted-line{border-top:1px solid var(--line);margin:18px 0}.btn{border:0;border-radius:999px;padding:11px 17px;font-weight:750;font-size:12px;display:inline-flex;align-items:center;justify-content:center;gap:8px;transition:.18s}.btn-primary{background:var(--blue);color:#111820}.btn-primary:hover{background:#c5d8fa;transform:translateY(-1px)}.btn-secondary{background:var(--surface2);border:1px solid var(--line);color:var(--text)}.btn-secondary:hover{border-color:#69717a}.btn-quiet{background:transparent;color:var(--blue);padding:8px 10px}.btn:disabled{opacity:.42;cursor:not-allowed;transform:none}.progress{height:8px;border-radius:20px;background:#3b3d40;overflow:hidden}.progress>span{display:block;height:100%;background:var(--green);border-radius:20px;transition:width .35s}.steps{display:grid;grid-template-columns:repeat(3,1fr);gap:13px}.step{background:var(--surface);border:1px solid var(--line);border-radius:19px;padding:19px}.step-num{width:28px;height:28px;border-radius:50%;display:grid;place-items:center;background:#a8c7fa1a;color:var(--blue);font-weight:800;font-size:12px;margin-bottom:13px}.hero{padding:42px;border-radius:28px;border:1px solid #a8c7fa30;background:radial-gradient(ellipse at 90% 0%,#4285f426,transparent 44%),radial-gradient(ellipse at 10% 100%,#9b72cb18,transparent 45%),var(--surface)}.hero h1{font-size:clamp(34px,5vw,54px);max-width:750px;line-height:1.08;margin:20px 0 14px}.gradient-text{background:var(--grad);background-clip:text;color:transparent}.hero .lead{font-size:16px;line-height:1.7}.trust-row{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-top:18px}.trust{border:1px solid var(--line);border-radius:16px;padding:15px;background:#1a1b1c}.trust strong{display:block;font-size:15px;margin-bottom:3px}.trust span{font-size:11px;color:var(--muted)}.faq details{border-bottom:1px solid var(--line);padding:15px 0}.faq summary{cursor:pointer;font-weight:700;font-size:13px;list-style:none}.faq summary::-webkit-details-marker{display:none}.faq details p{font-size:12px;color:var(--muted);line-height:1.7;margin:10px 0 0}.tag{display:inline-flex;align-items:center;border-radius:99px;padding:5px 9px;font-size:10px;font-weight:750;background:#282a2c;color:#c9cdd2;border:1px solid #3a3d40}.tag.green{background:#81c99515;color:var(--green);border-color:#81c99530}.tag.amber{background:#fdd66315;color:var(--amber);border-color:#fdd66330}.tag.blue{background:#a8c7fa15;color:var(--blue);border-color:#a8c7fa30}.filters{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0}.filter{border:1px solid var(--line);background:var(--surface);color:var(--muted);border-radius:99px;padding:8px 13px;font-size:11px;font-weight:700}.filter.active{color:var(--blue);border-color:#a8c7fa55;background:#a8c7fa12}.task-card{padding:19px}.task-meta{display:flex;flex-wrap:wrap;gap:7px;margin:10px 0 15px}.response{background:#18191a;border:1px solid #3b3e41;border-radius:17px;padding:17px;margin-top:12px}.response p{font-size:13px;color:#c9cdd1;white-space:pre-wrap}.choice-row{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-top:10px}.choice{background:var(--surface2);border:1px solid var(--line);color:#d5d9de;border-radius:12px;padding:10px 8px;font-size:11px;font-weight:700}.choice.selected{border-color:var(--blue);background:#a8c7fa17;color:var(--blue)}.field{display:grid;gap:7px;margin:13px 0}.field label{font-size:11px;color:#c3c7cb;font-weight:700}.field input,.field textarea,.field select{width:100%;border:1px solid var(--line);background:#18191a;border-radius:12px;color:var(--text);padding:12px 13px;font-size:13px}.field textarea{min-height:115px;resize:vertical}.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:0 13px}.table-wrap{overflow:auto}.ledger{width:100%;border-collapse:collapse;min-width:590px}.ledger th,.ledger td{text-align:left;border-bottom:1px solid var(--line);padding:13px 12px;font-size:11px}.ledger th{color:#92979d;font-size:10px;text-transform:uppercase;letter-spacing:.8px}.ledger td strong{font-size:12px}.empty{padding:35px 15px;text-align:center;color:var(--muted);font-size:13px}.toast{position:fixed;right:22px;bottom:22px;z-index:80;background:#242629;border:1px solid #a8c7fa55;border-radius:16px;padding:14px 17px;box-shadow:0 14px 50px #0008;font-size:12px;max-width:330px}.modal-backdrop{position:fixed;inset:0;background:#0009;z-index:70;display:grid;place-items:center;padding:18px}.modal{width:min(480px,100%);background:var(--surface);border:1px solid var(--line);border-radius:23px;padding:23px;max-height:90vh;overflow:auto}.skeleton{background:linear-gradient(90deg,#242628 25%,#303336 45%,#242628 65%);background-size:220% 100%;animation:shimmer 1.2s infinite;border-radius:12px}@keyframes shimmer{to{background-position:-220% 0}}.loading-line{height:16px;margin:10px 0}.chat-fab{position:fixed;right:22px;bottom:24px;z-index:50;border:1px solid #a8c7fa66;background:#25282c;color:var(--blue);border-radius:99px;padding:12px 17px;font-weight:800;font-size:12px;box-shadow:0 8px 35px #0008}.chat-drawer{position:fixed;right:20px;bottom:82px;width:min(370px,calc(100vw - 30px));max-height:72vh;overflow:auto;z-index:60;background:var(--surface);border:1px solid var(--line);border-radius:22px;padding:18px;box-shadow:0 18px 60px #0009}.quick-reply{display:block;width:100%;text-align:left;border:1px solid var(--line);background:#252729;color:#d8dce0;border-radius:12px;padding:10px;margin:7px 0;font-size:11px}.notice{padding:13px 15px;border:1px solid #fdd66340;background:#fdd6630b;color:#e9d58b;border-radius:14px;font-size:11px;line-height:1.6}.notice.success{border-color:#81c99540;background:#81c9950b;color:var(--green)}.auth-wrap{min-height:calc(100vh - 70px);display:grid;place-items:center;padding:25px}.auth-card{width:min(450px,100%);padding:26px}.brand-mark{height:42px;width:42px;border-radius:14px;background:var(--blue);color:#111820;display:grid;place-items:center;font-size:20px;font-weight:900}.right{margin-left:auto}.footer-note{color:#767b81;font-size:10px;line-height:1.6;margin-top:25px}\n@media(max-width:900px){.sidebar{width:218px}.main{margin-left:218px}.grid.two{grid-template-columns:1fr}.wrap{padding:25px 22px}.topbar{padding:0 22px}}\n@media(max-width:639px){body{padding-bottom:calc(72px + env(safe-area-inset-bottom))}.sidebar{display:none}.main{margin:0}.topbar{height:60px;padding:0 16px}.top-brand{display:block}.topbar .top-context{display:none}.wrap{padding:22px 16px}.page-head{align-items:flex-start;flex-direction:column;margin-bottom:20px}h1{font-size:27px}.hero{padding:25px 20px;border-radius:23px}.hero h1{font-size:35px}.steps{grid-template-columns:1fr}.trust-row{grid-template-columns:1fr}.grid.three{grid-template-columns:1fr 1fr}.metric{padding:17px}.metric-value{font-size:23px}.mobile-nav{position:fixed;display:grid;grid-template-columns:repeat(4,1fr);left:0;right:0;bottom:0;padding:8px 5px calc(8px + env(safe-area-inset-bottom));background:#171819f5;border-top:1px solid var(--line);backdrop-filter:blur(20px);z-index:40}.mobile-nav a{display:grid;justify-items:center;gap:3px;padding:6px 2px;border-radius:12px;color:#999da3;font-size:9px;font-weight:700}.mobile-nav a.active{color:var(--blue);background:#a8c7fa10}.mobile-nav i{font-style:normal;font-size:17px}.chat-fab{right:12px;bottom:calc(82px + env(safe-area-inset-bottom));padding:10px 13px}.chat-drawer{right:10px;bottom:calc(137px + env(safe-area-inset-bottom))}.toast{right:10px;left:10px;bottom:calc(80px + env(safe-area-inset-bottom));max-width:none}.choice-row{grid-template-columns:1fr}.form-grid{grid-template-columns:1fr}.auth-wrap{min-height:calc(100vh - 130px);padding:15px}.auth-card{padding:21px}}\n@media(prefers-reduced-motion:reduce){*{animation-duration:.01ms!important;transition-duration:.01ms!important;scroll-behavior:auto!important}}\n .sidebar,.main{transition:width .2s ease,margin-left .2s ease}.sidebar.collapsed{width:76px;padding-left:10px;padding-right:10px}.sidebar.collapsed .brand{font-size:0;text-align:center;padding-left:0;padding-right:0}.sidebar.collapsed .brand::after{content:'T';font-size:22px;color:var(--blue)}.sidebar.collapsed .nav-label,.sidebar.collapsed .sidebar-foot{display:none}.sidebar.collapsed .nav-link{justify-content:center;font-size:0;padding:12px 8px}.sidebar.collapsed .nav-icon{font-size:18px}.sidebar.collapsed .nav-link .tag{display:none}.main.expanded{margin-left:76px}@media(max-width:639px){.main.expanded{margin-left:0}}\n\n/* Mobile Money checkout — Gemini obsidian surfaces */\n.checkout-backdrop{position:fixed;inset:0;z-index:1000;background:rgba(0,0,0,.72);backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:22px}\n.checkout-sheet{width:min(100%,520px);max-height:min(92dvh,820px);overflow:auto;background:#1e1f20;border:1px solid #333537;border-radius:26px;padding:24px;box-shadow:0 24px 90px rgba(0,0,0,.55);color:#e3e3e3;overscroll-behavior:contain}\n.checkout-top{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;margin-bottom:18px}\n.checkout-kicker{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:#a8c7fa;font-weight:750}\n.checkout-title{font-size:22px;line-height:1.2;margin:4px 0 0;font-weight:750}\n.checkout-steps{display:flex;gap:6px;margin:0 0 20px}\n.checkout-steps span{height:4px;flex:1;border-radius:99px;background:#333537}\n.checkout-steps span.active{background:#a8c7fa}\n.checkout-balance{background:linear-gradient(145deg,#282a2c,#202123);border:1px solid #3b3e40;border-radius:18px;padding:16px;margin-bottom:18px}\n.checkout-balance-label{font-size:12px;color:#b8b8bd;display:flex;justify-content:space-between;align-items:center}\n.checkout-balance-value{font-size:26px;font-weight:780;letter-spacing:-.04em;margin-top:5px;color:#81c995}\n.checkout-eye{border:1px solid #45484a;background:#282a2c;color:#e3e3e3;border-radius:99px;padding:5px 10px;cursor:pointer}\n.checkout-field{margin:14px 0}\n.checkout-field label{display:block;font-size:12px;color:#c4c7c5;margin-bottom:7px;font-weight:650}\n.checkout-input{width:100%;background:#131314;border:1px solid #44474a;border-radius:13px;padding:13px 14px;color:#e3e3e3;font-size:16px;min-height:48px}\n.checkout-input:focus{outline:2px solid #a8c7fa;outline-offset:1px;border-color:#a8c7fa}\n.checkout-quick{display:flex;gap:8px;flex-wrap:wrap;margin-top:9px}\n.checkout-chip{border:1px solid #45484a;background:#282a2c;color:#dfe3e8;border-radius:999px;padding:8px 13px;font-size:12px;font-weight:700;cursor:pointer}\n.checkout-chip[aria-pressed=true]{border-color:#a8c7fa;color:#a8c7fa;background:#26313d}\n.checkout-chip:disabled{opacity:.35;cursor:not-allowed}\n.checkout-carrier{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:999px;font-size:11px;font-weight:800;border:1px solid}\n.checkout-carrier.mtn{color:#ffcc00;border-color:#a88c22;background:rgba(255,204,0,.08)}\n.checkout-carrier.airtel{color:#ff8585;border-color:#9d4040;background:rgba(230,0,0,.09)}\n.checkout-lock{font-size:10px;color:#81c995;border:1px solid rgba(129,201,149,.45);background:rgba(129,201,149,.08);border-radius:999px;padding:4px 8px;font-weight:750}\n.checkout-destination{border:1px solid #3b3e40;background:#242628;border-radius:16px;padding:14px}\n.checkout-destination-head{display:flex;justify-content:space-between;align-items:center;gap:8px}\n.checkout-destination-name{font-weight:750;margin-top:8px}\n.checkout-destination-number{color:#bfc3c8;font-size:13px}\n.checkout-breakdown{background:#131314;border:1px solid #333537;border-radius:16px;padding:14px;margin:16px 0}\n.checkout-breakdown-row{display:flex;justify-content:space-between;gap:12px;padding:5px 0;font-size:13px;color:#c5c8ca}\n.checkout-breakdown-row.total{border-top:1px solid #333537;margin-top:7px;padding-top:12px;font-weight:800;color:#81c995;font-size:15px}\n.checkout-notice{border:1px solid rgba(253,214,99,.28);background:rgba(253,214,99,.06);color:#e6d9a9;border-radius:13px;padding:11px 12px;font-size:11px;line-height:1.55;margin:14px 0}\n.checkout-error{color:#f28b82;font-size:12px;margin-top:8px;min-height:18px}\n.checkout-actions{display:flex;gap:10px;margin-top:18px}\n.checkout-actions>*{flex:1}\n.checkout-btn{border:1px solid transparent;border-radius:999px;min-height:48px;padding:12px 17px;font-weight:780;cursor:pointer}\n.checkout-btn.primary{background:#a8c7fa;color:#172333}\n.checkout-btn.secondary{background:#282a2c;color:#e3e3e3;border-color:#45484a}\n.checkout-btn:disabled{opacity:.45;cursor:not-allowed}\n.checkout-review{border:1px solid #3b3e40;background:#242628;border-radius:17px;padding:16px;margin:16px 0}\n.checkout-review-row{display:flex;justify-content:space-between;gap:16px;padding:10px 0;border-bottom:1px solid #333537;font-size:13px}\n.checkout-review-row:last-child{border:0}\n.checkout-review-row span:first-child{color:#aeb3b7}\n.checkout-review-row strong{text-align:right;overflow-wrap:anywhere}\n.checkout-review-amount{font-size:28px;font-weight:800;color:#81c995;margin:6px 0 12px}\n.checkout-success-mark{width:54px;height:54px;border-radius:50%;display:grid;place-items:center;background:rgba(129,201,149,.13);border:1px solid rgba(129,201,149,.4);color:#81c995;font-size:28px;margin-bottom:14px}\n.checkout-ref{background:#131314;border:1px dashed #4a4e50;border-radius:13px;padding:13px;font:700 12px ui-monospace,monospace;overflow-wrap:anywhere}\n.checkout-spin{display:inline-block;width:15px;height:15px;border:2px solid rgba(23,35,51,.3);border-top-color:#172333;border-radius:50%;animation:checkoutSpin .7s linear infinite;vertical-align:-3px;margin-right:7px}\n@keyframes checkoutSpin{to{transform:rotate(360deg)}}\n@media(max-width:639px){.checkout-backdrop{padding:0;align-items:flex-end}.checkout-sheet{width:100%;max-height:94dvh;border-radius:24px 24px 0 0;padding:21px 18px calc(20px + env(safe-area-inset-bottom));border-bottom:0}.checkout-title{font-size:20px}.checkout-actions{position:sticky;bottom:-1px;background:#1e1f20;padding:10px 0 2px}.checkout-balance-value{font-size:24px}}\n@media(prefers-reduced-motion:reduce){.checkout-spin{animation:none}}\n\n\n/* Uganda-first home experience */\n\n/* Requested typography: Gemini-style sans headings and Georgia body copy */\n.home-light-ui h1,.home-light-ui h2,.home-light-ui h3,.home-light-ui .home-brand{\n font-family:\"Google Sans\",\"Product Sans\",Arial,sans-serif;\n font-size:28px;\n font-weight:700;\n letter-spacing:-.55px;\n line-height:1.2;\n}\n.home-light-ui p,.home-light-ui .home-sub,.home-light-ui .home-task p,\n.home-light-ui .home-card p,.home-light-ui .home-reward p,\n.home-light-ui .home-trust .home-muted{\n font-family:Georgia,\"Times New Roman\",serif;\n font-size:22px;\n font-weight:400;\n line-height:1.55;\n}\n.home-light-ui .home-brand{font-size:28px}\n.home-light-ui .home-hero h1{font-size:28px}\n.home-light-ui .home-section h2{font-size:28px}\n.home-light-ui .home-task h3,.home-light-ui .home-reward h3{font-size:28px}\n@media(max-width:760px){\n .home-light-ui p,.home-light-ui .home-sub,.home-light-ui .home-task p,\n .home-light-ui .home-card p,.home-light-ui .home-reward p,\n .home-light-ui .home-trust .home-muted{font-size:22px}\n .home-light-ui h1,.home-light-ui h2,.home-light-ui h3{font-size:28px}\n}\n\nbody.home-light{background:#f5f7f5;color:#172332;color-scheme:light}\nbody.home-light .sidebar,body.home-light .topbar,body.home-light .mobile-nav,body.home-light .chat-fab{display:none!important}\nbody.home-light .main{margin:0;min-height:100vh;background:#f5f7f5}\nbody.home-light .wrap{max-width:1220px;padding:0 28px 56px}\n.home-light-ui{--ink:#172332;--sub:#586575;--paper:#f5f7f5;--card:#fff;--stroke:#e2e8e5;--accent:#087f78;--accent-soft:#e4f4f1;color:var(--ink);background:var(--paper);min-height:100vh}\n.home-light-ui a{color:inherit}\n.home-header{min-height:76px;display:flex;align-items:center;justify-content:space-between;gap:18px;border-bottom:1px solid var(--stroke);margin-bottom:28px}\n.home-brand{font-size:22px;font-weight:850;letter-spacing:-.8px;color:#172332!important}\n.home-brand b{color:var(--accent)}\n.home-nav{display:flex;align-items:center;gap:24px;color:#526070;font-size:13px;font-weight:650}\n.home-nav a:hover{color:var(--accent)}\n.home-head-actions{display:flex;align-items:center;gap:10px}\n.home-profile{width:38px;height:38px;border-radius:50%;display:grid;place-items:center;background:#e2eeeb;color:#075e59;font-weight:800;font-size:12px}\n.home-hero{background:linear-gradient(125deg,#e9f5f1,#fff 70%);border:1px solid #d8e9e3;border-radius:25px;padding:30px;margin-bottom:22px}\n.home-hero h1{font-size:clamp(28px,4vw,40px);line-height:1.13;letter-spacing:-1.2px;margin:8px 0 9px}\n.home-sub{color:var(--sub);font-size:14px;max-width:700px;line-height:1.65}\n.home-card{background:var(--card);border:1px solid var(--stroke);border-radius:20px;padding:21px;box-shadow:0 5px 20px rgba(24,48,44,.035)}\n.home-section{margin-top:26px}\n.home-section-head{display:flex;justify-content:space-between;align-items:end;gap:12px;margin-bottom:13px}\n.home-section h2{font-size:19px;color:var(--ink);margin:0 0 5px;letter-spacing:-.35px}\n.home-balance{display:grid;grid-template-columns:1.2fr .8fr;gap:16px}\n.home-balance-card{background:#123d3a;color:white;border:0;padding:25px}\n.home-balance-card .home-muted{color:#c6dfda}\n.home-balance-value{font-size:clamp(32px,5vw,44px);font-weight:850;letter-spacing:-1.6px;margin:7px 0}\n.home-btn{display:inline-flex;align-items:center;justify-content:center;min-height:44px;padding:11px 17px;border:0;border-radius:999px;background:var(--accent);color:white!important;font-size:12px;font-weight:800;cursor:pointer}\n.home-btn:hover{background:#066c66}\n.home-btn:disabled{opacity:.45;cursor:not-allowed}\n.home-btn.secondary{background:#e8f2ef;color:#145e59!important;border:1px solid #d5e7e1}\n.home-tag{display:inline-flex;align-items:center;border-radius:99px;padding:5px 9px;background:#e7f4f1;color:#08736c;font-size:10px;font-weight:800}\n.home-muted{color:var(--sub);font-size:12px;line-height:1.6}\n.home-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:13px}\n.home-task{border:1px solid var(--stroke);border-radius:17px;background:#fff;padding:17px;display:flex;flex-direction:column;min-height:190px}\n.home-task h3{font-size:15px;color:var(--ink);margin:9px 0 5px}\n.home-task p{font-size:12px;color:var(--sub);line-height:1.55;margin:0 0 14px}\n.home-task-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:auto}\n.home-reward{border:1px solid var(--stroke);border-radius:17px;padding:18px;background:#fff}\n.home-reward-cost{font-size:24px;font-weight:850;color:#087f78;margin:8px 0}\n.home-progress{height:9px;border-radius:99px;background:#e8eeeb;overflow:hidden;margin:12px 0 8px}\n.home-progress span{display:block;height:100%;background:#0c988c;border-radius:99px}\n.home-mini{font-size:11px;color:var(--sub)}\n.home-trust{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}\n.home-trust article{padding:16px;border-radius:16px;background:#f8faf9;border:1px solid var(--stroke)}\n.home-trust strong{display:block;font-size:13px;margin-bottom:5px}\n.home-footer{border-top:1px solid var(--stroke);margin-top:30px;padding:20px 0 8px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;color:#687582;font-size:11px}\n.home-light-ui .ledger th{color:#64727d}\n.home-light-ui .ledger td{border-color:#e7ece9;color:#243342}\n.home-light-ui .ledger td .muted{color:#687582}\n.home-light-ui .table-wrap{border:1px solid var(--stroke);border-radius:14px}\n.home-light-ui .ledger{min-width:520px}\n.home-light-ui .ledger th,.home-light-ui .ledger td{padding:12px}\n.home-light-ui .empty{color:#667481}\n.home-light-ui a:focus-visible,.home-light-ui button:focus-visible{outline:3px solid #087f78;outline-offset:3px}\n@media(max-width:760px){body.home-light .wrap{padding:0 15px 40px}.home-header{min-height:66px;flex-wrap:wrap;margin-bottom:18px}.home-nav{order:3;width:100%;overflow:auto;gap:20px;padding:0 0 13px;white-space:nowrap}.home-hero{padding:22px 18px}.home-balance{grid-template-columns:1fr}.home-grid{grid-template-columns:1fr}.home-trust{grid-template-columns:1fr}.home-head-actions .home-btn{padding:9px 12px}.home-section-head{align-items:start;flex-direction:column}}\n\n\n\n/* TRAINAI auth + workspace refinement — Material 3 / Linear */\n:root{--bg:#0e1013;--surface:rgba(26,29,36,.78);--surface2:#202630;--line:rgba(168,199,250,.14);--muted:#9aa0a6;--text:#f1f3f4;--blue:#a8c7fa}\nbody{background:#0e1013;color:#f1f3f4}\n.sidebar{background:rgba(19,22,28,.88);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border-right:1px solid var(--line)}\n.topbar{background:rgba(14,16,19,.82);border-color:var(--line)}\n.nav-link{border:1px solid transparent;transition:background .2s ease,border-color .2s ease,color .2s ease,transform .2s ease}\n.nav-link:hover{background:rgba(168,199,250,.08);border-color:rgba(168,199,250,.1);transform:translateX(2px)}\n.nav-link.active{background:rgba(168,199,250,.11);border-color:rgba(168,199,250,.16);color:#a8c7fa}\n.sidebar-foot,.surface{background:rgba(26,29,36,.78);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border-color:var(--line)}\n.chat-fab{transition:transform .2s ease,box-shadow .2s ease,border-color .2s ease}.chat-fab:hover{transform:translateY(-2px);border-color:#a8c7fa;box-shadow:0 10px 34px rgba(66,133,244,.2)}\n.auth-wrap{position:relative;isolation:isolate;overflow:hidden;min-height:calc(100vh - 70px);background:#0e1013}\n.auth-wrap:before{content:\"\";position:absolute;inset:0;z-index:-2;pointer-events:none;background-image:radial-gradient(rgba(255,255,255,.04) .8px,transparent .8px);background-size:24px 24px;mask-image:radial-gradient(ellipse at center,#000 8%,transparent 78%);-webkit-mask-image:radial-gradient(ellipse at center,#000 8%,transparent 78%)}\n.auth-wrap:after{content:\"\";position:absolute;z-index:-1;pointer-events:none;width:420px;height:420px;left:calc(50% - 390px);top:8%;border-radius:50%;background:rgba(168,199,250,.12);filter:blur(110px);opacity:.9;animation:trainaiAuroraA 18s ease-in-out infinite alternate}\n.auth-wrap .auth-card{position:relative;width:min(450px,100%);padding:30px;background:rgba(26,29,36,.78);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border:1px solid rgba(168,199,250,.14);border-radius:25px;box-shadow:0 24px 80px rgba(0,0,0,.34)}\n.auth-wrap .auth-card:before{content:\"\";position:absolute;z-index:-1;width:340px;height:340px;right:-190px;bottom:-170px;border-radius:50%;background:rgba(66,133,244,.08);filter:blur(110px);animation:trainaiAuroraB 18s ease-in-out infinite alternate}\n.auth-wrap h1{color:#f1f3f4;letter-spacing:-.02em;font-family:Inter,\"Plus Jakarta Sans\",sans-serif;font-size:27px!important}\n.auth-wrap .filters{display:grid;grid-template-columns:1fr 1fr;position:relative;gap:4px;padding:4px;background:rgba(10,13,18,.55);border:1px solid var(--line);border-radius:999px;isolation:isolate}\n.auth-wrap .filters:before{content:\"\";position:absolute;z-index:-1;top:4px;bottom:4px;left:4px;width:calc(50% - 6px);border-radius:999px;background:#283342;border:1px solid rgba(168,199,250,.22);transition:transform .25s cubic-bezier(.2,0,0,1)}\n.auth-wrap .filters:has(#tabRegister.active):before{transform:translateX(100%)}\n.auth-wrap .filter{border:0;background:transparent;color:#9aa0a6;padding:10px 12px;border-radius:999px;transition:color .25s ease;font-size:12px}\n.auth-wrap .filter.active{background:transparent;color:#a8c7fa}\n.auth-wrap .field{gap:8px;margin:14px 0}.auth-wrap .field label{color:#d6dae0;font-size:12px}\n.auth-wrap .field input{background:rgba(14,16,19,.75);border:1px solid rgba(168,199,250,.17);border-radius:13px;color:#f1f3f4;min-height:48px;padding:13px 14px;transition:border-color .18s,box-shadow .18s}\n.auth-wrap .field input:focus{outline:0;border-color:#a8c7fa;box-shadow:0 0 0 2px rgba(168,199,250,.22),0 0 0 5px rgba(168,199,250,.07)}\n.auth-wrap .field input::placeholder{color:#727b87}\n.password-toggle{position:absolute;right:9px;top:31px;border:1px solid var(--line);background:#202630;color:#a8c7fa;border-radius:9px;padding:6px 9px;font-size:11px;font-weight:700}\n.password-hint{font-size:11px;color:#9aa0a6;margin:7px 0 0}.password-hint.valid{color:#81c995}\n.auth-wrap .btn-primary{background:#a8c7fa;color:#062e6f;min-height:46px;font-size:13px}.auth-wrap .btn-primary:hover{background:#bfd5fa}\n.security-note{display:flex;align-items:flex-start;gap:9px;padding:12px 13px;margin-top:20px;border:1px solid rgba(129,201,149,.2);background:rgba(129,201,149,.055);border-radius:13px;color:#b8c9bf;font-size:11px;line-height:1.55}.security-note .security-icon{flex:0 0 auto;color:#81c995;font-size:15px}\n.lock-indicator{margin-left:auto;color:#858d98;font-size:11px;opacity:.8}\n@keyframes trainaiAuroraA{0%{transform:translate3d(-12px,-10px,0) scale(.94);opacity:.65}50%{transform:translate3d(45px,28px,0) scale(1.08);opacity:1}100%{transform:translate3d(5px,55px,0) scale(.98);opacity:.72}}\n@keyframes trainaiAuroraB{0%{transform:translate3d(18px,8px,0) scale(.92);opacity:.55}50%{transform:translate3d(-35px,-30px,0) scale(1.08);opacity:.9}100%{transform:translate3d(-12px,22px,0) scale(.96);opacity:.6}}\n@media(prefers-reduced-motion:reduce){.auth-wrap:after,.auth-wrap .auth-card:before{animation:none!important;transform:none!important}.nav-link,.chat-fab,.auth-wrap .filters:before{transition:none!important}}\n@media(max-width:639px){.auth-wrap{min-height:calc(100vh - 130px);padding:16px}.auth-wrap .auth-card{padding:22px 19px;border-radius:22px}}\n\n\n/* TRAINAI visual elevation pass — Georgia headings + emerald/blue aurora */\n:root{--bg:#0e1013;--surface:rgba(26,29,36,.78);--line:rgba(168,199,250,.14);--blue:#a8c7fa;--text:#f1f3f4;--muted:#9aa0a6}\nbody{background:#0e1013;color:#f1f3f4}\nh1,h2,h3,h4,h5,h6,.page-head,.brand,.top-brand,.nav-link{font-family:Georgia,\"Times New Roman\",serif;letter-spacing:-.02em}\n.auth-wrap{background:#0e1013;isolation:isolate;overflow:hidden}\n.auth-wrap:before{background-image:radial-gradient(rgba(255,255,255,.04) .8px,transparent .8px);background-size:24px 24px;mask-image:radial-gradient(ellipse at center,#000 8%,transparent 78%);-webkit-mask-image:radial-gradient(ellipse at center,#000 8%,transparent 78%)}\n.auth-wrap:after{background:radial-gradient(circle,rgba(168,199,250,.16) 0%,rgba(66,133,244,.08) 42%,transparent 72%);filter:blur(110px);width:500px;height:500px;left:calc(50% - 470px);top:2%;animation:trainaiAuroraA 18s ease-in-out infinite alternate}\n.auth-wrap .auth-card{background:rgba(26,29,36,.78);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border:1px solid rgba(168,199,250,.14);box-shadow:0 28px 90px rgba(0,0,0,.38),0 0 70px rgba(66,133,244,.055)}\n.auth-wrap .auth-card:before{background:radial-gradient(circle,rgba(16,185,129,.13) 0%,rgba(66,133,244,.08) 38%,transparent 72%);width:430px;height:430px;right:-220px;bottom:-210px;filter:blur(110px);animation:trainaiAuroraB 18s ease-in-out infinite alternate}\n.auth-wrap h1{font-family:Georgia,\"Times New Roman\",serif;font-size:28px!important;line-height:1.18;letter-spacing:-.02em;color:#f1f3f4}\n.auth-wrap .eyebrow{color:#a8c7fa;letter-spacing:.14em}\n.auth-wrap .filters:before{transition:transform .25s cubic-bezier(.2,0,0,1)}\n.auth-wrap .field input:focus{outline:0;border-color:#a8c7fa;box-shadow:0 0 0 2px #a8c7fa,0 0 0 6px rgba(168,199,250,.12)}\n.auth-wrap .btn-primary{background:linear-gradient(135deg,#b7d0fa,#a8c7fa);color:#062e6f;box-shadow:0 5px 20px rgba(66,133,244,.16)}\n.sidebar{background:rgba(26,29,36,.78);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);border-right:1px solid rgba(168,199,250,.14)}\n.nav-link{border:1px solid transparent;transition:background .2s ease,border-color .2s ease,color .2s ease,transform .2s ease}\n.nav-link:hover{background:rgba(168,199,250,.09);border-color:rgba(168,199,250,.12);transform:translateX(2px)}\n.nav-link.active{background:rgba(168,199,250,.12);border-color:rgba(168,199,250,.18);color:#a8c7fa}\n.chat-fab{transition:transform .2s ease,box-shadow .2s ease,border-color .2s ease}.chat-fab:hover{transform:translateY(-2px);border-color:#a8c7fa;box-shadow:0 10px 34px rgba(66,133,244,.24)}\n@media(prefers-reduced-motion:reduce){.auth-wrap:after,.auth-wrap .auth-card:before{animation:none!important;transform:none!important}.nav-link,.chat-fab,.auth-wrap .filters:before{transition:none!important}}\n\n/* TrainAI Google-inspired dark design system */\n:root{color-scheme:dark;--bg:#0E1117;--surface:#161B22;--surface2:#1F242D;--line:#2D333B;--muted:#9AA4B2;--text:#E6EDF3;--blue:#4F8FF7;--green:#10B981;--amber:#F59E0B;--red:#EF4444;--grad:linear-gradient(135deg,#4F8FF7,#3B82F6)}\nhtml,body{background:var(--bg);color:var(--text)}body{font-family:Inter,ui-sans-serif,system-ui,sans-serif}\n.sidebar{background:#10151D;border-color:var(--line)}.topbar{background:rgba(14,17,23,.94);border-color:var(--line)}\n.surface,.step,.sidebar-foot,.chat-drawer,.modal,.checkout-sheet{background:var(--surface);border-color:var(--line);border-radius:14px}\n.nav-link{border-radius:9px}.nav-link:hover,.nav-link.active{background:#1B2B42;color:#8AB4F8}\n.brand b,.eyebrow,.blue{color:#8AB4F8}.btn{border-radius:9px}.btn-primary{background:#4F8FF7;color:#07111F}.btn-primary:hover{background:#70A5FF}\n.btn-secondary,.filter,.quick-reply,.choice{background:var(--surface2);border-color:var(--line);color:var(--text);border-radius:9px}\n.filter.active{background:#4F8FF71A;border-color:#4F8FF766;color:#8AB4F8}\n.tag{border-radius:6px;background:#202833;border-color:#35404D;color:#C9D1D9}.tag.green{background:#10B98118;color:#34D399;border-color:#10B98144}.tag.amber{background:#F59E0B18;color:#FBBF24;border-color:#F59E0B44}.tag.blue{background:#4F8FF718;color:#8AB4F8;border-color:#4F8FF744}.tag.red{background:#EF444418;color:#F87171;border-color:#EF444444}\n.metric-value,.balance-pill strong,.ledger td:nth-child(4),.mono,.home-balance-value,.checkout-balance-value{font-family:\"JetBrains Mono\",ui-monospace,monospace;font-variant-numeric:tabular-nums}\n.metric{border-radius:14px}.progress{background:#2D333B}.progress>span{background:#10B981}\n.field input,.field textarea,.field select{background:#0E1117;border-color:var(--line);border-radius:9px}.response{background:#111821;border-color:var(--line);border-radius:12px}\n.table-wrap{border:1px solid var(--line);border-radius:12px}.ledger{min-width:720px}.ledger th,.ledger td{border-color:var(--line)}.ledger tbody tr{transition:background .12s}.ledger tbody tr:hover{background:#1D2734}\n.toast{background:#1F242D;border:1px solid #4F8FF766;border-radius:10px}.skeleton{background:linear-gradient(90deg,#161B22 25%,#273242 42%,#161B22 65%);background-size:220% 100%}\n.chat-fab{display:none}.chat-drawer{top:78px;right:20px;bottom:20px;width:min(390px,calc(100vw - 32px));max-height:none;border-radius:14px;box-shadow:0 18px 60px #0009}\n.connection-pill{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line);background:#161B22;padding:7px 10px;border-radius:8px;color:#AAB6C5;font-size:11px;font-weight:600;white-space:nowrap}.user-menu>.connection-pill{display:none!important}\n.connection-dot{width:7px;height:7px;border-radius:50%;background:#10B981;box-shadow:0 0 0 3px #10B98120}\n.connection-pill.offline{border-color:#EF444455;color:#FCA5A5}.connection-pill.offline .connection-dot{background:#EF4444;box-shadow:0 0 0 3px #EF444420}\n.connection-pill.checking .connection-dot{background:#F59E0B;box-shadow:0 0 0 3px #F59E0B20}.connection-pill.unauthenticated{border-color:#10B98155;color:#86EFAC}.connection-pill.unauthenticated .connection-dot{background:#10B981;box-shadow:0 0 0 3px #10B98120}\n.kpi-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}.kpi-card{padding:17px;background:var(--surface);border:1px solid var(--line);border-radius:13px;min-width:0}\n.kpi-label{font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:#9AA4B2;font-weight:700}.kpi-value{font:600 23px/1.3 \"JetBrains Mono\",ui-monospace,monospace;font-variant-numeric:tabular-nums;margin:10px 0 5px;letter-spacing:-.5px;overflow-wrap:anywhere}.kpi-foot{font-size:11px;color:#9AA4B2}\n.workspace-grid{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(300px,.85fr);gap:14px;margin-top:16px}.workspace-panel{background:var(--surface);border:1px solid var(--line);border-radius:13px;padding:18px;min-width:0}.workspace-panel h2{font-size:14px;margin:0}\n.earn-bars{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:9px;align-items:end;height:150px;margin-top:18px}.earn-bar-col{height:100%;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;gap:7px;min-width:0}.earn-bar{width:min(100%,24px);min-height:3px;background:linear-gradient(180deg,#6EA5FF,#3B82F6);border-radius:5px 5px 2px 2px}.earn-day{font-size:9px;color:#8994A3}\n.quick-actions{display:flex;gap:9px;flex-wrap:wrap;margin-top:16px}.receipt-row{cursor:pointer}.receipt-row:focus-visible{outline:2px solid var(--blue);outline-offset:-2px}\n.statement-tools{display:grid;grid-template-columns:minmax(180px,1fr) repeat(2,minmax(130px,170px));gap:9px;margin:15px 0}.statement-tools input{width:100%;background:#0E1117;border:1px solid var(--line);border-radius:9px;color:var(--text);padding:10px 12px;font-size:12px;min-width:0}\n.referral-progress{height:9px;background:#2D333B;border-radius:99px;overflow:hidden;margin:12px 0}.referral-progress span{display:block;height:100%;background:#4F8FF7;border-radius:99px}\n.support-topics{display:flex;gap:7px;flex-wrap:wrap;margin:12px 0 16px}.support-topic{border:1px solid var(--line);background:#1F242D;color:#C9D1D9;border-radius:8px;padding:7px 10px;font-size:11px;font-weight:650}.support-topic:hover{border-color:#4F8FF7;color:#8AB4F8}\n.receipt-detail{display:flex;justify-content:space-between;gap:14px;padding:11px 0;border-bottom:1px solid var(--line);font-size:12px}.receipt-detail span{color:#9AA4B2}.receipt-detail strong{text-align:right;overflow-wrap:anywhere;max-width:62%}\n@media(max-width:950px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.workspace-grid{grid-template-columns:1fr}}\n@media(max-width:639px){.kpi-grid{gap:9px}.kpi-card{padding:13px}.kpi-value{font-size:18px}.workspace-panel{padding:14px}.statement-tools{grid-template-columns:1fr 1fr}.statement-tools input:first-child{grid-column:1/-1}.chat-drawer{top:auto;right:10px;bottom:calc(82px + env(safe-area-inset-bottom));max-height:72vh}.connection-pill{font-size:10px;padding:6px 8px}.topbar{gap:8px}.topbar .top-context{display:none}}\n\n\n/* Apply the same dark Material surface system to the public and signed-in home views. */\nbody.home-light{background:#0E1117!important;color:#E6EDF3!important;color-scheme:dark}\nbody.home-light .main{background:#0E1117!important}\n.home-light-ui{--ink:#E6EDF3;--sub:#9AA4B2;--paper:#0E1117;--card:#161B22;--stroke:#2D333B;--accent:#4F8FF7;--accent-soft:#4F8FF71A;color:var(--ink);background:var(--paper)}\n.home-light-ui h1,.home-light-ui h2,.home-light-ui h3,.home-light-ui p,.home-light-ui .home-sub,.home-light-ui .home-task p,.home-light-ui .home-card p,.home-light-ui .home-reward p,.home-light-ui .home-trust .home-muted{font-family:Inter,ui-sans-serif,system-ui,sans-serif}\n.home-header{border-color:#2D333B}.home-brand{color:#E6EDF3!important}.home-brand b{color:#8AB4F8}.home-nav{color:#9AA4B2}.home-nav a:hover{color:#8AB4F8}\n.home-profile{background:#202833;color:#8AB4F8}\n.home-hero{background:linear-gradient(125deg,#182436,#161B22 72%);border:1px solid #2D333B}\n.home-card,.home-task,.home-reward{background:#161B22;border:1px solid #2D333B;box-shadow:none;color:#E6EDF3}\n.home-balance-card{background:linear-gradient(135deg,#1D3654,#162437);color:#F1F5F9;border:1px solid #315078}\n.home-balance-card .home-muted{color:#C7D5E6}\n.home-btn{background:#4F8FF7;color:#07111F!important;border-radius:9px}.home-btn:hover{background:#70A5FF}\n.home-btn.secondary{background:#1F242D;color:#D7E2F1!important;border:1px solid #2D333B}\n.home-tag{background:#4F8FF71A;color:#8AB4F8}\n.home-task h3{color:#E6EDF3}.home-reward-cost{color:#34D399}\n.home-progress{background:#2D333B}.home-progress span{background:#4F8FF7}\n.home-trust article{background:#161B22;border-color:#2D333B}.home-footer{border-color:#2D333B;color:#9AA4B2}\n.home-light-ui .ledger th{color:#9AA4B2}.home-light-ui .ledger td{border-color:#2D333B;color:#E6EDF3}.home-light-ui .ledger td .muted{color:#9AA4B2}.home-light-ui .table-wrap{border-color:#2D333B}.home-light-ui .empty{color:#9AA4B2}\n.home-light-ui a:focus-visible,.home-light-ui button:focus-visible{outline:2px solid #4F8FF7}\nh1,h2,h3,h4,h5,h6,.page-head,.brand,.top-brand,.nav-link{font-family:Inter,ui-sans-serif,system-ui,sans-serif;letter-spacing:-.025em}\n\n\n/* TrainAI interface refinements */\n.nav-icon{width:20px;height:20px;display:inline-flex;align-items:center;justify-content:center;flex:0 0 20px}\n.nav-icon svg,.mobile-nav svg{width:20px;height:20px;display:block;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}\n.connection-indicator{width:9px;height:9px;display:inline-flex;align-items:center;justify-content:center;flex:0 0 9px;margin-right:2px}\n.connection-dot{width:7px;height:7px;border-radius:50%;background:#F59E0B;box-shadow:0 0 0 3px #F59E0B20}\n.connection-indicator.connected .connection-dot,.connection-indicator.unauthenticated .connection-dot{background:#10B981;box-shadow:0 0 0 3px #10B98120}\n.connection-indicator.offline .connection-dot{background:#EF4444;box-shadow:0 0 0 3px #EF444420}\n.balance-pill{min-width:142px;min-height:38px;justify-content:space-between;gap:12px}\n.balance-pill strong{min-width:74px;text-align:right;display:inline-flex;justify-content:flex-end;align-items:center}\n.balance-skeleton{display:inline-block;width:76px;height:12px;border-radius:99px;background:linear-gradient(90deg,#242a34 20%,#394657 48%,#242a34 76%);background-size:220% 100%;animation:shimmer 1.35s ease-in-out infinite}\n.avatar{width:38px;height:38px;flex:0 0 38px;margin-left:4px;border:1px solid #4F8FF755;background:#1B2738;color:#A8C7FA;box-shadow:0 0 0 4px #4F8FF710;font-weight:800;text-decoration:none}\n.bonus-card{display:grid;grid-template-columns:minmax(0,1fr) minmax(220px,.85fr);gap:22px;align-items:center;margin:0 0 16px;padding:19px 22px;border:1px solid #F59E0B55;border-radius:17px;background:linear-gradient(110deg,#F59E0B13,#161B22 70%)}\n.bonus-card h2{margin:5px 0 4px;font-size:18px}.bonus-card p{margin:0}.bonus-progress-top{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:9px;font-size:12px}.bonus-amount{font-weight:800;color:#F6C76B;font-variant-numeric:tabular-nums}.bonus-progress .progress{margin:0 0 7px;height:8px;background:#30343a;border-radius:99px;overflow:hidden}.bonus-progress .progress span{display:block;height:100%;background:linear-gradient(90deg,#F59E0B,#FCD34D);border-radius:99px;transition:width .25s ease}\n.payout-status-card{margin-top:10px;padding:13px;border:1px solid var(--line);border-radius:13px;background:#111820}.payout-status-title{margin:8px 0}.payout-status-card>strong{display:block;font-size:18px;margin-bottom:5px;font-variant-numeric:tabular-nums}\n.chat-drawer{bottom:20px;right:20px;max-height:calc(100vh - 40px)}\n@media(max-width:767px){body{padding-bottom:calc(72px + env(safe-area-inset-bottom))}.sidebar{display:none}.main{margin:0}.topbar{height:60px;padding:0 14px}.top-brand{display:block}.topbar .top-context{display:none}.mobile-nav{position:fixed;display:grid;grid-template-columns:repeat(4,1fr);left:0;right:0;bottom:0;padding:8px 5px calc(8px + env(safe-area-inset-bottom));background:#171819f5;border-top:1px solid var(--line);backdrop-filter:blur(20px);z-index:40}.mobile-nav a{display:grid;justify-items:center;gap:3px;padding:6px 2px;border-radius:12px;color:#999da3;font-size:9px;font-weight:700}.mobile-nav a.active{color:var(--blue);background:#a8c7fa10}.mobile-nav svg{width:20px;height:20px}.chat-drawer{right:10px;left:10px;bottom:calc(82px + env(safe-area-inset-bottom));width:auto;max-height:70vh}.bonus-card{grid-template-columns:1fr;gap:14px;padding:17px}.user-menu{gap:8px}.balance-pill{min-width:122px;padding:7px 9px;gap:7px}.avatar{margin-left:2px}}\n@media(min-width:768px){.md\\:hidden{display:none!important}.mobile-nav{display:none!important}}\n\n/* Typography refinement: clear hierarchy, calmer spacing, readable controls */\n:root{--font-ui:\"Inter\",ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,\"Segoe UI\",sans-serif;--font-display:\"Manrope\",\"Inter\",ui-sans-serif,system-ui,sans-serif;--font-data:\"JetBrains Mono\",ui-monospace,SFMono-Regular,monospace}\nhtml{font-synthesis:none;text-rendering:optimizeLegibility;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}\nbody{font-family:var(--font-ui);font-size:15px;line-height:1.62;letter-spacing:-.012em;font-optical-sizing:auto}\nh1,h2,h3,.brand,.hero h1,.checkout-title{font-family:var(--font-display);font-optical-sizing:auto;font-weight:750;letter-spacing:-.035em}\nh1{font-size:clamp(29px,3vw,36px);line-height:1.12;letter-spacing:-.045em}\nh2{font-size:20px;line-height:1.3;letter-spacing:-.03em}\nh3{font-size:16px;line-height:1.4;letter-spacing:-.02em}\n.hero h1{font-size:clamp(36px,5vw,56px);line-height:1.06;letter-spacing:-.05em}\n.brand{font-size:22px;letter-spacing:-.045em}\n.lead{font-size:15px;line-height:1.72;letter-spacing:-.008em}\n.nav-link{font-size:13.5px;font-weight:600;letter-spacing:-.01em}\n.eyebrow,.nav-label{font-size:11px;letter-spacing:.14em}\n.metric-label{font-size:12px;letter-spacing:.075em}\n.metric-value,.balance-pill strong,.checkout-balance-value,.mono,.tabular{font-family:var(--font-data);font-variant-numeric:tabular-nums lining-nums;letter-spacing:-.045em}\n.metric-value{font-size:clamp(24px,2.2vw,30px);font-weight:600;line-height:1.25}\n.small{font-size:13px;line-height:1.55}\n.tiny{font-size:11px;line-height:1.5}\n.btn{font-family:var(--font-ui);font-size:13px;font-weight:650;letter-spacing:-.01em}\n.field label,.checkout-field label{font-size:12.5px;font-weight:650;letter-spacing:-.005em}\n.field input,.field textarea,.field select{font-family:var(--font-ui);font-size:14px;line-height:1.5}\n.ledger th{font-size:11px;letter-spacing:.1em}\n.ledger td{font-size:12px;line-height:1.55}\n.tag,.filter{font-family:var(--font-ui);font-size:11.5px;letter-spacing:-.005em}\n@media(max-width:639px){body{font-size:14px}.wrap{font-size:14px}h1{font-size:29px}.hero h1{font-size:clamp(33px,9vw,42px)}h2{font-size:19px}.metric-value{font-size:24px}.lead{font-size:14px}}\n\n/* Consistent typography across authenticated workspace pages, including Account Settings */\n:root{\n --font-ui:\"Inter\",ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,\"Segoe UI\",sans-serif;\n --font-display:\"Manrope\",\"Inter\",ui-sans-serif,system-ui,sans-serif;\n --font-data:\"JetBrains Mono\",ui-monospace,SFMono-Regular,monospace;\n}\nhtml{font-synthesis:none;text-rendering:optimizeLegibility;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}\n.main,.main button,.main input,.main select,.main textarea{font-family:var(--font-ui)}\n.main{font-size:14px;line-height:1.6;letter-spacing:-.012em}\n.main .page-head h1,.main h1,.main h2,.main h3,.main .surface h2,.main .surface h3{\n font-family:var(--font-display);font-optical-sizing:auto;font-weight:700;letter-spacing:-.035em;\n}\n.main .page-head h1,.main h1{font-size:clamp(29px,2.5vw,36px);line-height:1.12;letter-spacing:-.045em}\n.main h2,.main .surface h2{font-size:20px;line-height:1.3;letter-spacing:-.03em}\n.main h3,.main .surface h3{font-size:16px;line-height:1.4;letter-spacing:-.02em}\n.main p,.main .lead,.main .muted,.main .small{font-family:var(--font-ui);line-height:1.65;letter-spacing:-.008em}\n.main .lead{font-size:14px}\n.main .eyebrow,.main .nav-label,.main .metric-label{font-family:var(--font-ui);font-size:11px;letter-spacing:.12em;font-weight:700}\n.main .field label,.main label{font-family:var(--font-ui);font-size:12px;font-weight:650;letter-spacing:-.005em;line-height:1.45}\n.main input,.main select,.main textarea{font-size:14px;line-height:1.5}\n.main .btn{font-family:var(--font-ui);font-size:13px;font-weight:650;letter-spacing:-.01em}\n.main .metric-value,.main .balance-pill strong,.main .checkout-balance-value,.main .mono,.main .tabular,.main .ledger td,.main .ledger th{\n font-family:var(--font-data);font-variant-numeric:tabular-nums lining-nums;letter-spacing:-.035em;\n}\n.main .metric-value{font-size:clamp(24px,2vw,30px);font-weight:600;line-height:1.25}\n@media(max-width:639px){\n .main{font-size:14px}\n .main .page-head h1,.main h1{font-size:29px}\n .main h2,.main .surface h2{font-size:19px}\n .main .metric-value{font-size:24px}\n}\n\n\n/* Settings page UX refresh — Google-inspired dark surfaces */\n:root{--settings-bg:#131314;--settings-card:#1e1f20;--settings-border:#333537;--settings-blue:#8ab4f8}\nbody{font-family:var(--font-ui)!important;background:var(--settings-bg)}\nh1,h2,h3,.brand,.hero h1,.page-head h1,.surface h2,.surface h3{font-family:var(--font-ui)!important;letter-spacing:-.035em}\n.sidebar{padding-top:28px;overflow:visible}\n.brand{display:block;position:relative;z-index:1;white-space:nowrap;overflow:visible;line-height:1.25;font-family:var(--font-display)!important;font-size:22px;letter-spacing:-.045em;padding:0 12px 30px;min-height:52px}\n.brand b{color:var(--settings-blue)}\n.surface{background:var(--settings-card);border-color:var(--settings-border)}\n.settings-grid{grid-template-columns:repeat(2,minmax(0,1fr))!important;align-items:stretch;gap:18px}\n.settings-card{height:100%;min-width:0;display:flex;flex-direction:column;padding:25px}\n.settings-card-head{display:flex;align-items:center;gap:13px;padding-bottom:19px;margin-bottom:8px;border-bottom:1px solid #333537}\n.settings-card-head h2{margin:0 0 4px;font-size:19px;font-weight:650;color:#e8eaed}\n.settings-card-head p{margin:0;font-size:12.5px}\n.settings-icon{width:42px;height:42px;flex:0 0 42px;border-radius:13px;background:#8ab4f81a;color:var(--settings-blue);display:grid;place-items:center}\n.settings-icon svg{width:21px;height:21px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}\n.profile-rows{display:grid;gap:10px;margin:10px 0 22px}\n.profile-row{display:flex;align-items:center;justify-content:space-between;gap:14px;min-height:68px;padding:12px 14px;background:#171819;border:1px solid #303234;border-radius:13px}\n.profile-row-label{display:block;color:#9aa0a6;font-size:11px;font-weight:600;margin-bottom:5px;letter-spacing:.015em}\n.profile-row-value{display:block;color:#e8eaed;font-size:14px;font-weight:600;overflow-wrap:anywhere}\n.row-lock{width:17px;height:17px;flex:0 0 17px;fill:none;stroke:#8b9299;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}\n.settings-card-footer{margin-top:auto;padding-top:16px;border-top:1px solid #333537;display:flex;align-items:center;justify-content:space-between;gap:12px}\n.settings-card-footer .tiny{font-size:11px;max-width:240px;line-height:1.5}\n.payout-form{display:flex;flex-direction:column;flex:1}\n.settings-card .field{margin:12px 0}\n.settings-card .field label{font-size:12px;color:#c4c7c5}\n.settings-card .field input,.settings-card .field select{background:#171819;border:1px solid #45484b;border-radius:12px;min-height:48px;padding:12px 14px;font-family:var(--font-ui);font-size:14px;color:#e8eaed}\n.settings-card .field input:focus,.settings-card .field select:focus{outline:2px solid #8ab4f866;outline-offset:1px;border-color:var(--settings-blue)}\n.network-select-wrap{position:relative;display:flex;align-items:center}\n.network-select-wrap select{width:100%;padding-left:42px!important;appearance:auto}\n.carrier-dot{position:absolute;left:15px;width:13px;height:13px;border-radius:50%;z-index:1;pointer-events:none;border:2px solid #72777c;background:transparent}\n.carrier-mtn{background:#ffcc00;border-color:#ffcc00;box-shadow:0 0 0 3px #ffcc0020}\n.carrier-airtel{background:#e11900;border-color:#e11900;box-shadow:0 0 0 3px #e1190020}\n.carrier-none{background:#5f6368;border-color:#5f6368}\n.field-hint{font-size:11px;color:#9aa0a6;margin:5px 1px 0;line-height:1.45}\n.settings-notice{display:flex;align-items:flex-start;gap:11px;margin:17px 0;padding:13px 14px;border-radius:12px;font-size:12px;line-height:1.55}\n.settings-notice.warning{background:#f9ab0012;border:1px solid #f9ab004d;color:#f3d18b}\n.settings-notice.success{background:#81c99512;border:1px solid #81c99540;color:#a8d9b7}\n.settings-notice strong{font-size:12px;font-weight:700}\n.settings-notice .notice-icon{width:18px;height:18px;flex:0 0 18px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}\n.payout-submit{width:100%;min-height:48px;margin-top:auto;padding:13px 18px;border-radius:999px;background:var(--settings-blue);color:#17212f;font-family:var(--font-ui);font-size:13px;font-weight:700;justify-content:center}\n.payout-submit:hover{background:#a8c7fa}\n.settings-safety{font-size:11px;margin-top:20px}\n@media(max-width:900px){.settings-grid{grid-template-columns:1fr!important}.settings-card{height:auto;min-height:0}.payout-submit{margin-top:12px}}\n@media(max-width:639px){.settings-card{padding:18px;border-radius:18px}.settings-card-head{align-items:flex-start}.settings-card-head h2{font-size:18px}.profile-row{min-height:64px}.profile-row-value{font-size:13px}.settings-card-footer{align-items:flex-start;flex-direction:column}.settings-card-footer .btn{width:100%}.brand{font-size:21px}}\n\n/* Gemini-inspired Settings experience */\n.gem-settings{--gem-bg:#101116;--gem-card:#191b23;--gem-card-hi:#20232d;--gem-line:#303440;--gem-text:#e8eaf3;--gem-muted:#a4a9ba;--gem-blue:#a8c7fa;--gem-violet:#c6a7ff;max-width:1240px;margin:0 auto;padding:8px 0 34px;color:var(--gem-text);font-family:var(--font-ui),sans-serif}\n.gem-page-intro{display:flex;align-items:center;justify-content:space-between;gap:22px;padding:12px 2px 24px;border-bottom:1px solid #ffffff12}\n.gem-kicker{display:inline-flex;align-items:center;gap:8px;color:#b9c8e8;font-size:10px;font-weight:750;letter-spacing:.16em}\n.gem-kicker-dot{width:7px;height:7px;border-radius:50%;background:linear-gradient(135deg,#8ab4f8,#c6a7ff);box-shadow:0 0 12px #8ab4f880}\n.gem-page-intro h1{font-size:clamp(30px,3.4vw,42px);font-weight:650;letter-spacing:-.055em;line-height:1.12;margin:10px 0 7px;color:#f3f4fa}\n.gem-page-intro p{margin:0;color:var(--gem-muted);font-size:13px;line-height:1.6}\n.gem-avatar{width:48px;height:48px;border-radius:50%;display:grid;place-items:center;flex:0 0 48px;font-size:18px;font-weight:700;color:#171923;background:linear-gradient(140deg,#b6d0ff,#d9c2ff 65%,#f0c6e9);box-shadow:0 0 0 4px #a8c7fa14}\n.gem-account-strip{display:flex;align-items:center;gap:13px;margin:20px 0 22px;padding:15px 17px;border:1px solid #a8c7fa24;border-radius:18px;background:linear-gradient(105deg,#8ab4f814,#b99aff0b 55%,#f1b9e60a)}\n.gem-strip-icon{width:38px;height:38px;display:grid;place-items:center;flex:0 0 38px;border-radius:13px;background:linear-gradient(145deg,#8ab4f82c,#c6a7ff2a);color:#c5d8ff}\n.gem-strip-icon svg{width:19px;height:19px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}\n.gem-account-strip>div:nth-child(2){display:grid;gap:3px;min-width:0}\n.gem-account-strip strong{font-size:13px;font-weight:650}\n.gem-account-strip span{font-size:11.5px;color:var(--gem-muted);line-height:1.5}\n.gem-secure-pill{margin-left:auto;display:inline-flex;align-items:center;gap:6px;padding:7px 10px;border-radius:999px;background:#81c99512;color:#a9dbb8!important;font-size:10px!important;font-weight:650;white-space:nowrap}\n.gem-secure-pill span{width:6px;height:6px;border-radius:50%;background:#81c995}\n.gem-settings-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));align-items:stretch;gap:18px}\n.gem-card{min-width:0;min-height:100%;padding:23px;border:1px solid var(--gem-line);border-radius:25px;background:linear-gradient(155deg,#20232c 0%,#191b23 42%,#171920 100%);box-shadow:0 12px 35px #00000018;display:flex;flex-direction:column}\n.gem-card-heading{display:flex;align-items:center;gap:13px;padding-bottom:18px;border-bottom:1px solid #ffffff12}\n.gem-card-icon{width:43px;height:43px;flex:0 0 43px;border-radius:15px;display:grid;place-items:center}\n.gem-card-icon svg{width:21px;height:21px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}\n.gem-icon-violet{background:linear-gradient(145deg,#b99aff27,#8ab4f816);color:#cbb5ff}\n.gem-icon-blue{background:linear-gradient(145deg,#8ab4f82b,#9fc7ff12);color:#a8c7fa}\n.gem-card-heading h2{margin:0 0 4px;font-size:17px;line-height:1.3;font-weight:650;letter-spacing:-.025em;color:#f0f1f8}\n.gem-card-heading p{margin:0;color:var(--gem-muted);font-size:11.5px;line-height:1.45}\n.gem-profile-rows{display:grid;gap:10px;margin:17px 0 22px}\n.gem-profile-row{min-height:70px;padding:13px 14px;border:1px solid #ffffff10;border-radius:15px;background:#11131a88;display:flex;align-items:center;justify-content:space-between;gap:12px}\n.gem-row-label{display:block;margin-bottom:6px;color:#a7adbf;font-size:10.5px;font-weight:650;letter-spacing:.045em;text-transform:uppercase}\n.gem-row-value{display:block;color:#eef0f8;font-size:13.5px;font-weight:600;line-height:1.45;overflow-wrap:anywhere}\n.gem-lock{width:17px;height:17px;flex:0 0 17px;fill:none;stroke:#8e96aa;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}\n.gem-card-bottom{margin-top:auto;padding-top:15px;border-top:1px solid #ffffff12;display:flex;align-items:center;justify-content:space-between;gap:12px}\n.gem-card-bottom>span{display:flex;align-items:center;gap:7px;color:#aab1c2;font-size:10.5px;line-height:1.5}\n.gem-card-bottom>span svg{width:16px;height:16px;fill:none;stroke:#9bb8f4;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round;flex:0 0 16px}\n.gem-text-button{border:0;background:transparent;color:#b9d0ff;font:600 11px var(--font-ui);padding:8px 10px;border-radius:999px;cursor:pointer}\n.gem-text-button:hover{background:#a8c7fa14}\n.gem-payout-form{display:flex;flex:1;flex-direction:column;padding-top:9px}\n.gem-field{display:grid;gap:8px;margin:10px 0}\n.gem-field label{font-size:11.5px;font-weight:650;color:#d7daea}\n.gem-field input,.gem-field select{box-sizing:border-box;width:100%;min-height:49px;padding:0 15px;border:1px solid #454a5a;border-radius:14px;background:#11131a;color:#f0f1f7;font:13px var(--font-ui);outline:none;transition:border-color .18s,box-shadow .18s}\n.gem-field input::placeholder{color:#737b8e}\n.gem-field input:focus,.gem-field select:focus{border-color:#a8c7fa;box-shadow:0 0 0 3px #a8c7fa24}\n.gem-field input:disabled,.gem-field select:disabled{opacity:.65;cursor:not-allowed}\n.gem-network-wrap{position:relative;display:flex;align-items:center}\n.gem-network-wrap select{appearance:none;padding-left:43px;padding-right:42px}\n.gem-carrier{position:absolute;left:16px;width:13px;height:13px;border-radius:50%;z-index:1;pointer-events:none}\n.gem-mtn{background:#ffca05;box-shadow:0 0 0 4px #ffca051c}\n.gem-airtel{background:#e11900;box-shadow:0 0 0 4px #e119001c}\n.gem-no-carrier{background:#747b8a}\n.gem-chevron{position:absolute;right:15px;width:17px;height:17px;fill:none;stroke:#aab2c4;stroke-width:1.8;pointer-events:none}\n.gem-field-help{color:#8f97aa;font-size:10.5px;line-height:1.45}\n.gem-status{display:flex;align-items:flex-start;gap:11px;margin:15px 0;padding:13px 14px;border-radius:15px;font-size:11px;line-height:1.5}\n.gem-status strong{display:block;margin-bottom:3px;font-size:11.5px;font-weight:700}\n.gem-status p{margin:0}\n.gem-status-icon{width:18px;height:18px;flex:0 0 18px}\n.gem-status-warning{background:linear-gradient(110deg,#f5bd5518,#f5bd5508);border:1px solid #f5bd553d;color:#f0d49a}\n.gem-status-warning .gem-status-icon{fill:none;stroke:#f2c66f;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}\n.gem-status-success{background:#81c99512;border:1px solid #81c99535;color:#b5e2c1}\n.gem-save-button{width:100%;min-height:49px;margin-top:auto;padding:0 18px;border:0;border-radius:999px;background:linear-gradient(105deg,#a8c7fa,#c3b4ff 70%,#d4b5f3);color:#171923;font:700 12.5px var(--font-ui);display:flex;align-items:center;justify-content:center;gap:12px;cursor:pointer;box-shadow:0 5px 18px #a8c7fa22;transition:transform .18s,filter .18s}\n.gem-save-button:hover{filter:brightness(1.07);transform:translateY(-1px)}\n.gem-save-button:active{transform:translateY(0)}\n.gem-save-button svg{width:17px;height:17px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}\n.gem-privacy-note{display:flex;align-items:center;justify-content:center;gap:8px;margin-top:19px;color:#9299aa;font-size:10.5px;line-height:1.5;text-align:center}\n.gem-privacy-note svg{width:14px;height:14px;flex:0 0 14px;fill:none;stroke:#9aabce;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}\n@media(max-width:900px){.gem-settings-grid{grid-template-columns:1fr}.gem-card{min-height:0}.gem-save-button{margin-top:14px}}\n@media(max-width:639px){.gem-settings{padding-top:0}.gem-page-intro{padding:8px 0 18px}.gem-page-intro h1{font-size:31px}.gem-page-intro p{max-width:290px;font-size:12px}.gem-avatar{width:42px;height:42px;flex-basis:42px}.gem-account-strip{padding:12px;border-radius:16px;gap:10px}.gem-secure-pill{font-size:0!important;padding:7px}.gem-secure-pill span{width:7px;height:7px}.gem-card{padding:17px;border-radius:21px}.gem-card-heading h2{font-size:16px}.gem-profile-row{min-height:65px;padding:12px}.gem-row-value{font-size:12.5px}.gem-card-bottom{align-items:flex-start}.gem-privacy-note{align-items:flex-start;padding:0 10px}}\n</style>\n</head>\n<body>\n<div class=\"shell\">\n<aside class=\"sidebar\" id=\"sidebar\">\n<a class=\"brand\" href=\"/\">TrainAI<b>.ug</b></a>\n<div class=\"nav-label\">Workspace</div>\n<nav class=\"nav-list\" id=\"sideNav\">\n<a class=\"nav-link\" data-route=\"/dashboard\" href=\"/dashboard\"><span class=\"nav-icon\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"3.5\" y=\"3.5\" width=\"7\" height=\"7\" rx=\"1.5\"/><rect x=\"13.5\" y=\"3.5\" width=\"7\" height=\"7\" rx=\"1.5\"/><rect x=\"3.5\" y=\"13.5\" width=\"7\" height=\"7\" rx=\"1.5\"/><rect x=\"13.5\" y=\"13.5\" width=\"7\" height=\"7\" rx=\"1.5\"/></svg></span>Dashboard</a>\n<a class=\"nav-link\" data-route=\"/tasks\" href=\"/tasks\"><span class=\"nav-icon\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M12 3.5 14 9l5.5 2-5.5 2-2 5.5L10 13l-5.5-2L10 9l2-5.5Z\"/><path d=\"m19 16 .8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8L19 16Z\"/></svg></span>AI Tasks <span class=\"tag blue\" id=\"taskBadge\">—</span></a>\n<a class=\"nav-link\" data-route=\"/statements\" href=\"/statements\"><span class=\"nav-icon\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M7 3.5h8l4 4V20.5H7z\"/><path d=\"M15 3.5v4h4M10 12h6M10 16h6\"/></svg></span>Statements</a>\n<a class=\"nav-link\" data-route=\"/referrals\" href=\"/referrals\"><span class=\"nav-icon\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><circle cx=\"9\" cy=\"8\" r=\"3\"/><circle cx=\"17\" cy=\"9\" r=\"2.3\"/><path d=\"M3.5 19c.5-3 2.4-4.5 5.5-4.5s5 1.5 5.5 4.5M15 14.8c2.8-.3 4.7 1.1 5.2 3.7\"/></svg></span>Referrals</a>\n<a class=\"nav-link\" data-route=\"/support\" href=\"/support\"><span class=\"nav-icon\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M4 13v-2a8 8 0 0 1 16 0v2\"/><path d=\"M4 12h3v6H6a2 2 0 0 1-2-2v-4ZM20 12h-3v6h1a2 2 0 0 0 2-2v-4ZM17 19c-.8 1.2-2.2 1.8-4.5 1.8\"/></svg></span>Support</a>\n<a class=\"nav-link\" data-route=\"/profile\" href=\"/profile\"><span class=\"nav-icon\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"3\"/><path d=\"m19.4 15 .1.1 1.2 1-1.6 2.8-1.5-.6a8 8 0 0 1-1.6.9l-.3 1.6h-3.2l-.3-1.6a8 8 0 0 1-1.6-.9l-1.5.6-1.6-2.8 1.2-1a8 8 0 0 1 0-1.9l-1.2-1 1.6-2.8 1.5.6a8 8 0 0 1 1.6-.9l.3-1.6h3.2l.3 1.6a8 8 0 0 1 1.6.9l1.5-.6 1.6 2.8-1.2 1a8 8 0 0 1 0 1.9Z\"/></svg></span>Settings & account</a>\n</nav>\n</aside>\n<div class=\"main\">\n<header class=\"topbar\">\n<a class=\"top-brand\" href=\"/\">TrainAI.ug</a>\n<button id=\"sidebarToggle\" class=\"btn btn-secondary top-context\" type=\"button\" aria-label=\"Collapse navigation\">☰</button><div class=\"top-context muted small\">Contributor workspace</div>\n<div class=\"user-menu\"><span id=\"connectionStatus\" class=\"connection-indicator checking\" role=\"status\" aria-label=\"Checking connection\" title=\"Checking connection\"><i class=\"connection-dot\"></i></span><button id=\"supportHeader\" class=\"btn btn-secondary\" type=\"button\" aria-label=\"Open Help and Support\">Help</button>\n<a class=\"balance-pill\" href=\"/statements\" aria-label=\"Available wallet balance\"><span class=\"muted\">Available</span><strong id=\"topBalance\"><span class=\"balance-skeleton\" aria-label=\"Loading balance\"></span></strong></a>\n<a class=\"avatar\" href=\"/profile\" id=\"userAvatar\" aria-label=\"My account\">TA</a>\n</div>\n</header>\n<main class=\"wrap\" id=\"view\"><div class=\"surface surface-pad\"><div class=\"skeleton loading-line\" style=\"width:40%\"></div><div class=\"skeleton loading-line\" style=\"width:80%;height:30px\"></div><div class=\"skeleton loading-line\" style=\"width:65%\"></div></div></main>\n</div>\n<nav class=\"mobile-nav md:hidden\" id=\"mobileNav\" aria-label=\"Mobile navigation\">\n<a data-route=\"/dashboard\" href=\"/dashboard\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"3.5\" y=\"3.5\" width=\"7\" height=\"7\" rx=\"1.5\"/><rect x=\"13.5\" y=\"3.5\" width=\"7\" height=\"7\" rx=\"1.5\"/><rect x=\"3.5\" y=\"13.5\" width=\"7\" height=\"7\" rx=\"1.5\"/><rect x=\"13.5\" y=\"13.5\" width=\"7\" height=\"7\" rx=\"1.5\"/></svg>Dashboard</a>\n<a data-route=\"/tasks\" href=\"/tasks\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M12 3.5 14 9l5.5 2-5.5 2-2 5.5L10 13l-5.5-2L10 9l2-5.5Z\"/></svg>Tasks</a>\n<a data-route=\"/statements\" href=\"/statements\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M7 3.5h8l4 4V20.5H7z\"/><path d=\"M15 3.5v4h4M10 12h6M10 16h6\"/></svg>Statements</a>\n<a data-route=\"/support\" href=\"/support\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M4 13v-2a8 8 0 0 1 16 0v2\"/><path d=\"M4 12h3v6H6a2 2 0 0 1-2-2v-4ZM20 12h-3v6h1a2 2 0 0 0 2-2v-4Z\"/></svg>Support</a>\n</nav>\n</div>\n<div class=\"chat-drawer hidden\" id=\"chatDrawer\">\n<div style=\"display:flex;align-items:center;justify-content:space-between\"><strong>TrainAI Help</strong><button class=\"btn btn-quiet\" id=\"chatClose\" type=\"button\">Close ×</button></div>\n<p class=\"muted small\">Quick answers and support for your account.</p><div class=\"support-topics\"><button class=\"support-topic\" data-help=\"Payout Issue\">Payout issue</button><button class=\"support-topic\" data-help=\"Task Error\">Task error</button><button class=\"support-topic\" data-help=\"Account\">Account</button></div>\n<button class=\"quick-reply\" data-help=\"Check my payout status\">Check my payout status</button>\n<button class=\"quick-reply\" data-help=\"Why is my task still in review?\">Why is my task still in review?</button>\n<div id=\"chatAnswer\" class=\"muted small\" style=\"line-height:1.7;margin:12px 0\" aria-live=\"polite\"></div>\n<form id=\"quickTicketForm\" class=\"hidden\" style=\"border-top:1px solid var(--line);padding-top:12px\">\n<input id=\"quickTicketSubject\" required minlength=\"4\" maxlength=\"120\" placeholder=\"Support subject\" style=\"width:100%;background:#18191a;border:1px solid var(--line);border-radius:10px;padding:10px;color:var(--text);font-size:11px;margin-bottom:8px\">\n<textarea id=\"quickTicketMessage\" required minlength=\"10\" maxlength=\"3000\" placeholder=\"Describe your issue. Never include a PIN or password.\" style=\"width:100%;min-height:76px;background:#18191a;border:1px solid var(--line);border-radius:10px;padding:10px;color:var(--text);font-size:11px\"></textarea>\n<button class=\"btn btn-secondary\" type=\"submit\" style=\"width:100%;margin-top:8px\">Send support ticket</button>\n</form>\n<a class=\"btn btn-quiet\" href=\"/support\" style=\"width:100%\">Open Help Center</a>\n</div>\n<div id=\"modalRoot\"></div><div id=\"toastRoot\" aria-live=\"polite\"></div>\n<script>\n(function(){\n\"use strict\";\nconst MIN_PAYOUT=25000, BONUS=5000;\nconst state={user:null,surveys:[],completedIds:[],ledger:[],tickets:[],route:location.pathname,task:null,attemptId:null,taskStartedAt:0,answers:{},filter:\"All\",ledgerFilter:\"All\",ledgerSearch:\"\",ledgerFrom:\"\",ledgerTo:\"\",apiLatency:null,connectionStatus:\"checking\",lastSync:0,authenticated:false};\nconst view=document.getElementById(\"view\");\nconst fmt=n=>Number(n||0).toLocaleString(\"en-UG\")+\" UGX\";\nconst esc=s=>String(s??\"\").replace(/[&<>\"']/g,c=>({\"&\":\"&amp;\",\"<\":\"&lt;\",\">\":\"&gt;\",'\"':\"&quot;\",\"'\":\"&#39;\"}[c]));\nconst json=async(url,options={})=>{const r=await fetch(url,{credentials:\"same-origin\",cache:\"no-store\",...options,headers:{\"Content-Type\":\"application/json\",...(options.headers||{})}});const d=await r.json().catch(()=>({}));if(!r.ok||d.success===false){const error=new Error(d.error||\"Request failed. Please try again.\");error.status=r.status;throw error;}return d};\nconst post=(url,body)=>json(url,{method:\"POST\",body:JSON.stringify(body)});\nfunction toast(message){const root=document.getElementById(\"toastRoot\");root.innerHTML='<div class=\"toast\">✦ '+esc(message)+'</div>';setTimeout(()=>{root.innerHTML=\"\"},3800)}\nfunction activeRoute(){const p=location.pathname.replace(/\\/+$/,\"\")||\"/\";const aliases={\"/index.html\":\"/\",\"/dashboard.html\":\"/dashboard\",\"/survey.html\":\"/tasks\",\"/wallet.html\":\"/statements\",\"/register.html\":\"/auth\"};return aliases[p]||p}\nfunction updateNav(){const route=activeRoute();document.querySelectorAll(\"[data-route]\").forEach(a=>a.classList.toggle(\"active\",a.dataset.route===route));}\nfunction setBalance(){const amount=state.user?.available_balance_ugx,el=document.getElementById(\"topBalance\");if(el)el.textContent=state.user?fmt(amount):\"Sign in\";const avatar=document.getElementById(\"userAvatar\");if(avatar)avatar.textContent=state.user?.full_name?state.user.full_name.split(/\\s+/).map(x=>x[0]).join(\"\").slice(0,2).toUpperCase():\"TA\";const badge=document.getElementById(\"taskBadge\");if(badge)badge.textContent=state.surveys.filter(s=>!state.completedIds.includes(s.id)).length||\"0\";}\nfunction updateConnection(){const el=document.getElementById(\"connectionStatus\");if(!el)return;const status=state.connectionStatus||\"checking\";el.className=\"connection-indicator \"+status;const labels={connected:\"Connected\",unauthenticated:\"Signed out · API ready\",offline:\"Connection lost · Retrying\",checking:\"Checking connection\"};el.title=labels[status]||labels.checking;el.setAttribute(\"aria-label\",el.title);}\nasync function loadData(){const started=performance.now();try{const d=await json(\"/api/user\");state.apiLatency=Math.max(0,Math.round(performance.now()-started));state.connectionStatus=\"connected\";state.lastSync=Date.now();state.user=d.user;state.surveys=d.surveys||[];state.completedIds=d.completedIds||[];state.ledger=d.ledger||[];state.authenticated=true;setBalance();updateConnection();return true}catch(e){state.apiLatency=Math.max(0,Math.round(performance.now()-started));if(e.status===401){state.connectionStatus=\"unauthenticated\";state.user=null;state.authenticated=false;setBalance();updateConnection();return false;}if(e.status&&e.status<500){state.connectionStatus=\"connected\";updateConnection();if(!state.authenticated){state.user=null;state.authenticated=false;setBalance();}return false;}state.connectionStatus=\"offline\";updateConnection();if(!state.authenticated){state.user=null;state.authenticated=false;setBalance();}return false}}\nfunction shellHead(kicker,title,sub,action){return '<div class=\"page-head\"><div><div class=\"eyebrow\">'+kicker+'</div><h1>'+title+'</h1><div class=\"lead\">'+sub+'</div></div>'+(action||\"\")+'</div>'}\nfunction statusTag(s,type){const x=String(s||\"pending\").toLowerCase();const label=type===\"withdrawal\"&&x===\"completed\"?\"Paid\":x===\"completed\"?\"Approved\":x===\"pending\"?\"In Review\":x.replace(/_/g,\" \");const cls=[\"approved\",\"completed\",\"paid\"].includes(x)?\"green\":[\"pending\",\"in_review\",\"processing\"].includes(x)?\"amber\":[\"failed\",\"rejected\",\"error\"].includes(x)?\"red\":\"blue\";return '<span class=\"tag '+cls+'\">'+esc(label)+'</span>'}\nfunction renderHome(){\n if(!state.authenticated){renderPublicHome();return;}\n renderMemberHome();\n}\nfunction renderPublicHome(){\n view.innerHTML='<div class=\"home-light-ui\"><header class=\"home-header\"><a class=\"home-brand\" href=\"/\">TrainAI<b>.ug</b></a><nav class=\"home-nav\" aria-label=\"Main navigation\"><a href=\"#how\">How it works</a><a href=\"#earn\">Ways to earn</a><a href=\"#rewards\">Rewards</a><a href=\"#trust\">Trust & privacy</a></nav><div class=\"home-head-actions\"><a class=\"home-btn secondary\" href=\"/auth\">Sign in</a><a class=\"home-btn\" href=\"/auth\">Join free</a></div></header><section class=\"home-hero\"><span class=\"home-tag\">MADE FOR CONTRIBUTORS IN UGANDA</span><h1>Your local knowledge can help improve AI.</h1><p class=\"home-sub\">Complete short AI feedback tasks, help check language and answer quality, and earn rewards when your work is approved. Your wallet is shown in Ugandan shillings — no confusing points conversion.</p><div style=\"display:flex;gap:10px;flex-wrap:wrap;margin-top:18px\"><a class=\"home-btn\" href=\"/auth\">Create your free account →</a><a class=\"home-btn secondary\" href=\"#how\">See how it works</a></div><p class=\"home-muted\" style=\"margin-top:13px\">A reserved 5,000 UGX welcome bonus unlocks after 3 approved tasks. It is conditional, not guaranteed income.</p></section><section id=\"how\" class=\"home-section\"><div class=\"home-section-head\"><div><h2>How TrainAI works</h2><p class=\"home-muted\">A simple process, with rewards explained before you start.</p></div></div><div class=\"home-grid\"><article class=\"home-card\"><span class=\"home-tag\">01 · Join</span><h3>Set up your account</h3><p class=\"home-muted\">Register with your name, email and phone number. You do not need to share your Mobile Money PIN or OTP.</p></article><article class=\"home-card\"><span class=\"home-tag\">02 · Contribute</span><h3>Complete short tasks</h3><p class=\"home-muted\">Compare AI answers, check factual quality and review local-language content when tasks are available.</p></article><article class=\"home-card\"><span class=\"home-tag\">03 · Earn</span><h3>Get approved rewards</h3><p class=\"home-muted\">Each task shows its UGX reward. A reviewer checks your submission before it is credited to your available balance.</p></article></div></section><section id=\"earn\" class=\"home-section\"><div class=\"home-section-head\"><div><h2>Ways to contribute</h2><p class=\"home-muted\">Task availability can change. Rewards are displayed on each task.</p></div></div><div class=\"home-grid\"><article class=\"home-task\"><span class=\"home-tag\">Language quality</span><h3>Review local-language text</h3><p>Check whether wording is natural and understandable in the language shown in the task.</p><div class=\"home-task-foot\"><span class=\"home-mini\">Reward shown before you begin</span><span class=\"home-mini\">When available</span></div></article><article class=\"home-task\"><span class=\"home-tag\">Answer quality</span><h3>Compare AI responses</h3><p>Choose the clearer, more useful answer and add brief feedback where requested.</p><div class=\"home-task-foot\"><span class=\"home-mini\">Reward shown before you begin</span><span class=\"home-mini\">When available</span></div></article><article class=\"home-task\"><span class=\"home-tag\">Accuracy</span><h3>Check factual claims</h3><p>Flag unclear or unsupported statements. Do not submit private or personal information.</p><div class=\"home-task-foot\"><span class=\"home-mini\">Reward shown before you begin</span><span class=\"home-mini\">When available</span></div></article></div></section><section id=\"rewards\" class=\"home-section\"><div class=\"home-section-head\"><div><h2>Rewards, in plain UGX</h2><p class=\"home-muted\">No hidden points conversion: 1 UGX credited to your wallet equals 1 UGX.</p></div></div><div class=\"home-card\" style=\"display:flex;align-items:center;justify-content:space-between;gap:18px;flex-wrap:wrap\"><div><span class=\"home-tag\">Mobile Money reward</span><h3 style=\"margin:10px 0 5px\">Cash out to MTN MoMo or Airtel Money</h3><p class=\"home-muted\">Minimum withdrawal request: 25,000 UGX. Your payout destination must be saved and locked.</p><strong style=\"font-size:24px;color:#087f78\">25,000 UGX minimum</strong></div><a class=\"home-btn\" href=\"/auth\">Join to earn rewards</a></div><p class=\"home-muted\" style=\"margin-top:10px\">Payout requests are manually reviewed. A submitted request is not proof that money has been transferred.</p></section><section id=\"trust\" class=\"home-section\"><div class=\"home-section-head\"><div><h2>Trust, privacy and support</h2><p class=\"home-muted\">Know what happens to your information before you take part.</p></div></div><div class=\"home-trust\"><article><strong>What AI work means</strong><span class=\"home-muted\">Your feedback helps evaluate response quality. TrainAI tasks are human review activities, not a promise that every answer is correct.</span></article><article><strong>What information is used</strong><span class=\"home-muted\">Account details support sign-in; task answers are reviewed for quality; saved payout details are used to process withdrawal requests. Avoid entering sensitive personal data in task answers.</span></article><article><strong>Keep payments safe</strong><span class=\"home-muted\">TrainAI does not need your MoMo PIN or OTP. Contact support if a task, account or payout request looks wrong.</span></article></div><div class=\"home-footer\"><span>© TrainAI.ug · Uganda</span><span><a href=\"#trust\">Privacy information</a> · <a href=\"/auth\">Sign in for support</a> · <a href=\"#how\">How it works</a></span></div></section></div>';\n}\nfunction renderMemberHome(){\n const u=state.user||{},bal=Number(u.available_balance_ugx||0),locked=Number(u.locked_bonus_ugx||0),done=Number(u.approved_task_count||0),pct=Math.min(100,Math.round(bal/MIN_PAYOUT*100)),remaining=Math.max(0,MIN_PAYOUT-bal),bonusDone=Math.min(3,done),first=(u.full_name||\"Contributor\").split(/\\\\s+/)[0],initials=(u.full_name||\"TA\").split(/\\\\s+/).map(x=>x[0]).join(\"\").slice(0,2).toUpperCase(),available=state.surveys.filter(x=>!state.completedIds.includes(x.id)).slice(0,3);\n const tasks=available.length?available.map(t=>'<article class=\"home-task\"><span class=\"home-tag\">'+esc(t.category||\"AI task\")+'</span><h3>'+esc(t.title)+'</h3><p>'+esc(t.description||\"Review the content and submit careful feedback.\")+'</p><div class=\"home-task-foot\"><strong style=\"color:#087f78;font-size:13px\">+'+fmt(t.reward_ugx)+'</strong><a class=\"home-btn secondary\" href=\"/tasks?task='+encodeURIComponent(t.id)+'\">Start task</a></div><div class=\"home-mini\" style=\"margin-top:9px\">Available · reviewed before reward credit</div></article>').join(\"\"):'<div class=\"home-card home-muted\">No new tasks are available right now. Check again later or visit the task list.</div>';\n const activity=ledgerRows(state.ledger.slice(0,5));\n view.innerHTML='<div class=\"home-light-ui\"><header class=\"home-header\"><a class=\"home-brand\" href=\"/\">TrainAI<b>.ug</b></a><nav class=\"home-nav\" aria-label=\"Main navigation\"><a href=\"#earn\">Ways to earn</a><a href=\"#rewards\">Rewards</a><a href=\"#activity\">Activity</a><a href=\"#how\">How it works</a></nav><div class=\"home-head-actions\"><a class=\"home-btn secondary\" href=\"/profile\">Account</a><a class=\"home-profile\" href=\"/profile\" aria-label=\"My account\">'+esc(initials)+'</a></div></header><section class=\"home-hero\"><span class=\"home-tag\">YOUR CONTRIBUTOR HOME</span><h1>Hello, '+esc(first)+'. Keep your progress moving.</h1><p class=\"home-sub\">Every approved task adds to your UGX reward balance. Your submitted work stays in review until it is approved.</p></section><section class=\"home-balance\"><article class=\"home-card home-balance-card\"><span class=\"home-muted\">AVAILABLE REWARDS</span><div class=\"home-balance-value\">'+fmt(bal)+'</div><p class=\"home-muted\">Approximate cash value: <strong style=\"color:#fff\">'+fmt(bal)+'</strong>. TrainAI displays wallet rewards directly in UGX — 1 UGX credited = 1 UGX.</p><button class=\"home-btn\" id=\"homeRedeem\" '+(bal<MIN_PAYOUT?'disabled':'')+'>Redeem rewards →</button><p class=\"home-muted\" style=\"margin-top:10px\">'+(bal<MIN_PAYOUT?'You need '+fmt(remaining)+' more in approved rewards to reach the minimum cashout.':'You have reached the 25,000 UGX minimum request threshold.')+'</p></article><article class=\"home-card\"><span class=\"home-tag\">NEXT REWARD</span><h3 style=\"margin:12px 0 5px\">Mobile Money cashout</h3><div class=\"home-reward-cost\">25,000 UGX</div><p class=\"home-muted\">Minimum request to MTN MoMo or Airtel Money. No platform fee is currently charged by TrainAI.</p><div class=\"home-progress\" role=\"progressbar\" aria-label=\"Progress to minimum cashout\" aria-valuemin=\"0\" aria-valuemax=\"25000\" aria-valuenow=\"'+Math.min(bal,MIN_PAYOUT)+'\"><span style=\"width:'+pct+'%\"></span></div><div class=\"home-mini\">'+fmt(bal)+' of 25,000 UGX · '+pct+'% complete</div></article></section><section id=\"earn\" class=\"home-section\"><div class=\"home-section-head\"><div><h2>Ways to earn</h2><p class=\"home-muted\">Choose a short task. Its reward and requirements are shown before you submit.</p></div><a class=\"home-btn secondary\" href=\"/tasks\">All tasks</a></div><div class=\"home-grid\">'+tasks+'</div></section><section id=\"rewards\" class=\"home-section\"><div class=\"home-section-head\"><div><h2>Rewards catalog</h2><p class=\"home-muted\">Only rewards currently supported by your account are listed here.</p></div></div><article class=\"home-reward\"><span class=\"home-tag\">UGX cash reward</span><h3 style=\"margin:10px 0 3px\">MTN MoMo / Airtel Money</h3><div class=\"home-reward-cost\">25,000 UGX minimum</div><p class=\"home-muted\">Request a payout to the Mobile Money account saved in Settings. Your payout details must be locked. Requests enter manual review; this catalog item does not mean an instant transfer.</p><button class=\"home-btn\" id=\"catalogRedeem\" '+(bal<MIN_PAYOUT?'disabled':'')+'>Redeem to Mobile Money</button><p class=\"home-mini\" style=\"margin-top:9px\">'+(bal<MIN_PAYOUT?'You are '+fmt(remaining)+' away from eligibility.':'You are eligible to request a cashout.')+'</p></article></section><section id=\"activity\" class=\"home-section\"><div class=\"home-section-head\"><div><h2>Recent activity</h2><p class=\"home-muted\">Approved earnings and payout requests in your account ledger.</p></div><a class=\"home-btn secondary\" href=\"/statements\">Full statements</a></div><div class=\"home-card\">'+activity+'</div></section><section id=\"how\" class=\"home-section\"><div class=\"home-section-head\"><div><h2>Your progress</h2><p class=\"home-muted\">Your reserved 5,000 UGX welcome bonus unlocks after three approved tasks.</p></div></div><article class=\"home-card\"><div style=\"display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap\"><strong>Welcome bonus progress</strong><span class=\"home-tag\">'+bonusDone+'/3 approved tasks</span></div><div class=\"home-progress\" role=\"progressbar\" aria-label=\"Approved tasks toward welcome bonus\" aria-valuemin=\"0\" aria-valuemax=\"3\" aria-valuenow=\"'+bonusDone+'\"><span style=\"width:'+(bonusDone/3*100)+'%\"></span></div><p class=\"home-muted\">Reserved bonus: '+fmt(locked)+'. Only approved tasks count; pending or rejected submissions do not.</p></article><div class=\"home-trust\" style=\"margin-top:14px\"><article><strong>How AI tasks work</strong><span class=\"home-muted\">You review or compare AI-generated content. Your feedback is checked by a reviewer before rewards are credited.</span></article><article><strong>What data is used</strong><span class=\"home-muted\">Account details support your account; task answers support quality review; locked payout details support withdrawal processing. Do not enter passwords, PINs or private personal details in task responses.</span></article><article><strong>Local community</strong><span class=\"home-muted\">Tasks may include Luganda and other locally relevant content when available. Invite friends to participate, but no referral reward is promised.</span></article></div></section><div class=\"home-footer\"><span>TrainAI.ug · Uganda</span><span><a href=\"#how\">Privacy information</a> · <a href=\"/support\">Support</a> · <a href=\"/referrals\">Invite friends</a></span></div></div>';\n const redeem=()=>openWithdraw();document.getElementById(\"homeRedeem\").onclick=redeem;document.getElementById(\"catalogRedeem\").onclick=redeem;\n}\nfunction renderAuth(){view.innerHTML='<div class=\"auth-wrap\"><section class=\"surface auth-card\"><div class=\"brand-mark\">T</div><div class=\"eyebrow\" style=\"margin-top:17px\">WELCOME TO TRAINAI.UG</div><h1 style=\"font-size:27px\">Your AI contributor account</h1><p class=\"muted small\">Sign in or create a free account to continue.</p><div class=\"filters\"><button class=\"filter active\" id=\"tabLogin\" type=\"button\">Sign in</button><button class=\"filter\" id=\"tabRegister\" type=\"button\">Create account</button></div><form id=\"authForm\"><div id=\"nameField\" class=\"field hidden\"><label for=\"fullName\">Full name</label><input id=\"fullName\" maxlength=\"100\" autocomplete=\"name\" placeholder=\"Your full name\"></div><div id=\"phoneField\" class=\"field hidden\"><label for=\"phone\">Ugandan Mobile Money number</label><input id=\"phone\" inputmode=\"tel\" autocomplete=\"tel\" placeholder=\"077… or +256 77…\"><span class=\"muted tiny\" id=\"networkHint\">MTN or Airtel number</span></div><div class=\"field\"><label for=\"email\">Email address</label><input id=\"email\" type=\"email\" required maxlength=\"254\" autocomplete=\"email\" autocapitalize=\"none\" spellcheck=\"false\" inputmode=\"email\" placeholder=\"name@example.com\" aria-describedby=\"emailHint\"><span id=\"emailHint\" class=\"muted tiny\">Enter a real email address, for example name@gmail.com or name@example.co.ug. Spaces are not allowed.</span></div><div class=\"field\"><label for=\"password\">Password</label><input id=\"password\" type=\"password\" required minlength=\"4\" maxlength=\"128\" autocomplete=\"current-password\" placeholder=\"At least 4 characters\"></div><div id=\"referralField\" class=\"field hidden\"><label for=\"referral\">Referral code (optional)</label><input id=\"referral\" maxlength=\"20\" placeholder=\"TAI-XXXXXXXX\"></div><p id=\"authError\" class=\"small\" style=\"color:var(--red)\" role=\"alert\"></p><button class=\"btn btn-primary\" id=\"authSubmit\" type=\"submit\" style=\"width:100%\">Sign in</button></form></section></div>';\nlet mode=\"login\";const form=document.getElementById(\"authForm\");const emailInput=document.getElementById(\"email\");const emailHint=document.getElementById(\"emailHint\");const normalizeEmailField=()=>{emailInput.value=emailInput.value.trim().toLowerCase();};const isCompleteEmail=value=>/^[^\\s@]+@[^\\s@]+\\.[a-z]{2,}$/i.test(value)&&value.length<=254;emailInput.addEventListener(\"blur\",normalizeEmailField);emailInput.addEventListener(\"input\",()=>{emailInput.setCustomValidity(\"\");if(emailInput.value&&!isCompleteEmail(emailInput.value)){emailHint.textContent=\"Complete your email address, including its domain ending. Example: name@gmail.com (not name@gmail).\";emailHint.style.color=\"var(--red)\";}else{emailHint.textContent=\"Email format looks valid.\";emailHint.style.color=\"var(--green)\";}});document.getElementById(\"referral\").value=new URLSearchParams(location.search).get(\"ref\")||\"\";const toggle=m=>{mode=m;document.getElementById(\"tabLogin\").classList.toggle(\"active\",m===\"login\");document.getElementById(\"tabRegister\").classList.toggle(\"active\",m===\"register\");[\"nameField\",\"phoneField\",\"referralField\"].forEach(id=>document.getElementById(id).classList.toggle(\"hidden\",m!==\"register\"));document.getElementById(\"authSubmit\").textContent=m===\"login\"?\"Sign in\":\"Create free account\";document.getElementById(\"password\").autocomplete=m===\"login\"?\"current-password\":\"new-password\";};document.getElementById(\"tabLogin\").onclick=()=>toggle(\"login\");document.getElementById(\"tabRegister\").onclick=()=>toggle(\"register\");\nconst passwordInput=document.getElementById(\"password\");const passwordField=passwordInput.parentElement;passwordField.style.position=\"relative\";passwordInput.style.paddingRight=\"82px\";const eye=document.createElement(\"button\");eye.type=\"button\";eye.className=\"password-toggle\";eye.textContent=\"Show\";eye.setAttribute(\"aria-label\",\"Show password\");eye.onclick=()=>{const reveal=passwordInput.type===\"password\";passwordInput.type=reveal?\"text\":\"password\";eye.textContent=reveal?\"Hide\":\"Show\";eye.setAttribute(\"aria-label\",reveal?\"Hide password\":\"Show password\");};passwordField.append(eye);const passwordHint=document.createElement(\"p\");passwordHint.className=\"password-hint\";passwordHint.setAttribute(\"aria-live\",\"polite\");passwordHint.textContent=\"Use at least 4 characters.\";passwordField.append(passwordHint);passwordInput.addEventListener(\"input\",()=>{const valid=passwordInput.value.length>=4;passwordHint.textContent=valid?\"Password length looks good.\":passwordInput.value.length+\"/4 characters minimum\";passwordHint.classList.toggle(\"valid\",valid);passwordInput.setCustomValidity(valid?\"\":\"Use at least 4 characters.\");});document.querySelectorAll(\"#sideNav .nav-link\").forEach(link=>{if(!state.user){const lock=document.createElement(\"span\");lock.className=\"lock-indicator\";lock.innerHTML='<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\" width=\"16\" height=\"16\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"5\" y=\"10\" width=\"14\" height=\"11\" rx=\"2\"/><path d=\"M8 10V7a4 4 0 0 1 8 0v3\"/></svg>';lock.setAttribute(\"aria-label\",\"Sign in required\");link.append(lock);}});document.getElementById(\"phone\").addEventListener(\"input\",e=>{const d=e.target.value.replace(/\\D/g,\"\");let n=\"Mobile Money\";if(/^(077|078|076|039|25677|25678|25676|25639)/.test(d))n=\"MTN detected\";if(/^(070|075|074|25670|25675|25674)/.test(d))n=\"Airtel detected\";document.getElementById(\"networkHint\").textContent=n;});form.onsubmit=async e=>{e.preventDefault();normalizeEmailField();const btn=document.getElementById(\"authSubmit\"),err=document.getElementById(\"authError\");err.textContent=\"\";if(!isCompleteEmail(emailInput.value)){emailHint.textContent=\"Enter a complete email address, for example name@gmail.com. The part after the dot is required.\";emailHint.style.color=\"var(--red)\";emailInput.focus();emailInput.setCustomValidity(\"Enter a complete email address such as name@gmail.com.\");emailInput.reportValidity();return;}emailHint.textContent=\"Email format looks valid.\";emailHint.style.color=\"var(--green)\";btn.disabled=true;try{if(mode===\"register\"){const p=document.getElementById(\"phone\").value.trim();if(!/^(?:\\+?256|0)(?:70|74|75|76|77|78|39)\\d{7}$/.test(p.replace(/[\\s()-]/g,\"\")))throw new Error(\"Enter a valid Ugandan MTN or Airtel number.\");await post(\"/api/register\",{full_name:document.getElementById(\"fullName\").value.trim(),phone_number:p,email:document.getElementById(\"email\").value.trim(),password:document.getElementById(\"password\").value,referral_code:document.getElementById(\"referral\").value.trim()});toast(\"Account created. Your 5,000 UGX bonus is locked until 3 tasks are approved.\");}else{await post(\"/api/login\",{email:document.getElementById(\"email\").value.trim(),password:document.getElementById(\"password\").value});toast(\"Welcome back.\");}await loadData();navigate(\"/dashboard\");}catch(x){err.textContent=x.message||\"Could not complete this request.\";}finally{btn.disabled=false;}};}\nfunction renderDashboard(){\n const u=state.user||{},bal=Number(u.available_balance_ugx||0),locked=Number(u.locked_bonus_ugx||0),done=Number(u.approved_task_count||0),quality=u.quality_score==null?\"—\":u.quality_score+\"%\",available=state.surveys.filter(s=>!state.completedIds.includes(s.id)),remaining=Math.max(0,MIN_PAYOUT-bal),bonusDone=Math.min(3,done);\n const days=Array.from({length:7},(_,i)=>{const d=new Date();d.setDate(d.getDate()-(6-i));return {key:d.toISOString().slice(0,10),label:d.toLocaleDateString(\"en-UG\",{weekday:\"short\"}),amount:0};});\n state.ledger.forEach(x=>{const status=String(x.status||\"\").toLowerCase(),type=String(x.type||\"\").toLowerCase();if(![\"completed\",\"approved\",\"paid\"].includes(status)||type===\"withdrawal\")return;const key=String(x.created_at||\"\").slice(0,10),day=days.find(d=>d.key===key);if(day)day.amount+=Math.max(0,Number(x.amount_ugx||0));});\n const maxEarn=Math.max(1,...days.map(d=>d.amount)),hasEarn=days.some(d=>d.amount>0);\n const bars=days.map(d=>'<div class=\"earn-bar-col\" title=\"'+esc(d.key)+' · '+fmt(d.amount)+'\"><div class=\"earn-bar\" style=\"height:'+Math.max(d.amount?5:2,Math.round(d.amount/maxEarn*100))+'%\"></div><span class=\"earn-day\">'+esc(d.label)+'</span></div>').join(\"\");\n const tasks=available.slice(0,4);\n view.innerHTML=shellHead(\"CONTRIBUTOR OVERVIEW\",\"Welcome back, \"+esc((u.full_name||\"Contributor\").split(/\\s+/)[0]),\"Your work, approved rewards and account activity — together in one place.\",'<a class=\"btn btn-primary\" href=\"/tasks\">＋ Find a task</a>')+\n '<section class=\"bonus-card\" aria-label=\"Starter bonus progress\"><div class=\"bonus-copy\"><div class=\"eyebrow\">Starter bonus</div><h2>Unlock 5,000 UGX bonus</h2><p class=\"muted small\">Complete 3 approved tasks to unlock your starter bonus.</p></div><div class=\"bonus-progress\"><div class=\"bonus-progress-top\"><strong>'+bonusDone+'/3 approved tasks</strong><span class=\"bonus-amount\">'+fmt(locked||BONUS)+'</span></div><div class=\"progress\"><span style=\"width:'+(bonusDone/3*100)+'%\"></span></div><div class=\"muted tiny\">'+(bonusDone>=3?'Eligibility reached · bonus subject to account verification':'Only approved tasks count toward your bonus')+'</div></div></section>'+\n '<section class=\"kpi-grid\" aria-label=\"Account overview\"><article class=\"kpi-card\"><div class=\"kpi-label\">Available balance</div><div class=\"kpi-value green\">'+fmt(bal)+'</div><div class=\"kpi-foot\">'+(remaining?fmt(remaining)+\" to payout minimum\":\"Payout minimum reached\")+'</div></article><article class=\"kpi-card\"><div class=\"kpi-label\">Active tasks</div><div class=\"kpi-value\">'+available.length+'</div><div class=\"kpi-foot\">Currently available to you</div></article><article class=\"kpi-card\"><div class=\"kpi-label\">Accuracy / quality</div><div class=\"kpi-value blue\">'+quality+'</div><div class=\"kpi-foot\">'+done+' approved tasks · reviewed work</div></article><article class=\"kpi-card\"><div class=\"kpi-label\">API latency</div><div class=\"kpi-value\">'+(state.apiLatency==null?\"—\":state.apiLatency+\" ms\")+'</div><div class=\"kpi-foot\">'+(state.connectionStatus===\"connected\"?\"Measured from latest dashboard request\":\"Waiting for connection\")+'</div></article></section>'+\n '<div class=\"workspace-grid\"><section class=\"workspace-panel\"><div style=\"display:flex;justify-content:space-between;align-items:center;gap:12px\"><div><h2>Available AI tasks</h2><p class=\"muted tiny\" style=\"margin:5px 0 0\">Tasks are reviewed before rewards are credited</p></div><a class=\"btn btn-quiet\" href=\"/tasks\">View all →</a></div><div class=\"grid\" style=\"margin-top:14px\">'+(tasks.length?tasks.map(s=>'<article class=\"surface task-card\"><div style=\"display:flex;justify-content:space-between;gap:12px;align-items:flex-start\"><div><div class=\"eyebrow\">'+esc(s.category||\"AI task\")+'</div><h3 style=\"margin-top:6px\">'+esc(s.title)+'</h3><p class=\"muted small\">'+esc(s.description||\"Review the content and submit careful feedback.\")+'</p></div><span class=\"tag green\">+'+fmt(s.reward_ugx)+'</span></div><a class=\"btn btn-secondary\" href=\"/tasks?task='+encodeURIComponent(s.id)+'\">Open task →</a></article>').join(\"\"):'<div class=\"empty\">No tasks are available right now. Check again later.</div>')+'</div></section>'+\n '<section class=\"workspace-panel\"><div style=\"display:flex;justify-content:space-between;align-items:center;gap:10px\"><div><h2>Approved rewards</h2><p class=\"muted tiny\" style=\"margin:5px 0 0\">Last 7 days · UGX</p></div><a class=\"btn btn-quiet\" href=\"/statements\">Statements →</a></div>'+(hasEarn?'<div class=\"earn-bars\" aria-label=\"Approved reward totals for the last seven days\">'+bars+'</div><div class=\"muted tiny\" style=\"margin-top:12px\">Daily totals are calculated from approved ledger entries currently available.</div>':'<div class=\"empty\" style=\"padding:44px 12px\">Your approved rewards will appear here when ledger entries are available.</div>')+\n '</section></div>'+\n '<section class=\"workspace-panel\" style=\"margin-top:14px\"><div style=\"display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap\"><div><h2>Quick actions</h2><p class=\"muted tiny\" style=\"margin:5px 0 0\">Common account actions</p></div><div class=\"quick-actions\"><a class=\"btn btn-primary\" href=\"/tasks\">＋ Start a task</a><button class=\"btn btn-secondary\" id=\"withdrawOpen\" '+(bal<MIN_PAYOUT?'disabled':'')+'>Withdraw funds</button><a class=\"btn btn-secondary\" href=\"/statements\">View statements</a><a class=\"btn btn-secondary\" href=\"/referrals\">Invite people</a></div></div><div class=\"muted tiny\" style=\"margin-top:12px\">'+(remaining?fmt(remaining)+' more in approved rewards is needed to reach the '+fmt(MIN_PAYOUT)+' minimum request threshold.':'Your balance has reached the minimum request threshold. Payout requests remain subject to manual review.')+'</div></section>'+\n '<section class=\"surface surface-pad\" style=\"margin-top:14px\"><div style=\"display:flex;align-items:center;justify-content:space-between;gap:10px\"><h2>Recent activity</h2><a class=\"btn btn-quiet\" href=\"/statements\">Full ledger →</a></div>'+ledgerRows(state.ledger.slice(0,5))+'</section>';\n const withdraw=document.getElementById(\"withdrawOpen\");if(withdraw)withdraw.onclick=openWithdraw;\n}\nfunction taskCategory(s){const c=(String(s.category||\"\")+\" \"+String(s.title||\"\")).toLowerCase();if(c.includes(\"language\")||c.includes(\"luganda\")||c.includes(\"translation\"))return \"Luganda Translation\";if(c.includes(\"factual\")||c.includes(\"fact check\"))return \"Factual Check\";return \"Response Comparison\";}\nfunction taskCards(tasks){if(!tasks.length)return '<div class=\"surface empty\">No new tasks are available right now. Check again later.</div>';return tasks.map(s=>'<article class=\"surface task-card\"><div class=\"eyebrow\">'+esc(s.category||\"AI task\")+'</div><h3>'+esc(s.title)+'</h3><p class=\"muted small\">'+esc(s.description||\"Compare AI responses and submit careful feedback.\")+'</p><div class=\"task-meta\"><span class=\"tag\">~2 mins</span><span class=\"tag green\">+'+fmt(s.reward_ugx)+'</span><span class=\"tag\">Easy</span></div><a class=\"btn btn-secondary\" href=\"/tasks?task='+encodeURIComponent(s.id)+'\">Open task →</a></article>').join(\"\");}\nfunction renderTasks(){const cats=[\"All\",\"Luganda Translation\",\"Response Comparison\",\"Factual Check\"];const filtered=state.surveys.filter(s=>state.filter===\"All\"||taskCategory(s)===state.filter).filter(s=>!state.completedIds.includes(s.id));view.innerHTML=shellHead(\"CONTRIBUTE TO AI\",\"AI task workspace\",\"Choose a task, compare the responses carefully and submit your feedback.\")+'<div class=\"filters\">'+cats.map(c=>'<button class=\"filter '+(state.filter===c?'active':'')+'\" data-filter=\"'+esc(c)+'\">'+esc(c)+'</button>').join(\"\")+'</div><div class=\"grid two\">'+taskCards(filtered)+'</div>';document.querySelectorAll(\"[data-filter]\").forEach(b=>b.onclick=()=>{state.filter=b.dataset.filter;renderTasks()});const wanted=new URLSearchParams(location.search).get(\"task\");if(wanted){const task=state.surveys.find(s=>s.id===wanted);if(task&&!state.completedIds.includes(task.id))startTask(task);}}\nasync function startTask(task){try{const d=await post(\"/api/tasks/start\",{surveyId:task.id});state.task=task;state.attemptId=d.attemptId;state.taskStartedAt=Date.now();state.answers={};renderTaskDetail();}catch(e){toast(e.message)}}\nfunction renderTaskDetail(){const t=state.task;let qs=[];try{qs=JSON.parse(t.questions_json||\"[]\")}catch{};view.innerHTML='<div class=\"page-head\"><div><div class=\"eyebrow\">'+esc(t.category||\"AI TASK\")+'</div><h1>'+esc(t.title)+'</h1><p class=\"lead\">'+esc(t.description||\"Read the prompt and compare both responses.\")+'</p></div><button class=\"btn btn-secondary\" id=\"backTasks\">← All tasks</button></div><div class=\"notice\">Your submission is reviewed before any reward is credited. Choose carefully. Do not include personal or payment details in your answers.</div><section class=\"surface surface-pad\" style=\"margin-top:16px\"><div class=\"metric-label\">Potential task reward</div><div class=\"metric-value green\">'+fmt(t.reward_ugx)+'</div><div class=\"muted tiny\">10-second minimum review time applies.</div></section><div id=\"questionList\">'+qs.map((q,i)=>'<section class=\"surface surface-pad\" style=\"margin-top:15px\"><div class=\"eyebrow\">QUESTION '+(i+1)+'</div><h3 style=\"margin-top:8px\">'+esc(q.q||q.prompt||\"Compare these responses\")+'</h3><div class=\"response\"><span class=\"tag blue\">RESPONSE A</span><p>'+esc(q.a||q.response_a||\"\")+'</p></div><div class=\"response\"><span class=\"tag\">RESPONSE B</span><p>'+esc(q.b||q.response_b||\"\")+'</p></div><div class=\"choice-row\">'+[['A','Response A is much better'],['TIE','Tie'],['B','Response B is much better']].map(x=>'<button class=\"choice\" data-q=\"'+i+'\" data-choice=\"'+x[0]+'\">'+x[1]+'</button>').join(\"\")+'</div><div class=\"filters\" style=\"margin:10px 0 0\"><span class=\"muted tiny\" style=\"align-self:center\">Quick feedback:</span>'+[\"Accurate\",\"Natural Luganda\",\"Hallucination\"].map(tag=>'<button class=\"filter\" data-feedback=\"'+i+'\" data-tag=\"'+tag+'\">'+tag+'</button>').join(\"\")+'</div></section>').join(\"\")+'</div><div style=\"display:flex;justify-content:flex-end;margin-top:18px\"><button class=\"btn btn-primary\" id=\"submitTask\">Submit for review →</button></div>';document.getElementById(\"backTasks\").onclick=()=>{state.task=null;history.replaceState({},\"\",\"/tasks\");renderTasks()};document.querySelectorAll(\"[data-choice]\").forEach(b=>b.onclick=()=>{state.answers[b.dataset.q]=state.answers[b.dataset.q]||{};state.answers[b.dataset.q].choice=b.dataset.choice;document.querySelectorAll('[data-q=\"'+b.dataset.q+'\"]').forEach(x=>x.classList.toggle(\"selected\",x===b))});document.querySelectorAll(\"[data-tag]\").forEach(b=>b.onclick=()=>{state.answers[b.dataset.feedback]=state.answers[b.dataset.feedback]||{};state.answers[b.dataset.feedback].feedback=b.dataset.tag;b.classList.toggle(\"active\")});document.getElementById(\"submitTask\").onclick=submitTask;}\nasync function submitTask(){const t=state.task;let qs=[];try{qs=JSON.parse(t.questions_json||\"[]\")}catch{};const answers=qs.map((q,i)=>({question:i,choice:state.answers[i]?.choice,feedback:state.answers[i]?.feedback||null}));if(answers.some(a=>![\"A\",\"B\",\"TIE\"].includes(a.choice))){toast(\"Please answer every comparison.\");return}const btn=document.getElementById(\"submitTask\");btn.disabled=true;try{await post(\"/api/submissions\",{surveyId:t.id,answers,attemptId:state.attemptId});toast(\"✦ \"+fmt(t.reward_ugx)+\" submitted for review — not yet earned.\");state.task=null;state.attemptId=null;history.replaceState({},\"\",\"/tasks\");await loadData();renderTasks();}catch(e){toast(e.message);btn.disabled=false;}}\nfunction ledgerRows(rows){if(!rows.length)return '<div class=\"empty\">No transactions yet. Approved rewards will appear here.</div>';return '<div class=\"table-wrap\"><table class=\"ledger\"><thead><tr><th>Date</th><th>Activity</th><th>Reference</th><th>Amount</th><th>Status</th></tr></thead><tbody>'+rows.map((x,i)=>'<tr class=\"receipt-row\" tabindex=\"0\" role=\"button\" data-receipt=\"'+i+'\"><td>'+esc(x.created_at?new Date(x.created_at).toLocaleString():\"—\")+'</td><td><strong>'+esc(String(x.type||x.transaction_type||\"Activity\").replace(/_/g,\" \"))+'</strong><div class=\"muted tiny\">'+esc(x.details||\"\")+'</div></td><td class=\"muted mono\">'+esc(x.reference||\"—\")+'</td><td style=\"font-weight:800;color:'+(x.type===\"withdrawal\"?\"var(--text)\":\"var(--green)\")+'\">'+(x.type===\"withdrawal\"?\"−\":\"+\")+fmt(x.amount_ugx)+'</td><td>'+statusTag(x.status,x.type)+'</td></tr>').join(\"\")+'</tbody></table></div>';}\nfunction showReceipt(item){\n const root=document.getElementById(\"modalRoot\"),reference=item.reference||\"Not assigned\",date=item.created_at?new Date(item.created_at).toLocaleString(\"en-UG\"):\"Not available\",type=String(item.type||\"Activity\").replace(/_/g,\" \"),amount=(item.type||\"\").toLowerCase()===\"withdrawal\"?\"−\":\"+\",text=[\"TrainAI.ug transaction receipt\",\"Activity: \"+type,\"Reference: \"+reference,\"Amount: \"+amount+fmt(item.amount_ugx),\"Status: \"+(item.status||\"pending\"),\"Date: \"+date,\"Details: \"+(item.details||\"Not supplied\"),\"Note: A withdrawal request receipt is not proof of a completed Mobile Money transfer.\"].join(\"\\n\");\n root.innerHTML='<div class=\"modal-backdrop\" id=\"receiptBackdrop\"><section class=\"modal\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"receiptTitle\"><div style=\"display:flex;justify-content:space-between;align-items:center\"><h2 id=\"receiptTitle\">Transaction receipt</h2><button class=\"btn btn-quiet\" id=\"receiptClose\" type=\"button\">Close ×</button></div><div class=\"metric-value\">'+amount+fmt(item.amount_ugx)+'</div><div class=\"receipt-detail\"><span>Activity</span><strong>'+esc(type)+'</strong></div><div class=\"receipt-detail\"><span>Reference / gateway ID</span><strong class=\"mono\">'+esc(reference)+'</strong></div><div class=\"receipt-detail\"><span>Status</span><strong>'+statusTag(item.status,item.type)+'</strong></div><div class=\"receipt-detail\"><span>Date</span><strong>'+esc(date)+'</strong></div><div class=\"receipt-detail\"><span>Details</span><strong>'+esc(item.details||\"No additional details supplied\")+'</strong></div><div class=\"notice\" style=\"margin-top:14px\">This receipt displays the reference stored by TrainAI. A pending withdrawal request is not proof of a completed Mobile Money transfer.</div><button class=\"btn btn-primary\" id=\"downloadReceipt\" type=\"button\" style=\"width:100%;margin-top:16px\">↓ Download receipt</button></section></div>';\n const close=()=>root.innerHTML=\"\";document.getElementById(\"receiptClose\").onclick=close;document.getElementById(\"receiptBackdrop\").onclick=e=>{if(e.target.id===\"receiptBackdrop\")close()};document.getElementById(\"downloadReceipt\").onclick=()=>{const blob=new Blob([text],{type:\"text/plain;charset=utf-8\"}),url=URL.createObjectURL(blob),a=document.createElement(\"a\");a.href=url;a.download=\"trainai-receipt-\"+String(reference).replace(/[^a-z0-9_-]/gi,\"-\")+\".txt\";a.click();URL.revokeObjectURL(url);toast(\"Receipt downloaded.\")};\n}\nfunction renderStatements(){\n const opts=[\"All\",\"Completed\",\"Pending\",\"Failed\"],from=state.ledgerFrom,to=state.ledgerTo,needle=String(state.ledgerSearch||\"\").trim().toLowerCase();\n const rows=state.ledger.filter(x=>{\n  const status=String(x.status||\"pending\").toLowerCase(),isDone=[\"completed\",\"approved\",\"paid\"].includes(status),isFailed=[\"failed\",\"rejected\",\"error\"].includes(status),isPending=!isDone&&!isFailed;\n  if(state.ledgerFilter===\"Completed\"&&!isDone)return false;if(state.ledgerFilter===\"Pending\"&&!isPending)return false;if(state.ledgerFilter===\"Failed\"&&!isFailed)return false;\n  const date=String(x.created_at||\"\").slice(0,10);if(from&&date<from)return false;if(to&&date>to)return false;\n  const hay=[x.type,x.status,x.reference,x.details,x.amount_ugx].join(\" \").toLowerCase();return !needle||hay.includes(needle);\n });\n view.innerHTML=shellHead(\"ACCOUNT ACTIVITY\",\"Statements & transactions\",\"Search your ledger, filter by status and open any transaction to inspect its stored reference and download a receipt.\")+\n '<div class=\"filters\">'+opts.map(o=>'<button class=\"filter '+(state.ledgerFilter===o?'active':'')+'\" data-ledger=\"'+o+'\">'+o+'</button>').join(\"\")+'</div>'+\n '<div class=\"statement-tools\"><input id=\"ledgerSearch\" type=\"search\" value=\"'+esc(state.ledgerSearch)+'\" placeholder=\"Search activity, reference or amount…\" aria-label=\"Search transactions\"><input id=\"ledgerFrom\" type=\"date\" value=\"'+esc(from)+'\" aria-label=\"From date\"><input id=\"ledgerTo\" type=\"date\" value=\"'+esc(to)+'\" aria-label=\"To date\"></div>'+\n '<section class=\"surface surface-pad\"><div style=\"display:flex;justify-content:space-between;gap:10px;align-items:center;margin-bottom:12px\"><strong style=\"font-size:12px\">'+rows.length+' transaction'+(rows.length===1?\"\":\"s\")+'</strong><button id=\"clearLedgerFilters\" class=\"btn btn-quiet\" type=\"button\">Clear filters</button></div>'+ledgerRows(rows)+'</section><p class=\"footer-note\">References are shown exactly as stored. TrainAI does not display a payment-gateway transaction hash unless the gateway supplies one. A withdrawal marked pending or processing is not a completed transfer.</p>';\n document.querySelectorAll(\"[data-ledger]\").forEach(b=>b.onclick=()=>{state.ledgerFilter=b.dataset.ledger;renderStatements()});\n const search=document.getElementById(\"ledgerSearch\");search.oninput=()=>{const pos=search.selectionStart;state.ledgerSearch=search.value;renderStatements();const next=document.getElementById(\"ledgerSearch\");next.focus();next.setSelectionRange(pos,pos)};\n document.getElementById(\"ledgerFrom\").onchange=e=>{state.ledgerFrom=e.target.value;renderStatements()};document.getElementById(\"ledgerTo\").onchange=e=>{state.ledgerTo=e.target.value;renderStatements()};\n document.getElementById(\"clearLedgerFilters\").onclick=()=>{state.ledgerFilter=\"All\";state.ledgerSearch=\"\";state.ledgerFrom=\"\";state.ledgerTo=\"\";renderStatements()};\n document.querySelectorAll(\"[data-receipt]\").forEach(row=>{const open=()=>showReceipt(rows[Number(row.dataset.receipt)]);row.onclick=open;row.onkeydown=e=>{if(e.key===\"Enter\"||e.key===\" \"){e.preventDefault();open()}}});\n}\nasync function renderSupport(){view.innerHTML=shellHead(\"HELP CENTER\",\"How can we help?\",\"Ask about your account, task reviews, bonus eligibility or withdrawal requests.\")+'<section class=\"grid two\"><div class=\"surface surface-pad\"><h2>Create a support ticket</h2><form id=\"ticketForm\"><div class=\"field\"><label>Subject</label><input id=\"ticketSubject\" required minlength=\"4\" maxlength=\"120\" placeholder=\"What do you need help with?\"></div><div class=\"field\"><label>Message</label><textarea id=\"ticketMessage\" required minlength=\"10\" maxlength=\"3000\" placeholder=\"Explain what happened. Do not include your password or PIN.\"></textarea></div><button class=\"btn btn-primary\" type=\"submit\">Send ticket</button></form></div><div class=\"surface surface-pad\"><h2>Common questions</h2><div class=\"faq\"><details><summary>Why is my task in review?</summary><p>Every submission is checked before a reward is credited. Pending submissions do not count toward the bonus.</p></details><details><summary>How do I check a payout?</summary><p>Open Statements to view the latest status and reference. A pending request is not a transfer confirmation.</p></details><details><summary>How do I unlock my bonus?</summary><p>Complete three tasks that are approved by the review team.</p></details></div></div></section><section class=\"surface surface-pad\" style=\"margin-top:18px\"><h2>Your support tickets</h2><div id=\"ticketList\" class=\"muted small\">Loading…</div></section>';document.getElementById(\"ticketForm\").onsubmit=async e=>{e.preventDefault();try{await post(\"/api/support\",{subject:document.getElementById(\"ticketSubject\").value.trim(),message:document.getElementById(\"ticketMessage\").value.trim()});toast(\"Support ticket submitted.\");document.getElementById(\"ticketForm\").reset();await loadTickets()}catch(x){toast(x.message)}};await loadTickets();}\nasync function loadTickets(){const el=document.getElementById(\"ticketList\");if(!el)return;try{const d=await json(\"/api/support\");const rows=d.tickets||[];el.innerHTML=rows.length?rows.map(t=>'<div style=\"padding:12px 0;border-bottom:1px solid var(--line)\"><strong>'+esc(t.subject)+'</strong><span class=\"right\">'+statusTag(t.ticket_status)+'</span><p class=\"muted tiny\">'+esc(t.created_at)+'</p><p class=\"small\">'+esc(t.message)+'</p></div>').join(\"\"):'No support tickets yet.'}catch(e){el.textContent=e.message}}\nasync function renderProfile(){\n const u=state.user||{};\n const lockIcon='<svg class=\"gem-lock\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"5\" y=\"10\" width=\"14\" height=\"11\" rx=\"2\"/><path d=\"M8 10V7a4 4 0 0 1 8 0v3\"/></svg>';\n const row=(label,value)=>'<div class=\"gem-profile-row\"><div><span class=\"gem-row-label\">'+label+'</span><strong class=\"gem-row-value\">'+esc(value||\"Not provided\")+'</strong></div>'+lockIcon+'</div>';\n const carrier=u.payout_network||\"\";\n view.innerHTML='<div class=\"gem-settings\">'+\n '<header class=\"gem-page-intro\"><div><span class=\"gem-kicker\"><span class=\"gem-kicker-dot\"></span> YOUR WORKSPACE</span><h1>Settings</h1><p>Manage your account and keep your withdrawals going to the right place.</p></div><div class=\"gem-avatar\" aria-hidden=\"true\">'+esc((u.full_name||\"T\").trim().slice(0,1).toUpperCase())+'</div></header>'+\n '<div class=\"gem-account-strip\"><div class=\"gem-strip-icon\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M12 3 14.5 9.5 21 12l-6.5 2.5L12 21l-2.5-6.5L3 12l6.5-2.5L12 3Z\"/></svg></div><div><strong>Your account, in one place</strong><span>Your profile is protected. Update your payout destination below when needed.</span></div><span class=\"gem-secure-pill\"><span></span> Secure</span></div>'+\n '<div class=\"gem-settings-grid\">'+\n '<section class=\"gem-card gem-profile-card\"><div class=\"gem-card-heading\"><div class=\"gem-card-icon gem-icon-violet\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"8\" r=\"3.5\"/><path d=\"M5 20c.5-3.3 3.2-5.5 7-5.5s6.5 2.2 7 5.5\"/></svg></div><div><h2>Profile details</h2><p>Your verified account information</p></div></div>'+\n '<div class=\"gem-profile-rows\">'+row(\"Full name\",u.full_name)+row(\"Email address\",u.email)+row(\"Registration phone\",u.phone_number)+'</div>'+\n '<div class=\"gem-card-bottom\"><span><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M12 3 20 7v5c0 5-3.4 8-8 9-4.6-1-8-4-8-9V7l8-4Z\"/><path d=\"m9 12 2 2 4-4\"/></svg> Profile information is read-only</span><button class=\"gem-text-button\" id=\"logoutButton\" type=\"button\">Sign out</button></div></section>'+\n '<section class=\"gem-card gem-payout-card\"><div class=\"gem-card-heading\"><div class=\"gem-card-icon gem-icon-blue\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"3\" y=\"5\" width=\"18\" height=\"14\" rx=\"3\"/><path d=\"M3 10h18M7 15h4\"/></svg></div><div><h2>Withdrawal destination</h2><p>Mobile Money account for your rewards</p></div></div>'+\n '<form id=\"payoutForm\" class=\"gem-payout-form\"><div class=\"gem-field\"><label for=\"payoutName\">Account holder name</label><input id=\"payoutName\" required maxlength=\"120\" autocomplete=\"name\" placeholder=\"Name registered with your provider\" value=\"'+esc(u.payout_name||\"\")+'\" '+(u.payout_locked?'disabled':'')+'></div>'+\n '<div class=\"gem-field\"><label for=\"payoutNetwork\">Mobile Money network</label><div class=\"gem-network-wrap\"><span id=\"carrierDot\" class=\"gem-carrier '+(carrier===\"MTN\"?\"gem-mtn\":carrier===\"AIRTEL\"?\"gem-airtel\":\"gem-no-carrier\")+'\" aria-hidden=\"true\"></span><select id=\"payoutNetwork\" '+(u.payout_locked?'disabled':'')+'><option value=\"\">Choose your network</option><option value=\"MTN\" '+(carrier===\"MTN\"?\"selected\":\"\")+'>MTN MoMo</option><option value=\"AIRTEL\" '+(carrier===\"AIRTEL\"?\"selected\":\"\")+'>Airtel Money</option></select><svg class=\"gem-chevron\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"m7 10 5 5 5-5\"/></svg></div></div>'+\n '<div class=\"gem-field\"><label for=\"payoutNumber\">Mobile Money number</label><input id=\"payoutNumber\" required inputmode=\"tel\" autocomplete=\"tel\" placeholder=\"+256 7XX XXX XXX\" value=\"'+esc(u.payout_number||\"\")+'\" '+(u.payout_locked?'disabled':'')+'><span class=\"gem-field-help\">Use the number registered with your selected network.</span></div>'+\n (u.payout_locked?'<div class=\"gem-status gem-status-success\"><span class=\"gem-status-icon\">✓</span><div><strong>Your payout account is locked</strong><p>Your saved destination is protected. Contact support if it needs correction.</p></div></div>':'<div class=\"gem-status gem-status-warning\"><svg class=\"gem-status-icon\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M12 3 22 20H2L12 3Z\"/><path d=\"M12 9v5m0 3h.01\"/></svg><div><strong>Check your details before saving</strong><p>Once locked, payout details cannot be edited here. Make sure the account name and number are correct.</p></div></div><button class=\"gem-save-button\" type=\"submit\"><span>Save and lock payout account</span><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M5 12h14m-6-6 6 6-6 6\"/></svg></button>')+\n '</form></section></div>'+\n '<footer class=\"gem-privacy-note\"><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><rect x=\"4\" y=\"10\" width=\"16\" height=\"11\" rx=\"2\"/><path d=\"M8 10V7a4 4 0 0 1 8 0v3\"/></svg><span>TrainAI will never ask for your Mobile Money PIN or one-time password.</span></footer></div>';\n document.getElementById(\"logoutButton\").onclick=logout;\n const network=document.getElementById(\"payoutNetwork\"),dot=document.getElementById(\"carrierDot\");\n if(network&&dot)network.onchange=()=>{dot.className=\"gem-carrier \"+(network.value===\"MTN\"?\"gem-mtn\":network.value===\"AIRTEL\"?\"gem-airtel\":\"gem-no-carrier\")};\n const form=document.getElementById(\"payoutForm\");\n if(!u.payout_locked)form.onsubmit=async e=>{e.preventDefault();if(!confirm(\"Lock this payout name, network and number? You will need support to change them later.\"))return;try{await post(\"/api/profile\",{payout_name:document.getElementById(\"payoutName\").value.trim(),payout_network:document.getElementById(\"payoutNetwork\").value,payout_number:document.getElementById(\"payoutNumber\").value.trim()});await loadData();toast(\"Payout account saved and locked.\");renderProfile()}catch(x){toast(x.message)}};\n}\nasync function renderReferrals(){const d=await json(\"/api/referrals\"),count=Number(d.referral_count||0),link=location.origin+\"/auth?ref=\"+encodeURIComponent(d.referral_code||\"\"),progress=Math.min(100,Math.round(count/5*100));view.innerHTML=shellHead(\"INVITE OTHERS\",\"Grow the TrainAI community\",\"Share your invite link. Referral tracking is informational; referral rewards are not currently enabled.\")+'<section class=\"surface surface-pad\" style=\"max-width:760px\"><div class=\"metric-label\">Your referral code</div><div class=\"metric-value blue\">'+esc(d.referral_code||\"Not available\")+'</div><div class=\"field\"><label for=\"refLink\">Your personal invite link</label><input id=\"refLink\" readonly value=\"'+esc(link)+'\"></div><button class=\"btn btn-primary\" id=\"copyRef\" type=\"button\">Copy invite link</button><div class=\"muted-line\"></div><div style=\"display:flex;justify-content:space-between;gap:10px;align-items:end\"><div><div class=\"metric-label\">Registered referrals</div><div class=\"metric-value\">'+count+'</div></div><span class=\"tag blue\">'+progress+'% to 5 registrations</span></div><div class=\"referral-progress\"><span style=\"width:'+progress+'%\"></span></div><p class=\"muted small\">The bar is a community activity milestone only, not a paid tier. The current API returns registered referral totals; it does not expose separate active or pending referral statuses.</p><div class=\"notice\" style=\"margin-top:14px\">No referral commission or bonus is promised or credited at this time.</div></section>';document.getElementById(\"copyRef\").onclick=async()=>{try{await navigator.clipboard.writeText(link);toast(\"Invite link copied.\")}catch{const input=document.getElementById(\"refLink\");input.select();toast(\"Select and copy your invite link.\")}};}\nfunction openWithdraw(){\n const u=state.user||{},bal=Number(u.available_balance_ugx||0),root=document.getElementById(\"modalRoot\");\n if(bal<MIN_PAYOUT){toast(\"You need at least 25,000 UGX available to request a withdrawal.\");return}\n if(!u.payout_locked||!u.payout_number||!u.payout_network){toast(\"Save and lock your Mobile Money payout account in Settings first.\");return}\n const network=String(u.payout_network).toUpperCase(),phone=String(u.payout_number),name=String(u.payout_name||\"Name not supplied\");\n const digits=phone.replace(/\\D/g,\"\").replace(/^256/,\"\").replace(/^0/,\"\"),prefix=digits.slice(0,2);\n const detected=[\"77\",\"78\",\"76\",\"39\"].includes(prefix)?\"MTN\":[\"70\",\"75\",\"74\"].includes(prefix)?\"AIRTEL\":\"UNKNOWN\";\n if(detected!==network){toast(\"Your saved network does not match your phone number prefix. Contact Support before withdrawing.\");return}\n const carrierClass=network===\"MTN\"?\"mtn\":\"airtel\",carrierName=network===\"MTN\"?\"MTN MoMo\":\"Airtel Money\";\n let step=1,amount=MIN_PAYOUT,submitting=false,showBalance=false,receipt=null,lastFocus=document.activeElement;\n const money=n=>Number(n||0).toLocaleString(\"en-UG\")+\" UGX\";\n const publicRef=id=>\"#WDL-\"+String(id||\"\").replace(/-/g,\"\").toUpperCase();\n let onKey=null;const close=()=>{root.innerHTML=\"\";document.body.style.overflow=\"\";if(onKey)document.removeEventListener(\"keydown\",onKey);if(lastFocus&&lastFocus.focus)lastFocus.focus()};\n const shell=(content)=>'<div class=\"checkout-backdrop\" id=\"checkoutBackdrop\"><section class=\"checkout-sheet\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"checkoutTitle\" aria-describedby=\"checkoutDescription\" tabindex=\"-1\"><div class=\"checkout-top\"><div><div class=\"checkout-kicker\">TrainAI · Mobile Money</div><h2 class=\"checkout-title\" id=\"checkoutTitle\">'+(step===1?\"Withdraw funds\":step===2?\"Review your request\":\"Request received\")+'</h2><p class=\"muted small\" id=\"checkoutDescription\">'+(step===1?\"Choose an amount and confirm your saved payout destination.\":step===2?\"Check every detail before submitting.\":\"Your withdrawal request has been recorded.\")+'</p></div><button type=\"button\" class=\"btn btn-quiet\" id=\"checkoutClose\" aria-label=\"Close withdrawal checkout\">×</button></div><div class=\"checkout-steps\" aria-label=\"Checkout progress\"><span class=\"'+(step>=1?\"active\":\"\")+'\"></span><span class=\"'+(step>=2?\"active\":\"\")+'\"></span><span class=\"'+(step>=3?\"active\":\"\")+'\"></span></div>'+content+'</section></div>';\n const bindClose=()=>{const closeBtn=document.getElementById(\"checkoutClose\");closeBtn.onclick=close;document.getElementById(\"checkoutBackdrop\").onclick=e=>{if(e.target.id===\"checkoutBackdrop\"&&!submitting)close()};};\n const renderAmount=()=>{\n  step=1;\n  const valid=Number.isSafeInteger(amount)&&amount>=MIN_PAYOUT&&amount<=bal;\n  root.innerHTML=shell('<div class=\"checkout-balance\"><div class=\"checkout-balance-label\"><span>Available balance</span><button type=\"button\" class=\"checkout-eye\" id=\"balanceEye\" aria-label=\"'+(showBalance?\"Hide\":\"Show\")+' available balance\">'+(showBalance?\"◉ Hide\":\"👁️ Show\")+'</button></div><div class=\"checkout-balance-value\" id=\"balanceValue\">'+(showBalance?money(bal):\"•••••• UGX\")+'</div></div><form id=\"checkoutAmountForm\" novalidate><div class=\"checkout-field\"><label for=\"checkoutAmount\">Withdrawal amount (UGX)</label><input class=\"checkout-input\" id=\"checkoutAmount\" type=\"number\" inputmode=\"numeric\" min=\"'+MIN_PAYOUT+'\" max=\"'+bal+'\" step=\"1\" value=\"'+amount+'\" aria-describedby=\"checkoutAmountHint checkoutError\" required><div class=\"muted tiny\" id=\"checkoutAmountHint\">Minimum 25,000 UGX · Maximum '+money(bal)+'</div><div class=\"checkout-quick\"><button type=\"button\" class=\"checkout-chip\" data-amount=\"'+MIN_PAYOUT+'\" aria-pressed=\"'+(amount===MIN_PAYOUT)+'\">25,000 UGX</button><button type=\"button\" class=\"checkout-chip\" data-amount=\"50000\" '+(bal<50000?\"disabled\":\"\")+' aria-pressed=\"'+(amount===50000)+'\">50,000 UGX</button><button type=\"button\" class=\"checkout-chip\" data-amount=\"'+bal+'\" aria-pressed=\"'+(amount===bal)+'\">Max</button></div><div class=\"checkout-error\" id=\"checkoutError\" role=\"alert\"></div></div><div class=\"checkout-field\"><label>Locked payout destination</label><div class=\"checkout-destination\"><div class=\"checkout-destination-head\"><span class=\"checkout-carrier '+carrierClass+'\">'+carrierName+'</span><span class=\"checkout-lock\">✓ SAVED & LOCKED</span></div><div class=\"checkout-destination-name\">'+esc(name)+'</div><div class=\"checkout-destination-number\">'+esc(phone)+'</div></div></div><div class=\"checkout-breakdown\" aria-live=\"polite\"><div class=\"checkout-breakdown-row\"><span>Withdrawal amount</span><strong id=\"breakAmount\">'+money(amount)+'</strong></div><div class=\"checkout-breakdown-row\"><span>Platform fee</span><strong>0 UGX</strong></div><div class=\"checkout-breakdown-row total\"><span>Net you receive</span><strong id=\"breakNet\">'+money(amount)+'</strong></div></div><div class=\"checkout-notice\">Manual payout review: this request is queued for administrator review. No Mobile Money transfer is sent automatically.</div><div class=\"checkout-actions\"><button class=\"checkout-btn primary\" id=\"checkoutContinue\" type=\"submit\" '+(!valid?\"disabled\":\"\")+'>Continue to review <span aria-hidden=\"true\">→</span></button></div></form>');\n  bindClose();\n  const input=document.getElementById(\"checkoutAmount\"),err=document.getElementById(\"checkoutError\"),next=document.getElementById(\"checkoutContinue\");\n  const update=()=>{amount=input.value===\"\"?NaN:Number(input.value);const ok=Number.isSafeInteger(amount)&&amount>=MIN_PAYOUT&&amount<=bal;document.getElementById(\"breakAmount\").textContent=Number.isFinite(amount)?money(amount):\"—\";document.getElementById(\"breakNet\").textContent=Number.isFinite(amount)?money(amount):\"—\";err.textContent=ok?\"\":amount<MIN_PAYOUT?\"Minimum withdrawal is 25,000 UGX.\":amount>bal?\"Amount exceeds your available balance.\":\"Enter a whole amount in UGX.\";next.disabled=!ok;document.querySelectorAll(\"[data-amount]\").forEach(b=>b.setAttribute(\"aria-pressed\",String(Number(b.dataset.amount)===amount)))};\n  input.oninput=update;\n  document.querySelectorAll(\"[data-amount]\").forEach(b=>b.onclick=()=>{amount=Number(b.dataset.amount);input.value=String(amount);update()});\n  document.getElementById(\"balanceEye\").onclick=()=>{showBalance=!showBalance;document.getElementById(\"balanceValue\").textContent=showBalance?money(bal):\"•••••• UGX\";document.getElementById(\"balanceEye\").textContent=showBalance?\"◉ Hide\":\"👁️ Show\";document.getElementById(\"balanceEye\").setAttribute(\"aria-label\",(showBalance?\"Hide\":\"Show\")+\" available balance\")};\n  document.getElementById(\"checkoutAmountForm\").onsubmit=e=>{e.preventDefault();update();if(!next.disabled)renderReview()};\n  document.getElementById(\"checkoutAmount\").focus();\n };\n const renderReview=()=>{\n  step=2;\n  root.innerHTML=shell('<div class=\"checkout-review\"><div class=\"muted tiny\">YOU ARE REQUESTING</div><div class=\"checkout-review-amount\">'+money(amount)+'</div><div class=\"checkout-review-row\"><span>Payout account name</span><strong>'+esc(name)+'</strong></div><div class=\"checkout-review-row\"><span>Carrier</span><strong><span class=\"checkout-carrier '+carrierClass+'\">'+carrierName+'</span></strong></div><div class=\"checkout-review-row\"><span>Phone number</span><strong>'+esc(phone)+'</strong></div><div class=\"checkout-review-row\"><span>Platform fee</span><strong>0 UGX</strong></div><div class=\"checkout-review-row\"><span>Net you receive</span><strong style=\"color:#81c995\">'+money(amount)+'</strong></div></div><div class=\"checkout-notice\">Security reminder: verify your number carefully. TrainAI will never ask for your Mobile Money PIN or one-time password.</div><div class=\"checkout-actions\"><button class=\"checkout-btn secondary\" type=\"button\" id=\"checkoutEdit\">← Edit details</button><button class=\"checkout-btn primary\" type=\"button\" id=\"checkoutConfirm\">Confirm & Request Payout</button></div><div class=\"checkout-error\" id=\"checkoutError\" role=\"alert\"></div>');\n  bindClose();\n  document.getElementById(\"checkoutEdit\").onclick=renderAmount;\n  document.getElementById(\"checkoutConfirm\").onclick=submit;\n };\n const renderReceipt=async d=>{\n  step=3;receipt={amount,network,carrierName,phone,name,reference:d.reference||publicRef(d.withdrawalId),createdAt:d.createdAt||new Date().toISOString(),status:d.status||\"pending\"};\n  root.innerHTML=shell('<div class=\"checkout-success-mark\" aria-hidden=\"true\">✓</div><h3 style=\"font-size:19px;margin:0 0 5px\">Request queued for review</h3><p class=\"muted small\">Your withdrawal request was saved. This is not a Mobile Money transfer confirmation.</p><div class=\"checkout-review\"><div class=\"checkout-review-row\"><span>Reference ID</span><strong>'+esc(receipt.reference)+'</strong></div><div class=\"checkout-review-row\"><span>Amount</span><strong style=\"color:#81c995\">'+money(amount)+'</strong></div><div class=\"checkout-review-row\"><span>Destination</span><strong>'+esc(carrierName+\" · \"+phone)+'</strong></div><div class=\"checkout-review-row\"><span>Requested</span><strong>'+esc(new Date(receipt.createdAt).toLocaleString(\"en-UG\"))+'</strong></div><div class=\"checkout-review-row\"><span>Status</span><strong><span class=\"checkout-carrier\" style=\"color:#fdd663;border-color:#8b7735;background:rgba(253,214,99,.08)\">Queued for Review</span></strong></div></div><div class=\"checkout-actions\"><button class=\"checkout-btn secondary\" id=\"copyCheckoutReceipt\" type=\"button\">Copy receipt details</button><button class=\"checkout-btn primary\" id=\"viewCheckoutStatements\" type=\"button\">View in Statements</button></div>');\n  bindClose();\n  document.getElementById(\"copyCheckoutReceipt\").onclick=async()=>{const text=[\"TrainAI.ug withdrawal receipt\", \"Reference: \"+receipt.reference,\"Amount: \"+money(amount),\"Payout name: \"+name,\"Carrier: \"+carrierName,\"Phone: \"+phone,\"Platform fee: 0 UGX\",\"Net: \"+money(amount),\"Requested: \"+new Date(receipt.createdAt).toLocaleString(\"en-UG\"),\"Status: Queued for Review\",\"This is a request receipt, not proof of a completed Mobile Money transfer.\"].join(\"\\n\");try{await navigator.clipboard.writeText(text);toast(\"Receipt details copied.\")}catch{toast(\"Clipboard unavailable. Please copy the reference from this screen.\")}};\n  document.getElementById(\"viewCheckoutStatements\").onclick=async()=>{close();await loadData();navigate(\"/statements\")};\n  await loadData();\n };\n const submit=async()=>{\n  if(submitting)return;\n  submitting=true;const btn=document.getElementById(\"checkoutConfirm\"),err=document.getElementById(\"checkoutError\");document.getElementById(\"checkoutClose\").disabled=true;btn.disabled=true;btn.innerHTML='<span class=\"checkout-spin\" aria-hidden=\"true\"></span>Submitting…';err.textContent=\"\";\n  try{const d=await post(\"/api/withdraw\",{amount,network,phone});submitting=false;await renderReceipt(d)}\n  catch(e){submitting=false;document.getElementById(\"checkoutClose\").disabled=false;btn.disabled=false;btn.textContent=\"Confirm & Request Payout\";err.textContent=e.message||\"We could not submit your request. Please try again.\"}\n };\n root.innerHTML=shell(\"\");\n document.body.style.overflow=\"hidden\";\n renderAmount();\n onKey=e=>{if(e.key===\"Escape\"&&!submitting){close();document.removeEventListener(\"keydown\",onKey)}if(e.key===\"Tab\"){const panel=root.querySelector('[role=\"dialog\"]');if(!panel)return;const focusables=[...panel.querySelectorAll('button:not(:disabled),input:not(:disabled),a[href]')];if(!focusables.length)return;const first=focusables[0],last=focusables[focusables.length-1];if(e.shiftKey&&document.activeElement===first){e.preventDefault();last.focus()}else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first.focus()}}};\n document.addEventListener(\"keydown\",onKey);\n\n}\nasync function logout(){try{await post(\"/api/logout\",{})}catch{}state.user=null;state.authenticated=false;navigate(\"/\");}\nasync function render(){const route=activeRoute();state.route=route;document.body.classList.toggle(\"home-light\",route===\"/\" );updateNav();if(route===\"/\"||route===\"/index.html\"){renderHome();return}if(route===\"/auth\"||route===\"/register\"||route===\"/login\"){if(state.authenticated){navigate(\"/dashboard\");return}renderAuth();return}if(!state.authenticated){navigate(\"/auth\");return}if(route===\"/dashboard\"){renderDashboard();return}if(route===\"/tasks\"||route===\"/survey\"){renderTasks();return}if(route===\"/statements\"||route===\"/wallet\"){renderStatements();return}if(route===\"/support\"){await renderSupport();return}if(route===\"/profile\"||route===\"/settings\"){renderProfile();return}if(route===\"/referrals\"){await renderReferrals();return}renderDashboard();}\nfunction navigate(path){history.pushState({},\"\",path);render();window.scrollTo(0,0)}\ndocument.addEventListener(\"click\",e=>{const a=e.target.closest(\"a[href^='/']\");if(!a||a.target||e.metaKey||e.ctrlKey||e.shiftKey)return;const href=a.getAttribute(\"href\");if(href.startsWith(\"/#\"))return;e.preventDefault();const url=new URL(href,location.origin);history.pushState({},\"\",url.pathname+url.search+url.hash);render();window.scrollTo(0,0)});\nwindow.addEventListener(\"popstate\",render);\nconst sidebarToggle=document.getElementById(\"sidebarToggle\");if(sidebarToggle)sidebarToggle.onclick=()=>{const collapsed=document.getElementById(\"sidebar\").classList.toggle(\"collapsed\");document.querySelector(\".main\").classList.toggle(\"expanded\",collapsed);sidebarToggle.setAttribute(\"aria-label\",collapsed?\"Expand navigation\":\"Collapse navigation\")};const supportHeader=document.getElementById(\"supportHeader\");if(supportHeader)supportHeader.onclick=()=>document.getElementById(\"chatDrawer\").classList.toggle(\"hidden\");document.getElementById(\"chatClose\").onclick=()=>document.getElementById(\"chatDrawer\").classList.add(\"hidden\");document.getElementById(\"quickTicketForm\").onsubmit=async e=>{e.preventDefault();try{await post(\"/api/support\",{subject:document.getElementById(\"quickTicketSubject\").value.trim(),message:document.getElementById(\"quickTicketMessage\").value.trim()});document.getElementById(\"quickTicketForm\").reset();toast(\"Support ticket sent. Your account ID was attached automatically.\");}catch(x){toast(x.message)}};document.querySelectorAll(\"[data-help]\").forEach(b=>b.onclick=async()=>{const q=b.dataset.help,answer=document.getElementById(\"chatAnswer\"),ticket=document.getElementById(\"quickTicketForm\");answer.innerHTML=\"\";ticket.classList.add(\"hidden\");if(q===\"Check my payout status\"){answer.textContent=\"Checking your latest payout request…\";if(state.authenticated)await loadData();const payouts=state.ledger.filter(x=>[\"withdrawal\",\"withdrawal_request\",\"payout\"].includes(String(x.type||x.transaction_type||\"\").toLowerCase())).sort((a,b)=>new Date(b.created_at||0)-new Date(a.created_at||0));const latest=payouts[0];if(!state.authenticated){answer.textContent=\"Sign in to view payout activity linked to your account.\";}else if(!latest){answer.innerHTML='<strong>No payout requests yet.</strong><p class=\"muted small\">When you submit a withdrawal request, its latest review status will appear here.</p>';}else{const date=latest.created_at?new Date(latest.created_at).toLocaleString(\"en-UG\"):\"Date not available\";answer.innerHTML='<div class=\"payout-status-card\"><div class=\"muted tiny\">LATEST PAYOUT REQUEST</div><div class=\"payout-status-title\">'+statusTag(latest.status,latest.type||\"withdrawal\")+'</div><strong>'+fmt(latest.amount_ugx)+'</strong><div class=\"muted tiny\">'+esc(date)+'</div><div class=\"muted tiny\">Reference: '+esc(latest.reference||\"Not assigned\")+'</div><p class=\"muted tiny\">A pending request is awaiting manual review; it is not proof of a Mobile Money transfer.</p></div>';}ticket.classList.remove(\"hidden\");return;}const answers={\"Why is my task still in review?\":\"Every task is checked before its reward is credited. Pending tasks do not count toward your 3-task bonus unlock.\",\"Payout Issue\":\"Choose “Check my payout status” above to see the latest request stored on your account.\",\"Task Error\":\"Return to AI Tasks and reopen the task. If the error continues, send a support ticket with the task title and what happened. Do not include private information.\",\"Account\":\"Open Settings & account to review your profile and saved payout destination. Never share your password, Mobile Money PIN or OTP.\"};answer.textContent=answers[q]||\"Please create a support ticket for help.\";ticket.classList.remove(\"hidden\");});\nasync function boot(){const ok=await loadData();const route=activeRoute();if(!ok&&route!==\"/\"&&route!==\"/auth\"&&route!==\"/register\"&&route!==\"/login\"){history.replaceState({},\"\",\"/auth\")}render();}\nboot();\nsetInterval(async()=>{if(state.authenticated&&document.visibilityState===\"visible\"){const route=activeRoute(),ok=await loadData(),modalOpen=!!document.getElementById(\"modalRoot\").innerHTML;if(!ok||modalOpen)return;if(route===\"/dashboard\")renderDashboard();else if(route===\"/statements\")renderStatements();else if(route===\"/support\")loadTickets();}},30000);\n})();\n</script>\n</body>\n</html>\n";
const sec={
  "X-Content-Type-Options":"nosniff",
  "Referrer-Policy":"strict-origin-when-cross-origin",
  "X-Frame-Options":"DENY",
  "Permissions-Policy":"camera=(), microphone=(), geolocation=()",
  "Cross-Origin-Resource-Policy":"same-origin",
  "Cache-Control":"no-store",
  "Content-Security-Policy":"default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: https:; font-src 'self' data: https://fonts.gstatic.com; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
};
export default {async fetch(request,env){
  const url=new URL(request.url),path=url.pathname;
  const api=path.startsWith("/api/");
  if(api && !["GET","POST"].includes(request.method)) return Response.json({success:false,error:"Method not allowed."},{status:405,headers:sec});
  if(api && request.method==="POST"){
    const contentType=(request.headers.get("Content-Type")||"").split(";")[0].trim().toLowerCase();
    if(contentType!=="application/json") return Response.json({success:false,error:"Content-Type must be application/json."},{status:415,headers:sec});
    const declared=Number(request.headers.get("Content-Length")||0);
    if(declared>32768) return Response.json({success:false,error:"Request body is too large."},{status:413,headers:sec});
    const bytes=await request.clone().arrayBuffer();
    if(bytes.byteLength>32768) return Response.json({success:false,error:"Request body is too large."},{status:413,headers:sec});
    const cookie=request.headers.get("Cookie")||"";
    const origin=request.headers.get("Origin");
    if(cookie.includes("trainai_session=")){
      const fetchSite=request.headers.get("Sec-Fetch-Site");
      if((origin && origin!==url.origin) || (!origin && fetchSite!=="same-origin")) return Response.json({success:false,error:"Invalid request origin."},{status:403,headers:sec});
    } else if(origin && origin!==url.origin) {
      return Response.json({success:false,error:"Invalid request origin."},{status:403,headers:sec});
    }
  }
  if(api && ["/api/login","/api/auth","/api/register"].includes(path) && request.method==="POST"){
    if(!(await allowRateLimitedRequest(env,request,"auth"))) return Response.json({success:false,error:"Too many authentication requests. Wait a minute and try again."},{status:429,headers:sec});
  }
  const routes={"/api/register":registerHandler,"/api/login":loginHandler,"/api/auth":authHandler,"/api/logout":logoutHandler,"/api/user":userHandler,"/api/dashboard":userHandler,"/api/tasks":userHandler,"/api/tasks/start":tasksStartHandler,"/api/submit":submissionHandler,"/api/submissions":submissionHandler,"/api/withdraw":withdrawHandler,"/api/withdrawals":withdrawHandler,"/api/profile":profileHandler,"/api/referrals":referralsHandler,"/api/support":supportHandler,"/api/admin/review":adminReviewHandler,"/api/admin/withdrawals":adminWithdrawalsHandler};if(routes[path]){try{const r=await routes[path]({request,env});const h=new Headers(r.headers);for(const [k,v] of Object.entries(sec)) if(!h.has(k)) h.set(k,v);if(url.protocol==="https:") h.set("Strict-Transport-Security","max-age=31536000");h.set("X-Request-ID",crypto.randomUUID());return new Response(r.body,{status:r.status,statusText:r.statusText,headers:h});}catch(e){return Response.json({success:false,error:"The request could not be completed."},{status:500,headers:sec});}}if(path.startsWith("/api/"))return Response.json({success:false,error:"API route not found."},{status:404,headers:sec});const contributorRoutes=new Set(["/","/index.html","/dashboard","/dashboard.html","/tasks","/survey","/survey.html","/statements","/wallet","/wallet.html","/support","/profile","/settings","/auth","/register","/register.html","/login","/referrals"]);const key=path.slice(1);const html=contributorRoutes.has(path)?APP_SHELL:PAGES[key];if(!html)return new Response("Not found",{status:404,headers:sec});return new Response(html,{headers:{...sec,"Strict-Transport-Security":"max-age=31536000","Content-Type":"text/html; charset=utf-8"}});}};