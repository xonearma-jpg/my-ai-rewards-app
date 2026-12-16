function json(body, status = 200) {
 return new Response(JSON.stringify(body),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}});
}
function readCookie(request,name){
 const header=request.headers.get("Cookie")||"";
 for(const part of header.split(";")){const i=part.indexOf("=");if(i>=0&&part.slice(0,i).trim()===name)return part.slice(i+1).trim();}
 return null;
}
async function hashToken(token){
 const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(token));
 let binary="";for(const byte of new Uint8Array(digest))binary+=String.fromCharCode(byte);return btoa(binary);
}
async function fingerprint(value){
 const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value));
 return Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,"0")).join("");
}
async function onRequestPost({request,env}){
 try{
  if(!env.DB)return json({success:false,error:"Database is not configured."},500);
  const origin=request.headers.get("Origin");
  if(origin&&origin!==new URL(request.url).origin)return json({success:false,error:"Invalid request origin."},403);
  const token=readCookie(request,"trainai_session");
  if(!token)return json({success:false,error:"Please sign in again."},401);
  const tokenHash=await hashToken(token);
  const session=await env.DB.prepare("SELECT user_id,expires_at FROM sessions WHERE token_hash=?").bind(tokenHash).first();
  if(!session||!session.expires_at||Date.parse(session.expires_at)<=Date.now())return json({success:false,error:"Your session has expired. Please sign in again."},401);
  const sender=await env.DB.prepare("SELECT id,available_balance_ugx FROM users WHERE id=? AND account_status='active'").bind(session.user_id).first();
  if(!sender)return json({success:false,error:"Account not found or inactive."},403);
  let body;try{body=await request.json();}catch{return json({success:false,error:"Invalid request body."},400);}
  const accountNumber=String(body.recipient_account||"").trim().toUpperCase();
  const amount=body.amount;
  const narration=String(body.narration||"").trim().slice(0,120);
  const idempotencyKey=String(request.headers.get("Idempotency-Key")||"").trim();
  if(!/^[A-Za-z0-9._:-]{8,128}$/.test(idempotencyKey))return json({success:false,error:"A valid Idempotency-Key header is required. Please retry from the wallet screen."},400);
  if(!/^TAI[0-9]{10}$/.test(accountNumber))return json({success:false,error:"Enter a valid TrainAI virtual account number."},400);
  if(!Number.isSafeInteger(amount)||amount<100||amount>5000000)return json({success:false,error:"Transfer amount must be between 100 and 5,000,000 UGX."},400);
  const requestFingerprint=await fingerprint([accountNumber,amount,narration].join("|"));
  const existing=await env.DB.prepare(
   "SELECT id,status,amount_ugx,reference,created_at,request_fingerprint FROM virtual_account_transfers WHERE sender_user_id=? AND idempotency_key=?"
  ).bind(sender.id,idempotencyKey).first();
  if(existing){
   if(existing.request_fingerprint!==requestFingerprint)return json({success:false,error:"This retry key was already used for a different transfer. Start a new transfer instead."},409);
   return json({success:true,transfer:{id:existing.id,status:existing.status,amount_ugx:existing.amount_ugx,reference:existing.reference,created_at:existing.created_at},message:"This transfer was already completed. No second transfer was created."},200);
  }
  const recipient=await env.DB.prepare(
   "SELECT va.user_id,u.full_name FROM virtual_accounts va JOIN users u ON u.id=va.user_id WHERE va.account_number=? AND va.status='active' AND u.account_status='active'"
  ).bind(accountNumber).first();
  if(!recipient)return json({success:false,error:"That TrainAI account was not found or is unavailable."},404);
  if(recipient.user_id===sender.id)return json({success:false,error:"You cannot transfer money to your own account."},400);
  const id=crypto.randomUUID();
  const reference="TAI-TRF-"+crypto.randomUUID().replace(/-/g,"").slice(0,20).toUpperCase();
  try{
   await env.DB.prepare(
    `INSERT INTO virtual_account_transfers
     (id,sender_user_id,recipient_user_id,amount_ugx,currency,reference,idempotency_key,request_fingerprint,narration,status)
     SELECT ?,?,?,?,'UGX',?,?,?,?,'completed'
     WHERE EXISTS(SELECT 1 FROM users WHERE id=? AND account_status='active' AND available_balance_ugx>=?)
      AND EXISTS(SELECT 1 FROM virtual_accounts WHERE user_id=? AND account_number=? AND status='active')`
   ).bind(id,sender.id,recipient.user_id,amount,reference,idempotencyKey,requestFingerprint,narration,sender.id,amount,recipient.user_id,accountNumber).run();
  }catch(insertError){
   const raced=await env.DB.prepare(
    "SELECT id,status,amount_ugx,reference,created_at,request_fingerprint FROM virtual_account_transfers WHERE sender_user_id=? AND idempotency_key=?"
   ).bind(sender.id,idempotencyKey).first();
   if(raced){
    if(raced.request_fingerprint!==requestFingerprint)return json({success:false,error:"This retry key was already used for a different transfer."},409);
    return json({success:true,transfer:{id:raced.id,status:raced.status,amount_ugx:raced.amount_ugx,reference:raced.reference,created_at:raced.created_at},message:"This transfer was already completed. No second transfer was created."},200);
   }
   throw insertError;
  }
  const transfer=await env.DB.prepare("SELECT id,status,amount_ugx,reference,created_at FROM virtual_account_transfers WHERE id=? AND sender_user_id=?").bind(id,sender.id).first();
  if(!transfer||transfer.status!=="completed")return json({success:false,error:"Transfer could not be completed. Refresh your balance and transaction history."},409);
  return json({success:true,transfer:{id:transfer.id,status:transfer.status,amount_ugx:transfer.amount_ugx,reference:transfer.reference,created_at:transfer.created_at},recipient:{account_number:accountNumber,name:recipient.full_name},message:"Transfer completed successfully."},201);
 }catch(error){
  const detail=String(error?.message||"");
  if(/insufficient|transfer recipient|account unavailable/i.test(detail))return json({success:false,error:"The account is unavailable or has insufficient funds."},409);
  return json({success:false,error:"We could not complete this transfer. Please refresh and check your transaction history."},500);
 }
}
export {onRequestPost};
