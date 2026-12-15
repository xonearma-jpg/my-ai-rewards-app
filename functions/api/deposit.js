function json(body,status=200){return new Response(JSON.stringify(body),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}});}
function readCookie(request,name){for(const part of (request.headers.get("Cookie")||"").split(";")){const i=part.indexOf("=");if(i>=0&&part.slice(0,i).trim()===name)return part.slice(i+1).trim();}return null;}
async function hashToken(token){const bytes=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(token));let binary="";for(const b of new Uint8Array(bytes))binary+=String.fromCharCode(b);return btoa(binary);}
function normalizePhone(value){const digits=String(value||"").replace(/\D/g,"");if(/^256[37]\d{8}$/.test(digits))return digits;if(/^0[37]\d{8}$/.test(digits))return "256"+digits.slice(1);if(/^[37]\d{8}$/.test(digits))return "256"+digits;return null;}
async function rukapayRequest(env,path,body){if(!env.RUKAPAY_API_KEY)throw new Error("RukaPay API key is not configured.");const response=await fetch("https://api.rukapay.net/api/v1/gateway"+path,{method:body?"POST":"GET",headers:{"x-api-key":env.RUKAPAY_API_KEY,"Content-Type":"application/json","Accept":"application/json"},body:body?JSON.stringify(body):undefined});const data=await response.json().catch(()=>({}));if(!response.ok||data?.success!==true)throw new Error(data?.message||"RukaPay request failed ("+response.status+").");return data;}
async function getRukaStatus(env,reference){return rukapayRequest(env,"/transactions/"+encodeURIComponent(reference)+"/status");}
async function finalizeRukaDeposit(env,intent,transaction){
 const status=String(transaction?.status||"").toUpperCase();
 if(status!=="SUCCESS")return status==="FAILED"||status==="FAILURE"?"failed":"processing";
 const amount=Number(transaction.amount);
 const currency=String(transaction.currency||"UGX").toUpperCase();
 if(amount!==Number(intent.amount_ugx)||currency!=="UGX")throw new Error("RukaPay deposit amount/currency mismatch; manual reconciliation required.");
 const stamp=new Date().toISOString()+"-"+crypto.randomUUID();
 const txRef="RUKAPAY-DEPOSIT-"+intent.id;
 const results=await env.DB.batch([
  env.DB.prepare("UPDATE wallet_deposits SET payment_status='confirmed',provider_reference=?,provider_transaction_id=?,confirmed_at=?,updated_at=? WHERE id=? AND payment_status='pending'").bind(String(transaction.reference||""),String(transaction.id||transaction.transactionId||""),stamp,stamp,intent.id),
  env.DB.prepare("INSERT INTO wallet_transactions (id,user_id,transaction_type,amount_ugx,balance_bucket,transaction_status,reference,notes) SELECT ?,?,'deposit',?,'available','completed',?,'Verified RukaPay UGX mobile-money deposit' WHERE EXISTS (SELECT 1 FROM wallet_deposits WHERE id=? AND payment_status='confirmed' AND confirmed_at=?) AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE reference=?)").bind(crypto.randomUUID(),intent.user_id,intent.amount_ugx,txRef,intent.id,stamp,txRef),
  env.DB.prepare("UPDATE users SET available_balance_ugx=available_balance_ugx+?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND EXISTS (SELECT 1 FROM wallet_transactions WHERE reference=?) AND EXISTS (SELECT 1 FROM wallet_deposits WHERE id=? AND confirmed_at=?) AND changes()=1").bind(intent.amount_ugx,intent.user_id,txRef,intent.id,stamp)
 ]);
 if(results?.[0]?.meta?.changes===1&&results?.[1]?.meta?.changes===1&&results?.[2]?.meta?.changes!==1)throw new Error("Deposit wallet credit needs reconciliation.");
 return "confirmed";
}
async function applyRukaPayout(env,row,transaction){
 const status=String(transaction?.status||"").toUpperCase();
 const stamp=new Date().toISOString()+"-"+crypto.randomUUID();
 const providerRef=transaction?.reference?String(transaction.reference):null;
 const providerId=transaction?.id||transaction?.transactionId?String(transaction.id||transaction.transactionId):null;
 if(Number(transaction?.amount)!==Number(row.amount_ugx)||String(transaction?.currency||"UGX").toUpperCase()!=="UGX")throw new Error("Payout amount/currency mismatch; manual reconciliation required.");
 if(status==="SUCCESS"){
  const results=await env.DB.batch([
   env.DB.prepare("UPDATE withdrawal_requests SET request_status='paid',rukapay_payout_status='successful',rukapay_reference=?,rukapay_transaction_id=?,rukapay_payout_updated_at=?,processed_at=? WHERE id=? AND request_status='pending' AND rukapay_customer_reference=?").bind(providerRef,providerId,stamp,stamp,row.id,row.rukapay_customer_reference),
   env.DB.prepare("UPDATE wallet_transactions SET transaction_status='completed',notes=COALESCE(notes,'') || ' | RukaPay payout verified successful.' WHERE reference='WITHDRAWAL-' || ? AND user_id=? AND transaction_type='withdrawal' AND transaction_status='pending' AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='paid' AND rukapay_payout_status='successful' AND processed_at=?)").bind(row.id,row.user_id,row.id,stamp)
  ]);
  if(results?.[0]?.meta?.changes!==1||results?.[1]?.meta?.changes!==1)throw new Error("Payout settlement reconciliation required.");
  return "successful";
 }
 if(status==="FAILED"||status==="FAILURE"){
  const refundRef="WITHDRAWAL-REFUND-"+row.id;
  const results=await env.DB.batch([
   env.DB.prepare("UPDATE withdrawal_requests SET request_status='rejected',rukapay_payout_status='failed',rukapay_reference=?,rukapay_transaction_id=?,rukapay_payout_updated_at=?,processed_at=?,admin_note='RukaPay confirmed payout failure; amount refunded.' WHERE id=? AND request_status='pending' AND rukapay_customer_reference=?").bind(providerRef,providerId,stamp,stamp,row.id,row.rukapay_customer_reference),
   env.DB.prepare("UPDATE users SET available_balance_ugx=available_balance_ugx+?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND rukapay_payout_status='failed' AND processed_at=?)").bind(row.amount_ugx,row.user_id,row.id,stamp),
   env.DB.prepare("UPDATE wallet_transactions SET transaction_status='reversed',notes=COALESCE(notes,'') || ' | RukaPay confirmed payout failure; refunded.' WHERE reference='WITHDRAWAL-' || ? AND user_id=? AND transaction_type='withdrawal' AND transaction_status='pending' AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND processed_at=?)").bind(row.id,row.user_id,row.id,stamp),
   env.DB.prepare("INSERT INTO wallet_transactions (id,user_id,transaction_type,amount_ugx,balance_bucket,transaction_status,reference,notes) SELECT ?,?,'adjustment',?,'available','completed',?,'Refund for failed RukaPay payout' WHERE EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND processed_at=?) AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE reference=?)").bind(crypto.randomUUID(),row.user_id,row.amount_ugx,refundRef,row.id,stamp,refundRef)
  ]);
  if(results?.some(r=>r?.meta?.changes!==1))throw new Error("Payout refund reconciliation required.");
  return "failed";
 }
 if(status==="PENDING"||status==="PROCESSING"||status==="INITIATED"){
  await env.DB.prepare("UPDATE withdrawal_requests SET rukapay_payout_status='processing',rukapay_reference=COALESCE(?,rukapay_reference),rukapay_transaction_id=COALESCE(?,rukapay_transaction_id),rukapay_payout_updated_at=? WHERE id=? AND request_status='pending'").bind(providerRef,providerId,stamp,row.id).run();
  return "processing";
 }
 await env.DB.prepare("UPDATE withdrawal_requests SET rukapay_payout_status='unknown',rukapay_payout_updated_at=? WHERE id=? AND request_status='pending'").bind(stamp,row.id).run();
 return "unknown";
}
export async function onRequestPost({request,env}){
 if(request.method!=="POST")return json({success:false,error:"Method not allowed."},405);
 if(!env.DB)return json({success:false,error:"Database is not configured."},500);
 const origin=request.headers.get("Origin");if(origin&&origin!==new URL(request.url).origin)return json({success:false,error:"Invalid request origin."},403);
 if(!env.RUKAPAY_API_KEY)return json({success:false,error:"RukaPay live API key is not configured on the server."},503);
 const token=readCookie(request,"trainai_session");if(!token)return json({success:false,error:"Please sign in again."},401);
 const session=await env.DB.prepare("SELECT user_id,expires_at FROM sessions WHERE token_hash=?").bind(await hashToken(token)).first();
 if(!session||!session.expires_at||Date.parse(session.expires_at)<=Date.now())return json({success:false,error:"Your session has expired."},401);
 const user=await env.DB.prepare("SELECT id,full_name,email,phone_number FROM users WHERE id=? AND account_status='active'").bind(session.user_id).first();
 if(!user)return json({success:false,error:"Account not found or inactive."},403);
 let body;try{body=await request.json();}catch{return json({success:false,error:"Invalid request body."},400);}
 const amount=body.amount,phone=normalizePhone(body.phoneNumber||user.phone_number),network=String(body.network||"").toUpperCase();
 if(!Number.isSafeInteger(amount)||amount<1000||amount>7000000)return json({success:false,error:"Enter a whole-number deposit between 1,000 and 7,000,000 UGX."},400);
 if(!phone)return json({success:false,error:"Enter a valid Uganda mobile-money number."},400);
 if(!["MTN","AIRTEL"].includes(network))return json({success:false,error:"Select MTN or Airtel."},400);
 const id=crypto.randomUUID(),partnerReference="TA-DEP-"+id.replace(/-/g,"").toUpperCase();
 await env.DB.prepare("INSERT INTO wallet_deposits (id,user_id,amount_ugx,merchant_reference) VALUES (?,?,?,?)").bind(id,user.id,amount,partnerReference).run();
 try{
  const result=await rukapayRequest(env,"/process-transfer",{transactionMode:"PARTNER_COLLECT_MNO",amount,currency:"UGX",phoneNumber:phone,mnoProvider:network,narration:"TrainAI.ug wallet deposit",partnerReference,callbackUrl:new URL("/api/rukapay-webhook",request.url).toString(),metadata:{platform:"TrainAI.ug",depositId:id,userId:user.id}});
  const tx=result.transaction||{};
  await env.DB.prepare("UPDATE wallet_deposits SET provider_reference=?,provider_transaction_id=?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND payment_status='pending'").bind(String(tx.reference||""),String(tx.transactionId||""),id).run();
  if(String(tx.status||"").toUpperCase()==="SUCCESS"){
   const status=await finalizeRukaDeposit(env,{id,user_id:user.id,amount_ugx:amount},tx);
   return json({success:true,status,reference:partnerReference,message:"RukaPay confirmed your deposit."},201);
  }
  if(String(tx.status||"").toUpperCase()==="FAILED"){
   await env.DB.prepare("UPDATE wallet_deposits SET payment_status='failed',updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND payment_status='pending'").bind(id).run();
   return json({success:false,error:"RukaPay declined the collection request."},502);
  }
  return json({success:true,status:"pending",reference:partnerReference,message:"Approve the payment prompt on your phone. Your wallet updates after RukaPay confirms it."},202);
 }catch{
  // A timeout is ambiguous: retain the reference and pending intent for callback/status reconciliation.
  return json({success:false,error:"RukaPay response is uncertain. Your deposit is held for verification; do not submit it again yet.",reference:partnerReference},502);
 }
}
