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
  env.DB.prepare("UPDATE wallet_deposits SET payment_status='confirmed',provider_reference=?,provider_transaction_id=?,confirmed_at=?,updated_at=? WHERE id=? AND payment_status='pending'").bind(transaction.reference?String(transaction.reference):null,(transaction.id||transaction.transactionId)?String(transaction.id||transaction.transactionId):null,stamp,stamp,intent.id),
  env.DB.prepare("INSERT INTO wallet_transactions (id,user_id,transaction_type,amount_ugx,balance_bucket,transaction_status,reference,notes) SELECT ?,?,'deposit',?,'available','completed',?,'Verified RukaPay UGX mobile-money deposit' WHERE EXISTS (SELECT 1 FROM wallet_deposits WHERE id=? AND payment_status='confirmed' AND confirmed_at=?) AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE reference=?)").bind(crypto.randomUUID(),intent.user_id,intent.amount_ugx,txRef,intent.id,stamp,txRef),
  env.DB.prepare("UPDATE users SET available_balance_ugx=available_balance_ugx+?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND EXISTS (SELECT 1 FROM wallet_transactions WHERE reference=?) AND EXISTS (SELECT 1 FROM wallet_deposits WHERE id=? AND confirmed_at=?) AND changes()=1").bind(intent.amount_ugx,intent.user_id,txRef,intent.id,stamp)
 ]);
 if(results?.[0]?.meta?.changes===1&&(results?.[1]?.meta?.changes!==1||results?.[2]?.meta?.changes!==1))throw new Error("Deposit wallet credit needs reconciliation.");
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
 if(!env.DB||!env.RUKAPAY_API_KEY)return json({success:false,error:"Webhook configuration is incomplete."},503);
 let payload;try{payload=await request.json();}catch{return json({success:false,error:"Invalid JSON."},400);}
 const partnerReference=String(payload?.partnerReference||"");
 if(!partnerReference)return json({success:true,ignored:true});
 try{
  // RukaPay's documented callback has no signature header. Never trust its body:
  // retrieve the transaction directly over the authenticated partner API first.
  const data=await getRukaStatus(env,partnerReference),tx=data.transaction||{};
  if(String(tx.partnerReference||partnerReference)!==partnerReference)return json({success:false,error:"Partner reference mismatch."},409);
  const dep=await env.DB.prepare("SELECT id,user_id,amount_ugx,merchant_reference,payment_status FROM wallet_deposits WHERE merchant_reference=?").bind(partnerReference).first();
  if(dep&&dep.payment_status==="pending"){
   const state=await finalizeRukaDeposit(env,dep,tx);
   if(state==="failed")await env.DB.prepare("UPDATE wallet_deposits SET payment_status='failed',updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND payment_status='pending'").bind(dep.id).run();
  }else{
   const wd=await env.DB.prepare("SELECT id,user_id,amount_ugx,request_status,rukapay_customer_reference FROM withdrawal_requests WHERE rukapay_customer_reference=?").bind(partnerReference).first();
   if(wd&&wd.request_status==="pending")await applyRukaPayout(env,wd,tx);
  }
  const eventKey=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(partnerReference+":"+String(tx.status||"")));
  const eventId=Array.from(new Uint8Array(eventKey)).map(b=>b.toString(16).padStart(2,"0")).join("");
  await env.DB.prepare("INSERT OR IGNORE INTO rukapay_webhook_events (id,event_key,event_type,provider_reference,merchant_reference,processing_status,processed_at) VALUES (?,?,?,?,?,'processed',strftime('%Y-%m-%dT%H:%M:%fZ','now'))").bind(crypto.randomUUID(),eventId,String(payload.status||"callback"),String(tx.reference||""),partnerReference).run();
  return json({success:true});
 }catch{return json({success:false,error:"Callback verification or processing requires reconciliation."},500);}
}
