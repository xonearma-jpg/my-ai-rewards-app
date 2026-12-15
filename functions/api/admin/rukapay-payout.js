function json(body,status=200){return new Response(JSON.stringify(body),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}});}
function auth(req,env){const k=env.ADMIN_API_KEY,h=req.headers.get("Authorization")||"";if(!k||!h.startsWith("Bearer "))return false;const a=h.slice(7);if(a.length!==k.length)return false;let d=0;for(let i=0;i<k.length;i++)d|=a.charCodeAt(i)^k.charCodeAt(i);return d===0;}
function phone(v){const d=String(v||"").replace(/\D/g,"");if(/^256[37]\d{8}$/.test(d))return d;if(/^0[37]\d{8}$/.test(d))return "256"+d.slice(1);return null;}
async function rp(env,path,body){const r=await fetch("https://api.rukapay.net/api/v1/gateway"+path,{method:body?"POST":"GET",headers:{"x-api-key":env.RUKAPAY_API_KEY,"Content-Type":"application/json"},body:body?JSON.stringify(body):undefined});const j=await r.json().catch(()=>({}));if(!r.ok||j.success!==true)throw Error(j.message||"RukaPay API error");return j;}
async function settle(env,row,tx){
 const state=String(tx.status||"").toUpperCase(),stamp=new Date().toISOString()+"-"+crypto.randomUUID();
 if(Number(tx.amount)!==Number(row.amount_ugx)||String(tx.currency||"UGX").toUpperCase()!=="UGX")throw Error("Payout amount or currency mismatch.");
 if(state==="SUCCESS"){
  const a=await env.DB.batch([
   env.DB.prepare("UPDATE withdrawal_requests SET request_status='paid',rukapay_payout_status='successful',rukapay_reference=?,rukapay_transaction_id=?,rukapay_payout_updated_at=?,processed_at=? WHERE id=? AND request_status='pending' AND rukapay_customer_reference=?").bind(String(tx.reference||""),String(tx.id||tx.transactionId||""),stamp,stamp,row.id,row.rukapay_customer_reference),
   env.DB.prepare("UPDATE wallet_transactions SET transaction_status='completed',notes=COALESCE(notes,'') || ' | RukaPay payout confirmed.' WHERE reference='WITHDRAWAL-' || ? AND user_id=? AND transaction_type='withdrawal' AND transaction_status='pending' AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='paid' AND processed_at=?)").bind(row.id,row.user_id,row.id,stamp)
  ]);if(a.some(x=>x?.meta?.changes!==1))throw Error("Payout settlement reconciliation required.");return "successful";
 }
 if(state==="FAILED"){
  const rr="WITHDRAWAL-REFUND-"+row.id;
  const a=await env.DB.batch([
   env.DB.prepare("UPDATE withdrawal_requests SET request_status='rejected',rukapay_payout_status='failed',rukapay_reference=?,rukapay_transaction_id=?,rukapay_payout_updated_at=?,processed_at=?,admin_note='RukaPay confirmed payout failure; amount refunded.' WHERE id=? AND request_status='pending' AND rukapay_customer_reference=?").bind(String(tx.reference||""),String(tx.id||tx.transactionId||""),stamp,stamp,row.id,row.rukapay_customer_reference),
   env.DB.prepare("UPDATE users SET available_balance_ugx=available_balance_ugx+?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND processed_at=?)").bind(row.amount_ugx,row.user_id,row.id,stamp),
   env.DB.prepare("UPDATE wallet_transactions SET transaction_status='reversed',notes=COALESCE(notes,'') || ' | RukaPay payout failed; refunded.' WHERE reference='WITHDRAWAL-' || ? AND user_id=? AND transaction_type='withdrawal' AND transaction_status='pending' AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND processed_at=?)").bind(row.id,row.user_id,row.id,stamp),
   env.DB.prepare("INSERT INTO wallet_transactions (id,user_id,transaction_type,amount_ugx,balance_bucket,transaction_status,reference,notes) SELECT ?,?,'adjustment',?,'available','completed',?,'Refund for failed RukaPay payout' WHERE EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND processed_at=?) AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE reference=?)").bind(crypto.randomUUID(),row.user_id,row.amount_ugx,rr,row.id,stamp,rr)
  ]);if(a.some(x=>x?.meta?.changes!==1))throw Error("Payout refund reconciliation required.");return "failed";
 }
 if(["PENDING","PROCESSING","INITIATED"].includes(state)){await env.DB.prepare("UPDATE withdrawal_requests SET rukapay_payout_status='processing',rukapay_reference=COALESCE(?,rukapay_reference),rukapay_transaction_id=COALESCE(?,rukapay_transaction_id),rukapay_payout_updated_at=? WHERE id=? AND request_status='pending'").bind(String(tx.reference||""),String(tx.id||tx.transactionId||""),stamp,row.id).run();return "processing";}
 await env.DB.prepare("UPDATE withdrawal_requests SET rukapay_payout_status='unknown',rukapay_payout_updated_at=? WHERE id=? AND request_status='pending'").bind(stamp,row.id).run();return "unknown";
}
export async function onRequest({request,env}){
 if(!env.DB)return json({success:false,error:"Database unavailable."},500);
 if(!auth(request,env))return json({success:false,error:"Admin key missing or incorrect."},401);
 if(!env.RUKAPAY_API_KEY)return json({success:false,error:"RukaPay live API key not configured."},503);
 if(request.method==="GET"){const q=await env.DB.prepare("SELECT w.id,w.user_id,w.amount_ugx,w.mobile_money_network,w.mobile_money_number,w.request_status,w.rukapay_payout_status,w.rukapay_customer_reference,w.rukapay_reference,w.created_at,u.full_name,u.email FROM withdrawal_requests w JOIN users u ON u.id=w.user_id WHERE w.request_status='pending' ORDER BY w.created_at ASC LIMIT 100").all();return json({success:true,withdrawals:q.results||[]});}
 if(request.method!=="POST")return json({success:false,error:"Method not allowed."},405);
 let b;try{b=await request.json();}catch{return json({success:false,error:"Invalid JSON."},400);}
 const id=String(b.withdrawalId||""),decision=String(b.decision||"");if(!/^[0-9a-f-]{36}$/i.test(id)||!["send","reconcile"].includes(decision))return json({success:false,error:"Invalid action."},400);
 const row=await env.DB.prepare("SELECT w.id,w.user_id,w.amount_ugx,w.mobile_money_network,w.mobile_money_number,w.request_status,w.rukapay_payout_status,w.rukapay_customer_reference,u.full_name FROM withdrawal_requests w JOIN users u ON u.id=w.user_id WHERE w.id=?").bind(id).first();
 if(!row)return json({success:false,error:"Withdrawal not found."},404);if(row.request_status!=="pending")return json({success:false,error:"Withdrawal is not pending."},409);
 if(decision==="send"){
  if(row.rukapay_payout_status!=="not_started"||row.rukapay_customer_reference)return json({success:false,error:"Payout already started or requires reconciliation. Never send twice."},409);
  const msisdn=phone(row.mobile_money_number),network=String(row.mobile_money_network||"").toUpperCase();if(!msisdn||!["MTN","AIRTEL"].includes(network))return json({success:false,error:"Invalid mobile-money recipient."},400);
  const ref="TA-WD-"+id.replace(/-/g,"").toUpperCase(),stamp=new Date().toISOString();
  const claim=await env.DB.prepare("UPDATE withdrawal_requests SET rukapay_payout_status='initiating',rukapay_customer_reference=?,rukapay_payout_attempted_at=?,rukapay_payout_updated_at=? WHERE id=? AND request_status='pending' AND rukapay_payout_status='not_started' AND rukapay_customer_reference IS NULL").bind(ref,stamp,stamp,id).run();
  if(claim?.meta?.changes!==1)return json({success:false,error:"Another administrator claimed this payout."},409);
  try{
   const valid=await rp(env,"/validate-beneficiary",{transactionMode:"PARTNER_SEND_MNO",phoneNumber:msisdn,mnoProvider:network});
   if(valid?.beneficiary?.isValid!==true)throw Error("Beneficiary validation failed");
   const sent=await rp(env,"/process-transfer",{transactionMode:"PARTNER_SEND_MNO",amount:row.amount_ugx,currency:"UGX",phoneNumber:msisdn,mnoProvider:network,narration:"TrainAI.ug reward withdrawal",partnerReference:ref,metadata:{platform:"TrainAI.ug",withdrawalId:id}});
   const state=await settle(env,{...row,rukapay_customer_reference:ref},sent.transaction||{});return json({success:true,status:state,partnerReference:ref});
  }catch{await env.DB.prepare("UPDATE withdrawal_requests SET rukapay_payout_status='unknown',rukapay_payout_updated_at=? WHERE id=? AND rukapay_customer_reference=?").bind(new Date().toISOString(),id,ref).run();return json({success:false,error:"RukaPay result is uncertain. Funds remain reserved. Reconcile this reference; do not send again.",partnerReference:ref},502);}
 }
 if(!row.rukapay_customer_reference||!["initiating","processing","unknown"].includes(row.rukapay_payout_status))return json({success:false,error:"No payout requiring reconciliation."},409);
 try{const data=await rp(env,"/transactions/"+encodeURIComponent(row.rukapay_customer_reference)+"/status"),state=await settle(env,row,data.transaction||{});return json({success:true,status:state});}catch{return json({success:false,error:"Status unavailable. Funds remain reserved."},502);}
}