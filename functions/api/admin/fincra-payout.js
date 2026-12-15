function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } });
}
function authorized(request, env) {
  const expected=env.ADMIN_API_KEY, supplied=request.headers.get("Authorization")||"";
  if(!expected || !supplied.startsWith("Bearer ")) return false;
  const actual=supplied.slice(7); if(actual.length!==expected.length) return false;
  let diff=0; for(let i=0;i<expected.length;i++) diff|=actual.charCodeAt(i)^expected.charCodeAt(i);
  return diff===0;
}
function normalizePhone(value) {
  const digits=String(value||"").replace(/\D/g,"");
  if(/^256[37]\d{8}$/.test(digits)) return digits;
  if(/^0[37]\d{8}$/.test(digits)) return "256"+digits.slice(1);
  if(/^[37]\d{8}$/.test(digits)) return "256"+digits;
  return null;
}
async function applyResult(env, row, payout) {
  const status=String(payout?.status||"").toLowerCase();
  const stamp=new Date().toISOString()+"-"+crypto.randomUUID();
  const ref=payout?.reference?String(payout.reference):null;
  const pid=payout?.id!=null?String(payout.id):null;
  if(status==="successful") {
    const results=await env.DB.batch([
      env.DB.prepare("UPDATE withdrawal_requests SET request_status='paid',fincra_payout_status='successful',fincra_reference=?,fincra_payout_id=?,fincra_payout_updated_at=?,processed_at=? WHERE id=? AND request_status='pending' AND fincra_customer_reference=?").bind(ref,pid,stamp,stamp,row.id,row.fincra_customer_reference),
      env.DB.prepare("UPDATE wallet_transactions SET transaction_status='completed',notes=COALESCE(notes,'') || ' | Fincra payout verified successful.' WHERE reference='WITHDRAWAL-' || ? AND user_id=? AND transaction_type='withdrawal' AND transaction_status='pending' AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='paid' AND processed_at=?)").bind(row.id,row.user_id,row.id,stamp)
    ]);
    if(results?.[0]?.meta?.changes!==1 || results?.[1]?.meta?.changes!==1) throw new Error("Payout settlement reconciliation required");
    return "successful";
  }
  if(status==="failed") {
    const refundRef="WITHDRAWAL-REFUND-"+row.id;
    const results=await env.DB.batch([
      env.DB.prepare("UPDATE withdrawal_requests SET request_status='rejected',fincra_payout_status='failed',fincra_reference=?,fincra_payout_id=?,fincra_payout_updated_at=?,processed_at=?,admin_note='Fincra confirmed payout failure; amount refunded.' WHERE id=? AND request_status='pending' AND fincra_customer_reference=?").bind(ref,pid,stamp,stamp,row.id,row.fincra_customer_reference),
      env.DB.prepare("UPDATE users SET available_balance_ugx=available_balance_ugx+?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND processed_at=?)").bind(row.amount_ugx,row.user_id,row.id,stamp),
      env.DB.prepare("UPDATE wallet_transactions SET transaction_status='reversed',notes=COALESCE(notes,'') || ' | Fincra confirmed payout failure; refunded.' WHERE reference='WITHDRAWAL-' || ? AND user_id=? AND transaction_type='withdrawal' AND transaction_status='pending' AND EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND processed_at=?)").bind(row.id,row.user_id,row.id,stamp),
      env.DB.prepare("INSERT INTO wallet_transactions (id,user_id,transaction_type,amount_ugx,balance_bucket,transaction_status,reference,notes) SELECT ?,?,'adjustment',?,'available','completed',?,'Refund for failed Fincra payout' WHERE EXISTS (SELECT 1 FROM withdrawal_requests WHERE id=? AND request_status='rejected' AND processed_at=?) AND NOT EXISTS (SELECT 1 FROM wallet_transactions WHERE reference=?)").bind(crypto.randomUUID(),row.user_id,row.amount_ugx,refundRef,row.id,stamp,refundRef)
    ]);
    if(results?.some(r=>r?.meta?.changes!==1)) throw new Error("Payout refund reconciliation required");
    return "failed";
  }
  if(status==="processing" || status==="pending") {
    await env.DB.prepare("UPDATE withdrawal_requests SET fincra_payout_status='processing',fincra_reference=COALESCE(?,fincra_reference),fincra_payout_id=COALESCE(?,fincra_payout_id),fincra_payout_updated_at=? WHERE id=? AND request_status='pending'").bind(ref,pid,stamp,row.id).run();
    return "processing";
  }
  await env.DB.prepare("UPDATE withdrawal_requests SET fincra_payout_status='unknown',fincra_payout_updated_at=? WHERE id=? AND request_status='pending'").bind(stamp,row.id).run();
  return "unknown";
}
export async function onRequest({request,env}) {
  if(!env.DB) return json({success:false,error:"Database is not configured."},500);
  if(!authorized(request,env)) return json({success:false,error:"Admin key is missing or incorrect."},401);
  if(!env.FINCRA_API_KEY || !env.FINCRA_BUSINESS_ID) return json({success:false,error:"Fincra production credentials are not configured."},503);

  if(request.method==="GET") {
    const {results}=await env.DB.prepare(
      "SELECT w.id,w.user_id,w.amount_ugx,w.mobile_money_network,w.mobile_money_number,w.request_status,w.fincra_payout_status,w.fincra_customer_reference,w.fincra_reference,w.created_at,u.full_name,u.email FROM withdrawal_requests w JOIN users u ON u.id=w.user_id WHERE w.request_status='pending' ORDER BY w.created_at ASC LIMIT 100"
    ).all();
    return json({success:true,withdrawals:results||[]});
  }
  if(request.method!=="POST") return json({success:false,error:"Method not allowed."},405);

  let body; try{body=await request.json();}catch{return json({success:false,error:"Invalid request body."},400);}
  const withdrawalId=String(body.withdrawalId||"");
  const decision=String(body.decision||"");
  if(!/^[0-9a-f-]{36}$/i.test(withdrawalId) || !["send","reconcile"].includes(decision)) return json({success:false,error:"Choose a valid withdrawal and action."},400);
  let row=await env.DB.prepare(
    "SELECT w.id,w.user_id,w.amount_ugx,w.mobile_money_network,w.mobile_money_number,w.request_status,w.fincra_payout_status,w.fincra_customer_reference,u.full_name,u.email FROM withdrawal_requests w JOIN users u ON u.id=w.user_id WHERE w.id=?"
  ).bind(withdrawalId).first();
  if(!row) return json({success:false,error:"Withdrawal not found."},404);
  if(row.request_status!=="pending") return json({success:false,error:"This withdrawal is no longer pending."},409);

  if(decision==="send") {
    if(row.fincra_payout_status!=="not_started" || row.fincra_customer_reference) return json({success:false,error:"This payout has already been started or requires reconciliation. Do not send it again."},409);
    const customerReference="TRAINAI-WD-"+row.id.replace(/-/g,"").toUpperCase();
    const claimed=await env.DB.prepare(
      "UPDATE withdrawal_requests SET fincra_payout_status='initiating',fincra_customer_reference=?,fincra_payout_attempted_at=?,fincra_payout_updated_at=? WHERE id=? AND request_status='pending' AND fincra_payout_status='not_started' AND fincra_customer_reference IS NULL"
    ).bind(customerReference,new Date().toISOString(),new Date().toISOString(),row.id).run();
    if(claimed?.meta?.changes!==1) return json({success:false,error:"Another administrator already started this payout."},409);
    row.fincra_customer_reference=customerReference;

    const normalized=normalizePhone(row.mobile_money_number);
    if(!normalized) {
      await env.DB.prepare("UPDATE withdrawal_requests SET fincra_payout_status='unknown' WHERE id=? AND fincra_customer_reference=?").bind(row.id,customerReference).run();
      return json({success:false,error:"Saved phone number is invalid. Payout held for review; funds remain reserved."},409);
    }
    const parts=String(row.full_name||"TrainAI User").trim().split(/\s+/);
    const firstName=parts.shift()||"TrainAI";
    const lastName=parts.join(" ")||"User";
    const network=String(row.mobile_money_network||"").toUpperCase();
    if(!["MTN","AIRTEL"].includes(network)) {
      await env.DB.prepare("UPDATE withdrawal_requests SET fincra_payout_status='unknown' WHERE id=? AND fincra_customer_reference=?").bind(row.id,customerReference).run();
      return json({success:false,error:"Unsupported mobile-money network. Payout held for review."},409);
    }

    try {
      const response=await fetch("https://api.fincra.com/disbursements/payouts",{
        method:"POST",
        headers:{"accept":"application/json","Content-Type":"application/json","api-key":env.FINCRA_API_KEY},
        body:JSON.stringify({
          business:env.FINCRA_BUSINESS_ID,
          sourceCurrency:"UGX",
          destinationCurrency:"UGX",
          amount:row.amount_ugx,
          description:"TrainAI.ug reward withdrawal",
          paymentDestination:"mobile_money_wallet",
          customerReference,
          beneficiary:{firstName,lastName,accountHolderName:row.full_name||"TrainAI User",type:"individual",country:"UG",accountNumber:normalized,mobileMoneyCode:network}
        })
      });
      const result=await response.json().catch(()=>({}));
      if(!response.ok || result?.success!==true || !result?.data) {
        // Never assume an HTTP error means no payout. Query by our customer ref.
        await env.DB.prepare("UPDATE withdrawal_requests SET fincra_payout_status='unknown',fincra_payout_updated_at=? WHERE id=? AND fincra_customer_reference=?")
          .bind(new Date().toISOString(),row.id,customerReference).run();
        return json({success:false,error:"Fincra did not return a definitive payout result. Use Reconcile before taking any further action.",customerReference},502);
      }
      const outcome=await applyResult(env,{...row,fincra_customer_reference:customerReference},result.data);
      return json({success:true,status:outcome,customerReference,providerReference:result.data.reference||null,message:outcome==="successful"?"Fincra confirmed the payout successful.":outcome==="failed"?"Fincra confirmed failure and the reserved funds were refunded.":"Fincra accepted the payout; it is still processing. Reconcile later."});
    } catch {
      await env.DB.prepare("UPDATE withdrawal_requests SET fincra_payout_status='unknown',fincra_payout_updated_at=? WHERE id=? AND fincra_customer_reference=?")
        .bind(new Date().toISOString(),row.id,customerReference).run();
      return json({success:false,error:"Payout response is uncertain. Funds remain reserved. Reconcile by the saved customer reference; never send again.",customerReference},502);
    }
  }

  if(!row.fincra_customer_reference) return json({success:false,error:"No Fincra customer reference exists. No payout has been initiated."},409);
  if(!["initiating","processing","unknown"].includes(row.fincra_payout_status)) return json({success:false,error:"This payout does not require reconciliation."},409);
  try {
    const response=await fetch("https://api.fincra.com/disbursements/payouts/customer-reference/"+encodeURIComponent(row.fincra_customer_reference),{
      headers:{"accept":"application/json","api-key":env.FINCRA_API_KEY}
    });
    const result=await response.json().catch(()=>({}));
    if(!response.ok || !result?.data) return json({success:false,error:"Fincra has not returned a definitive status. Keep funds reserved and reconcile again later."},502);
    const outcome=await applyResult(env,row,result.data);
    return json({success:true,status:outcome,customerReference:row.fincra_customer_reference,message:"Fincra status checked: "+outcome});
  } catch {
    return json({success:false,error:"Could not verify the payout. Funds remain reserved."},502);
  }
}
