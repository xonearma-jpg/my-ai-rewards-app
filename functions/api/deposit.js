function json(body,status=200){return new Response(JSON.stringify(body),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}});}
function cookie(req,n){for(const p of (req.headers.get("Cookie")||"").split(";")){const i=p.indexOf("=");if(i>=0&&p.slice(0,i).trim()===n)return p.slice(i+1).trim();}return null;}
async function tokenHash(t){const b=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(t));let x="";for(const v of new Uint8Array(b))x+=String.fromCharCode(v);return btoa(x);}
function phone(v){const d=String(v||"").replace(/\D/g,"");if(/^256[37]\d{8}$/.test(d))return d;if(/^0[37]\d{8}$/.test(d))return "256"+d.slice(1);if(/^[37]\d{8}$/.test(d))return "256"+d;return null;}
async function api(env,path,body){if(!env.RUKAPAY_API_KEY)throw Error("RukaPay API key missing");const r=await fetch("https://api.rukapay.net/api/v1/gateway"+path,{method:body?"POST":"GET",headers:{"x-api-key":env.RUKAPAY_API_KEY,"Content-Type":"application/json"},body:body?JSON.stringify(body):undefined});const j=await r.json().catch(()=>({}));if(!r.ok||j.success!==true)throw Error(j.message||"RukaPay request failed");return j;}
export async function onRequestPost({request,env}){
 if(request.method!=="POST")return json({success:false,error:"Method not allowed."},405);
 if(!env.DB)return json({success:false,error:"Database unavailable."},500);
 const origin=request.headers.get("Origin");if(origin&&origin!==new URL(request.url).origin)return json({success:false,error:"Invalid origin."},403);
 if(!env.RUKAPAY_API_KEY)return json({success:false,error:"RukaPay live API key is not configured."},503);
 const t=cookie(request,"trainai_session");if(!t)return json({success:false,error:"Please sign in."},401);
 const s=await env.DB.prepare("SELECT user_id,expires_at FROM sessions WHERE token_hash=?").bind(await tokenHash(t)).first();
 if(!s||!s.expires_at||Date.parse(s.expires_at)<=Date.now())return json({success:false,error:"Session expired."},401);
 const u=await env.DB.prepare("SELECT id,phone_number FROM users WHERE id=? AND account_status='active'").bind(s.user_id).first();if(!u)return json({success:false,error:"Account inactive."},403);
 let b;try{b=await request.json();}catch{return json({success:false,error:"Invalid JSON."},400);}
 const amount=b.amount,msisdn=phone(b.phoneNumber||u.phone_number),network=String(b.network||"").toUpperCase();
 if(!Number.isSafeInteger(amount)||amount<1000||amount>7000000)return json({success:false,error:"Deposit must be 1,000–7,000,000 UGX."},400);
 if(!msisdn||!["MTN","AIRTEL"].includes(network))return json({success:false,error:"Enter a valid MTN or Airtel number."},400);
 const id=crypto.randomUUID(),ref="TA-DEP-"+id.replace(/-/g,"").toUpperCase();
 await env.DB.prepare("INSERT INTO wallet_deposits (id,user_id,amount_ugx,merchant_reference) VALUES (?,?,?,?)").bind(id,u.id,amount,ref).run();
 try{
  const j=await api(env,"/process-transfer",{transactionMode:"PARTNER_COLLECT_MNO",amount,currency:"UGX",phoneNumber:msisdn,mnoProvider:network,narration:"TrainAI.ug wallet deposit",partnerReference:ref,callbackUrl:new URL("/api/rukapay-webhook",request.url).toString(),metadata:{platform:"TrainAI.ug",depositId:id}});
  const tx=j.transaction||{};
  await env.DB.prepare("UPDATE wallet_deposits SET provider_reference=?,provider_transaction_id=?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND payment_status='pending'").bind(tx.reference?String(tx.reference):null,tx.transactionId?String(tx.transactionId):null,id).run();
  if(String(tx.status||"").toUpperCase()==="FAILED"){
   await env.DB.prepare("UPDATE wallet_deposits SET payment_status='failed',updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND payment_status='pending'").bind(id).run();
   return json({success:false,error:"RukaPay could not initiate the mobile-money collection."},502);
  }
  return json({success:true,status:String(tx.status||"PENDING").toLowerCase(),reference:ref,message:"Approve the mobile-money prompt. Your wallet is credited after RukaPay confirms payment."},202);
 }catch{return json({success:false,error:"RukaPay response is uncertain. Deposit remains pending for reconciliation; do not submit again.",reference:ref},502);}
}