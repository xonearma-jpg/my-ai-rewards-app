function json(body,status=200){return new Response(JSON.stringify(body),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}});}
function readCookie(request,name){for(const part of (request.headers.get("Cookie")||"").split(";")){const i=part.indexOf("=");if(i>=0&&part.slice(0,i).trim()===name)return part.slice(i+1).trim();}return null;}
async function hashToken(token){const bytes=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(token));let binary="";for(const b of new Uint8Array(bytes))binary+=String.fromCharCode(b);return btoa(binary);}
export async function onRequestGet({request,env}){
  if(request.method!=="GET")return json({success:false,error:"Method not allowed."},405);
  if(!env.DB)return json({success:false,error:"Database is not configured."},500);
  const token=readCookie(request,"trainai_session");
  if(!token)return json({success:false,error:"Please sign in again."},401);
  const session=await env.DB.prepare("SELECT user_id,expires_at FROM sessions WHERE token_hash=?").bind(await hashToken(token)).first();
  if(!session||!session.expires_at||Date.parse(session.expires_at)<=Date.now())return json({success:false,error:"Your session has expired."},401);
  const reference=new URL(request.url).searchParams.get("reference")||"";
  if(!/^[A-Za-z0-9_-]{8,120}$/.test(reference))return json({success:false,error:"Invalid deposit reference."},400);
  const deposit=await env.DB.prepare("SELECT payment_status,amount_ugx,currency FROM wallet_deposits WHERE user_id=? AND (merchant_reference=? OR provider_reference=?)").bind(session.user_id,reference,reference).first();
  if(!deposit)return json({success:false,error:"Deposit not found."},404);
  return json({success:true,status:deposit.payment_status,amountUGX:deposit.amount_ugx,currency:deposit.currency});
}
