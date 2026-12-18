const {createHash,randomUUID,timingSafeEqual}=require('node:crypto')
const hash=v=>createHash('sha256').update(String(v)).digest('hex')
const equal=(a,b)=>timingSafeEqual(Buffer.from(hash(a)),Buffer.from(hash(b)))
module.exports=async(req,res)=>{
 res.setHeader('Cache-Control','private, no-store')
 const reply=(code,v={})=>res.status(code).json(v)
 const {SUPABASE_URL:url,SUPABASE_SECRET_KEY:key,ADMIN_LOGIN:user,ADMIN_PASSWORD:pass}=process.env
 if(!url||!key)return reply(503)
 const {mode,q}=req.query, m=req.method, b=req.body||{}
 if(m!=='GET'&&(req.headers.origin!=='https://'+req.headers.host||!req.headers['content-type']?.startsWith('application/json')))return reply(403)
 async function db(path,method='GET',data){
  const headers={apikey:key,'Content-Type':'application/json'}
  if(key.startsWith('eyJ'))headers.Authorization='Bearer '+key
  if(method==='DELETE')headers.Prefer='return=representation'
  const r=await fetch(url.replace(/\/$/,'')+'/rest/v1/class10v_'+path,{headers,method,body:JSON.stringify(data)})
  if(!r.ok)throw r.status
  return method==='POST'?null:r.json()
 }
 try{
 const sid=(req.headers.cookie||'').match(/(?:^|; *)__Host-seat=([a-f0-9-]{36})(?:;|$)/)?.[1]
 const token=x=>hash(JSON.stringify([user,pass,x]))
 const cookie=x=>res.setHeader('Set-Cookie','__Host-seat='+x+'; Max-Age='+(x?28800:0)+'; Path=/; HttpOnly; Secure; SameSite=Strict')
 if(mode==='login'&&m==='POST'){
  if(!user||!pass)return reply(503)
  if(typeof b.login!=='string'||typeof b.pass!=='string'||!equal(b.login,user)||!equal(b.pass,pass))return reply(401)
  const id=randomUUID()
  await db('sessions?expires_at=lt.'+new Date().toISOString(),'DELETE')
  await db('sessions','POST',{token:token(id),expires_at:new Date(Date.now()+28800000).toISOString()})
  cookie(id);return reply(200)
 }
 if(mode==='logout'&&m==='POST'){
  if(sid)await db('sessions?token=eq.'+token(sid),'DELETE')
  cookie('');return reply(200)
 }
 const admin=mode==='admin'
 if(admin&&(!user||!pass||!sid||!(await db('sessions?select=token&token=eq.'+token(sid)+'&expires_at=gt.'+new Date().toISOString())).length))return reply(401)
 const k=req.headers['x-key']
 if((!admin&&mode!=='list')||!['3','4'].includes(q)||!/^[a-f0-9-]{36}$/.test(k||''))return reply(400)
 const owner=hash(k),path='seats?quarter=eq.'+q
 if(m!=='GET'){
  if(!admin&&q==='3')return reply(403)
  if(!Number.isInteger(b.id)||b.id<1||b.id>30||typeof b.name!=='string'||!b.name.trim()||b.name.length>24)return reply(400)
  if(m==='POST')await db('seats','POST',{quarter:+q,id:b.id,name:b.name.trim(),owner_hash:admin?hash(randomUUID()):owner})
  else if(m==='DELETE'){
   const filter=path+'&id=eq.'+b.id+'&name=eq.'+encodeURIComponent('"'+b.name.replace(/["\\]/g,c=>'\\'+c)+'"')+(admin?'':'&owner_hash=eq.'+owner)
   if(!(await db(filter,'DELETE')).length)return reply(409)
  }else return reply(405)
 }
 return reply(200,(await db(path+'&select=id,name,owner_hash')).map(x=>({id:x.id,name:x.name,mine:x.owner_hash===owner})))
 }catch(e){return reply(e===409?409:502)}
}
