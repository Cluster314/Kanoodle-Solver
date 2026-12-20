const encoder = new TextEncoder();
let cachedGoogleToken = null;
let cachedGoogleTokenUntil = 0;

function json(data, status=200) {
  return new Response(JSON.stringify(data), {status, headers:{"content-type":"application/json","access-control-allow-origin":"*","access-control-allow-headers":"content-type,authorization","access-control-allow-methods":"GET,POST,OPTIONS"}});
}
function b64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
}
function unb64url(value) {
  const base = value.replace(/-/g,"+").replace(/_/g,"/");
  const raw = atob(base + "=".repeat((4-base.length%4)%4));
  return Uint8Array.from(raw, c=>c.charCodeAt(0));
}
function pemBytes(pem) {
  return Uint8Array.from(atob(pem.replace(/-----[^-]+-----/g,"").replace(/\s/g,"")), c=>c.charCodeAt(0));
}
async function hmac(value, secret) {
  const key = await crypto.subtle.importKey("raw",encoder.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC",key,encoder.encode(value)));
}
async function makeSession(uid, username, secret) {
  const payload = b64url(encoder.encode(JSON.stringify({uid,username,exp:Date.now()+7*86400000})));
  return payload+"."+b64url(await hmac(payload,secret));
}
async function readSession(request, secret) {
  const token = (request.headers.get("authorization")||"").replace(/^Bearer\s+/i,"");
  const parts = token.split(".");
  if(parts.length!==2) return null;
  const expected = await hmac(parts[0],secret);
  const actual = unb64url(parts[1]);
  if(expected.length!==actual.length || !expected.every((v,i)=>v===actual[i])) return null;
  try {
    const data = JSON.parse(new TextDecoder().decode(unb64url(parts[0])));
    return data.exp>Date.now() ? data : null;
  } catch { return null; }
}
async function googleAccessToken(env) {
  if(cachedGoogleToken && cachedGoogleTokenUntil>Date.now()+60000) return cachedGoogleToken;
  const now = Math.floor(Date.now()/1000);
  const header = b64url(encoder.encode(JSON.stringify({alg:"RS256",typ:"JWT"})));
  const claim = b64url(encoder.encode(JSON.stringify({iss:env.GCP_SERVICE_ACCOUNT_EMAIL,scope:"https://www.googleapis.com/auth/datastore",aud:"https://oauth2.googleapis.com/token",iat:now,exp:now+3600})));
  const unsigned = header+"."+claim;
  const key = await crypto.subtle.importKey("pkcs8",pemBytes(env.GCP_PRIVATE_KEY),{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["sign"]);
  const signature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5",key,encoder.encode(unsigned)));
  const assertion = unsigned+"."+b64url(signature);
  const response = await fetch("https://oauth2.googleapis.com/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"urn:ietf:params:oauth:grant-type:jwt-bearer",assertion})});
  const data = await response.json();
  if(!response.ok) throw new Error(data.error_description||"Google service login failed.");
  cachedGoogleToken=data.access_token;
  cachedGoogleTokenUntil=Date.now()+(data.expires_in||3600)*1000;
  return cachedGoogleToken;
}
async function firestoreCommit(env,writes) {
  const token=await googleAccessToken(env);
  const response=await fetch("https://firestore.googleapis.com/v1/projects/"+env.GCP_PROJECT_ID+"/databases/(default)/documents:commit",{
    method:"POST",
    headers:{authorization:"Bearer "+token,"content-type":"application/json"},
    body:JSON.stringify({writes})
  });
  const data=await response.json().catch(()=>({}));
  if(!response.ok) throw new Error(data.error?.message||"Firestore transaction failed.");
  return data;
}
async function firestore(env, path, options={}) {
  const token = await googleAccessToken(env);
  const response = await fetch("https://firestore.googleapis.com/v1/projects/"+env.GCP_PROJECT_ID+"/databases/(default)/documents/"+path,{
    ...options,headers:{authorization:"Bearer "+token,"content-type":"application/json",...(options.headers||{})}
  });
  const data = await response.json().catch(()=>({}));
  if(!response.ok && response.status!==404 && response.status!==409) throw new Error(data.error?.message||"Firestore request failed.");
  return {status:response.status,data};
}
function fieldsToObject(fields={}) {
  const out={};
  for(const [key,value] of Object.entries(fields)) {
    if("stringValue" in value) out[key]=value.stringValue;
    else if("integerValue" in value) out[key]=Number(value.integerValue);
    else if("booleanValue" in value) out[key]=value.booleanValue;
    else if("timestampValue" in value) out[key]=value.timestampValue;
    else if("nullValue" in value) out[key]=null;
  }
  return out;
}
function objectToFields(object) {
  const fields={};
  for(const [key,value] of Object.entries(object)) {
    if(typeof value==="string") fields[key]={stringValue:value};
    else if(typeof value==="number") fields[key]={integerValue:String(value)};
    else if(typeof value==="boolean") fields[key]={booleanValue:value};
    else if(value===null) fields[key]={nullValue:null};
  }
  return fields;
}
async function passwordHash(password,salt) {
  const key=await crypto.subtle.importKey("raw",encoder.encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:unb64url(salt),iterations:310000,hash:"SHA-256"},key,256);
  return b64url(new Uint8Array(bits));
}
function equalText(a,b) {
  if(a.length!==b.length) return false;
  let diff=0;
  for(let i=0;i<a.length;i++) diff|=a.charCodeAt(i)^b.charCodeAt(i);
  return diff===0;
}
function normalizeGrid(value) {
  if(typeof value!=="string" || value.length!==55 || !/^[ROYGDLBPMKWA]{55}$/.test(value)) throw new Error("Invalid 55-cell grid.");
  return value;
}
function flipGrid(value, x, y) {
  const out=Array(55);
  for(let r=0;r<5;r++) for(let c=0;c<11;c++) out[(y?4-r:r)*11+(x?10-c:c)]=value[r*11+c];
  return out.join("");
}
async function sha(value) {
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256",encoder.encode(value)))].map(v=>v.toString(16).padStart(2,"0")).join("");
}
async function handle(request,env) {
  if(request.method==="OPTIONS") return new Response(null,{headers:{"access-control-allow-origin":"*","access-control-allow-headers":"content-type,authorization","access-control-allow-methods":"GET,POST,OPTIONS"}});
  const url=new URL(request.url);
  try {
    if(url.pathname==="/register" && request.method==="POST") {
      const {username,password}=await request.json();
      const name=String(username||"").trim().toLowerCase();
      if(!/^[a-z0-9_]{3,20}$/.test(name)) return json({error:"Username must be 3–20 letters, numbers or underscores."},400);
      if(typeof password!=="string" || password.length<8 || password.length>128) return json({error:"Password must be 8–128 characters."},400);
      const salt=b64url(crypto.getRandomValues(new Uint8Array(16)));
      const hash=await passwordHash(password,salt);
      const uid=crypto.randomUUID();
      const root="projects/"+env.GCP_PROJECT_ID+"/databases/(default)/documents/";
      try {
        await firestoreCommit(env,[
          {update:{name:root+"usernames/"+name,fields:objectToFields({uid,username:name,createdAt:new Date().toISOString()})},currentDocument:{exists:false}},
          {update:{name:root+"accounts/"+uid,fields:objectToFields({uid,username:name,salt,passwordHash:hash,iterations:310000})},currentDocument:{exists:false}}
        ]);
      } catch(error) {
        if(/ALREADY_EXISTS|FAILED_PRECONDITION|already exists|condition/i.test(error.message)) return json({error:"That username is already taken."},409);
        throw error;
      }
      return json({token:await makeSession(uid,name,env.SESSION_SECRET),username:name});
    }
    if(url.pathname==="/login" && request.method==="POST") {
      const {username,password}=await request.json();
      const name=String(username||"").trim().toLowerCase();
      if(typeof password!=="string" || password.length>128) return json({error:"Incorrect username or password."},401);
      const lookup=await firestore(env,"usernames/"+encodeURIComponent(name));
      if(lookup.status===404) return json({error:"Incorrect username or password."},401);
      const uid=fieldsToObject(lookup.data.fields).uid;
      const account=await firestore(env,"accounts/"+uid);
      if(account.status===404) return json({error:"Incorrect username or password."},401);
      const saved=fieldsToObject(account.data.fields);
      const actual=await passwordHash(password,saved.salt);
      if(!equalText(actual,saved.passwordHash)) return json({error:"Incorrect username or password."},401);
      return json({token:await makeSession(uid,name,env.SESSION_SECRET),username:name});
    }
    if(url.pathname==="/submit-grid" && request.method==="POST") {
      const session=await readSession(request,env.SESSION_SECRET);
      if(!session) return json({error:"Please log in again."},401);
      const {layout}=await request.json();
      const original=normalizeGrid(layout);
      const variants=[original,flipGrid(original,true,false),flipGrid(original,false,true),flipGrid(original,true,true)];
      const canonical=variants.slice().sort()[0];
      const id=await sha(canonical);
      const existing=await firestore(env,"completedGrids/"+id);
      if(existing.status===200) {
        const previous=fieldsToObject(existing.data.fields);
        return json({accepted:false,type:previous.layout===original?"already-completed":"flipped-version",username:previous.username||"another player"});
      }
      const root="projects/"+env.GCP_PROJECT_ID+"/databases/(default)/documents/";
      try {
        await firestoreCommit(env,[{update:{name:root+"completedGrids/"+id,fields:objectToFields({layout:original,fingerprint:id,username:session.username,playerId:session.uid,completedAt:new Date().toISOString()})},currentDocument:{exists:false}}]);
        return json({accepted:true,type:"new"});
      } catch(error) {
        if(/ALREADY_EXISTS|FAILED_PRECONDITION|already exists|condition/i.test(error.message)) {
          const again=await firestore(env,"completedGrids/"+id);
          const previous=fieldsToObject(again.data.fields);
          return json({accepted:false,type:previous.layout===original?"already-completed":"flipped-version",username:previous.username||"another player"});
        }
        throw error;
      }
    }
    if(url.pathname==="/closest-grid" && request.method==="POST") {
      const session=await readSession(request,env.SESSION_SECRET);
      if(!session) return json({error:"Please log in again."},401);
      const {layout}=await request.json();
      const target=normalizeGrid(layout);
      const result=await firestore(env,"completedGrids?pageSize=1000");
      const docs=result.data.documents||[];
      let closest=null,best=-1;
      for(const doc of docs) {
        const saved=fieldsToObject(doc.fields);
        if(typeof saved.layout!=="string" || saved.layout.length!==55) continue;
        let matches=0;
        for(let i=0;i<55;i++) if(target[i]===saved.layout[i]) matches++;
        if(matches>best){best=matches;closest={username:saved.username||"Player",matches,total:55,layout:saved.layout};}
      }
      return json(closest);
    }
    return json({error:"Not found."},404);
  } catch(error) {
    return json({error:error.message||"Server error."},500);
  }
}
export default {fetch:handle};
