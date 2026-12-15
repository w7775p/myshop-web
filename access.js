let data=null;
const $=id=>document.getElementById(id);
const dbName="myshop-remember-v1",storeName="keys",keyId="shop-key";
const decode=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function openDB(){return new Promise((resolve,reject)=>{const r=indexedDB.open(dbName,1);r.onupgradeneeded=()=>r.result.createObjectStore(storeName);r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error)})}
async function dbOp(mode,action){const db=await openDB();try{return await new Promise((resolve,reject)=>{const tx=db.transaction(storeName,mode);const r=action(tx.objectStore(storeName));tx.oncomplete=()=>resolve(r.result);tx.onerror=()=>reject(tx.error);tx.onabort=()=>reject(tx.error||new Error("设备存储失败"))})}finally{db.close()}}
const loadKey=()=>dbOp("readonly",s=>s.get(keyId));
const saveKey=(key,salt)=>dbOp("readwrite",s=>s.put({key,salt},keyId));
const deleteKey=()=>dbOp("readwrite",s=>s.delete(keyId));
export async function lockDevice(){await deleteKey();data=null}
async function derive(password,e){const raw=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveKey"]);return crypto.subtle.deriveKey({name:"PBKDF2",salt:decode(e.salt),iterations:e.iterations,hash:"SHA-256"},raw,{name:"AES-GCM",length:256},false,["decrypt"])}
async function decrypt(key,e){const bytes=await crypto.subtle.decrypt({name:"AES-GCM",iv:decode(e.iv),tagLength:128},key,decode(e.ciphertext));const result=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));if(!result||typeof result!=="object"||Object.keys(result).length!==9||Object.values(result).some(x=>typeof x!=="string"))throw Error("数据格式错误");return result}
export async function unlock(){const form=$("access-form"),input=$("access-password"),error=$("access-error"),button=form.querySelector("button");button.disabled=true;button.textContent="正在读取…";let envelope;
try{const r=await fetch("./data.enc.json",{cache:"no-store",credentials:"omit",redirect:"error"});if(!r.ok)throw Error("数据下载失败 "+r.status);envelope=await r.json();if(envelope.version!==1||envelope.kdf!=="PBKDF2-SHA256"||envelope.iterations!==600000||decode(envelope.salt).length!==16||decode(envelope.iv).length!==12)throw Error("不支持的数据格式")}catch(e){error.hidden=false;error.textContent=e.message+"，请刷新重试。";button.textContent="读取失败";return new Promise(()=>{})}
try{const cached=await loadKey();if(cached?.salt===envelope.salt){data=await decrypt(cached.key,envelope);return}if(cached)await deleteKey()}catch{try{await deleteKey()}catch{}}
button.disabled=false;button.textContent="解锁";
return new Promise(resolve=>{form.addEventListener("submit",async e=>{e.preventDefault();if(button.disabled)return;button.disabled=true;button.textContent="正在解锁…";error.hidden=true;try{const key=await derive(input.value,envelope);data=await decrypt(key,envelope);input.value="";if($("remember-device").checked){try{await saveKey(key,envelope.salt)}catch{alert("本浏览器无法记住设备，本次仍可使用。")}}else{try{await deleteKey()}catch{}}resolve()}catch{input.value="";error.hidden=false;error.textContent="密码错误，或加密数据已更换。请重新输入。";button.disabled=false;button.textContent="解锁";input.focus()}})})}
export async function readPrivateCSV(name){if(!data||!Object.hasOwn(data,name))throw Error("数据尚未解锁");return data[name]}
