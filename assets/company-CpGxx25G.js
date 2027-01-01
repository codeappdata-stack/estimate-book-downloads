import{$ as e,C as t,Cn as n,Ct as r,Ei as i,Et as a,Ga as o,Gt as s,H as c,J as l,Q as u,Sa as d,Sn as f,St as p,W as m,Xt as h,Y as g,_t as _,ai as v,b as y,bn as b,bt as x,ci as S,d as C,dn as ee,dt as w,fn as te,gi as T,gt as E,h as D,hi as O,it as k,mn as ne,p as re,pi as A,pn as ie,si as j,ui as ae,vt as M,wn as oe,xt as se,yt as ce}from"./TopBar-CNUrx-2W.js";import{t as N}from"./defineProperty-BbfpZ9Tg.js";var le=`
const ENC_MAGIC = [0x45, 0x42, 0x4b, 0x45, 0x4e, 0x43, 0x30, 0x31];
const ENC_HEADER_LEN = 41;
const STORE_KEYS = ['customers', 'items', 'estimates', 'payments', 'purchases', 'journals', 'staff', 'deletedBills', 'stockAdjustments', 'tallyMerges', 'tallyConfigs'];

let parsedStores = null;
let encMeta = null;
let encBuckets = null;

function isObj(v) { return !!v && typeof v === 'object' && !Array.isArray(v); }
function hasId(v) { return isObj(v) && typeof v.id === 'string' && v.id.length > 0; }
function hasCompanyId(v) { return isObj(v) && typeof v.companyId === 'string' && v.companyId.length > 0; }
function dedupeById(arr) {
  if (arr.length <= 1) return arr;
  const map = new Map();
  for (let i = 0; i < arr.length; i++) map.set(arr[i].id, arr[i]);
  return map.size === arr.length ? arr : Array.from(map.values());
}
function dedupeByCompanyId(arr) {
  if (arr.length <= 1) return arr;
  const map = new Map();
  for (let i = 0; i < arr.length; i++) map.set(arr[i].companyId, arr[i]);
  return map.size === arr.length ? arr : Array.from(map.values());
}

async function gzipDecompressBytes(raw) {
  if (typeof DecompressionStream !== 'function') {
    throw new Error('This device does not support gzip decompression needed for this backup file.');
  }
  const stream = new Blob([raw]).stream().pipeThrough(new DecompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function gzipCompressBytes(raw) {
  if (typeof CompressionStream !== 'function') {
    return { bytes: raw, compressed: false };
  }
  try {
    const stream = new Blob([raw]).stream().pipeThrough(new CompressionStream('gzip'));
    return { bytes: new Uint8Array(await new Response(stream).arrayBuffer()), compressed: true };
  } catch {
    return { bytes: raw, compressed: false };
  }
}

async function deriveKey(password, salt, iterations, usage) {
  const mat = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    mat,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

self.onmessage = async (ev) => {
  const msg = ev.data || {};
  try {
    if (msg.op === 'open') {
      const bytes = new Uint8Array(msg.buffer);
      let rawBytes = bytes;
      if (msg.encrypted) {
        if (bytes.length < ENC_HEADER_LEN + 16) throw new Error('This file is not an encrypted EstiPro backup (.ebb).');
        for (let i = 0; i < ENC_MAGIC.length; i++) {
          if (bytes[i] !== ENC_MAGIC[i]) throw new Error('This file is not an encrypted EstiPro backup (.ebb).');
        }
        if (!msg.password) throw new Error('Enter the backup password to unlock this file.');
        const header = bytes.slice(0, ENC_HEADER_LEN);
        const flag = header[8];
        const iterations = new DataView(header.buffer, header.byteOffset, header.byteLength).getUint32(9, false);
        if (iterations < 10000 || iterations > 5000000 || (flag !== 0 && flag !== 1)) {
          throw new Error('Backup header is invalid or corrupted.');
        }
        const key = await deriveKey(msg.password, bytes.slice(13, 29), iterations, 'decrypt');
        let plainBuf;
        try {
          plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(29, 41), additionalData: header }, key, bytes.slice(ENC_HEADER_LEN));
        } catch {
          throw new Error('Incorrect backup password or corrupted backup file.');
        }
        rawBytes = flag === 1 ? await gzipDecompressBytes(new Uint8Array(plainBuf)) : new Uint8Array(plainBuf);
      }

      const jsonText = new TextDecoder().decode(rawBytes);
      rawBytes = null;
      let raw;
      try {
        raw = JSON.parse(jsonText);
      } catch {
        throw new Error('This file is not a valid backup (it is not JSON).');
      }
      if (!isObj(raw) || raw.app !== 'estimate-book' || !isObj(raw.data)) {
        throw new Error('This file is not an EstiPro backup.');
      }
      if (typeof raw.version !== 'number' || raw.version > 2) {
        throw new Error('This backup was made by a newer version of the app. Please update the app first.');
      }
      const d = raw.data;
      const filterList = (k) => (Array.isArray(d[k]) ? d[k].filter(hasId) : []);
      const filterCompanyList = (k) => (Array.isArray(d[k]) ? d[k].filter(hasCompanyId) : []);
      const companies = dedupeById(filterList('companies').filter((c) => isObj(c.settings) && typeof c.name === 'string'));
      if (companies.length === 0) throw new Error('This backup has no company in it.');

      parsedStores = {
        customers: dedupeById(filterList('customers')),
        items: dedupeById(filterList('items')).map((it) => {
          if (it && 'searchTokens' in it) {
            const { searchTokens: _omit, ...rest } = it;
            return rest;
          }
          return it;
        }),
        estimates: dedupeById(filterList('estimates').filter((e) => Array.isArray(e.lines))),
        payments: dedupeById(filterList('payments')),
        purchases: dedupeById(filterList('purchases').filter((p) => Array.isArray(p.lines))),
        journals: dedupeById(filterList('journals').filter((j) => Array.isArray(j.lines))),
        staff: dedupeById(filterList('staff')),
        deletedBills: dedupeById(filterList('deletedBills')),
        stockAdjustments: dedupeById(filterList('stockAdjustments')),
        tallyMerges: dedupeById(filterList('tallyMerges')),
        tallyConfigs: dedupeByCompanyId(filterCompanyList('tallyConfigs')).map((cfg) => {
          if (cfg && typeof cfg === 'object') {
            const { tallyHost: _h, tallyPort: _p, tallyCompanyName: _c, ...rest } = cfg;
            return rest;
          }
          return cfg;
        }),
      };
      const counts = { companies: companies.length };
      for (const k of STORE_KEYS) counts[k] = parsedStores[k].length;

      self.postMessage({
        op: 'ready',
        id: msg.id,
        meta: {
          app: 'estimate-book',
          version: raw.version,
          exportedAt: typeof raw.exportedAt === 'string' ? raw.exportedAt : '',
          companies,
          activeCompanyId: typeof d.activeCompanyId === 'string' ? d.activeCompanyId : null,
          counts,
        },
      });
      return;
    }

    if (msg.op === 'next') {
      const list = (parsedStores && parsedStores[msg.store]) || [];
      const rows = list.slice(msg.offset, msg.offset + msg.limit);
      self.postMessage({ op: 'chunk', id: msg.id, rows });
      return;
    }

    if (msg.op === 'dropStore') {
      if (parsedStores && msg.store) parsedStores[msg.store] = [];
      self.postMessage({ op: 'dropped', id: msg.id });
      return;
    }

    if (msg.op === 'encryptInit') {
      encMeta = msg.meta;
      encBuckets = {};
      for (const k of STORE_KEYS) encBuckets[k] = [];
      self.postMessage({ op: 'encAck', id: msg.id });
      return;
    }

    if (msg.op === 'encryptChunk') {
      const bucket = encBuckets[msg.store];
      for (let i = 0; i < msg.rows.length; i++) {
        const row = msg.rows[i];
        if (msg.store === 'items' && row && typeof row === 'object' && 'searchTokens' in row) {
          const { searchTokens: _omit, ...clean } = row;
          bucket.push(JSON.stringify(clean));
        } else if (msg.store === 'tallyConfigs' && row && typeof row === 'object') {
          const { tallyHost: _h, tallyPort: _p, tallyCompanyName: _c, ...clean } = row;
          bucket.push(JSON.stringify(clean));
        } else {
          bucket.push(JSON.stringify(row));
        }
      }
      self.postMessage({ op: 'encAck', id: msg.id });
      return;
    }

    if (msg.op === 'encryptFinish') {
      const parts = [
        '{"app":', JSON.stringify(encMeta.app),
        ',"version":', JSON.stringify(encMeta.version),
        ',"exportedAt":', JSON.stringify(encMeta.exportedAt),
        ',"data":{"companies":', JSON.stringify(encMeta.companies),
      ];
      for (const k of STORE_KEYS) {
        parts.push(',"', k, '":[');
        const list = encBuckets[k];
        for (let i = 0; i < list.length; i++) {
          if (i > 0) parts.push(',');
          parts.push(list[i]);
        }
        parts.push(']');
        encBuckets[k] = [];
      }
      parts.push(',"activeCompanyId":', JSON.stringify(encMeta.activeCompanyId), '}}');
      const jsonBytes = new TextEncoder().encode(parts.join(''));
      parts.length = 0;
      const { bytes: payload, compressed } = await gzipCompressBytes(jsonBytes);

      const salt = new Uint8Array(16);
      const iv = new Uint8Array(12);
      crypto.getRandomValues(salt);
      crypto.getRandomValues(iv);
      const header = new Uint8Array(ENC_HEADER_LEN);
      header.set(ENC_MAGIC, 0);
      header[8] = compressed ? 1 : 0;
      new DataView(header.buffer).setUint32(9, msg.iterations, false);
      header.set(salt, 13);
      header.set(iv, 29);

      const key = await deriveKey(msg.password, salt, msg.iterations, 'encrypt');
      const encBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: header }, key, payload);
      const out = new Uint8Array(ENC_HEADER_LEN + encBuf.byteLength);
      out.set(header, 0);
      out.set(new Uint8Array(encBuf), ENC_HEADER_LEN);
      encMeta = null;
      encBuckets = null;
      self.postMessage({ op: 'encrypted', id: msg.id, buffer: out.buffer }, [out.buffer]);
      return;
    }

    if (msg.op === 'close') {
      parsedStores = null;
      encMeta = null;
      encBuckets = null;
      self.close();
    }
  } catch (err) {
    self.postMessage({ op: 'error', id: msg.id, message: err && err.message ? err.message : String(err) });
  }
};
`;function ue(){return typeof Worker==`function`&&typeof Blob==`function`&&typeof URL<`u`&&typeof URL.createObjectURL==`function`}function de(){if(!ue())return null;try{return new fe}catch(e){return null}}var fe=class{constructor(){N(this,`worker`,void 0),N(this,`url`,void 0),N(this,`seq`,0),N(this,`pending`,new Map),N(this,`closed`,!1);let e=new Blob([le],{type:`text/javascript`});this.url=URL.createObjectURL(e);try{this.worker=new Worker(this.url)}catch(e){try{URL.revokeObjectURL(this.url)}catch(e){}throw e}this.worker.onmessage=e=>{let t=e.data;if(!t||typeof t.id!=`number`)return;let n=this.pending.get(t.id);n&&(this.pending.delete(t.id),t.op===`error`?n.reject(Error(t.message||`Backup worker failed`)):n.resolve(t))},this.worker.onerror=e=>{let t=Error(e.message||`Backup worker error`);for(let[,e]of this.pending)e.reject(t);this.pending.clear()}}call(e,t){if(this.closed)return Promise.reject(Error(`Backup worker closed`));let n=++this.seq;return new Promise((r,i)=>{this.pending.set(n,{resolve:r,reject:i}),this.worker.postMessage({...e,id:n},t==null?[]:t)})}async open(e,t,n=``){let r=e.slice();return(await this.call({op:`open`,encrypted:t,password:n,buffer:r.buffer},[r.buffer])).meta}async readChunk(e,t,n){return(await this.call({op:`next`,store:e,offset:t,limit:n})).rows}async dropStore(e){await this.call({op:`dropStore`,store:e})}async encryptInit(e){await this.call({op:`encryptInit`,meta:e})}async encryptChunk(e,t){t.length!==0&&await this.call({op:`encryptChunk`,store:e,rows:t})}async encryptFinish(e,t){let n=await this.call({op:`encryptFinish`,password:e,iterations:t});return new Uint8Array(n.buffer)}close(){if(!this.closed){this.closed=!0;try{this.worker.postMessage({op:`close`})}catch(e){}this.worker.terminate(),URL.revokeObjectURL(this.url)}}},P=()=>new Promise(e=>setTimeout(e,4)),F=300,I=400;async function pe(){var e;let n=t(await y()),r=await ae(v),i=await j.companies.toArray(),a=(e=r?i.find(e=>e.id===r):void 0)==null?i[0]:e,o=a!=null&&a.settings.activeStaffId?await j.staff.get(a.settings.activeStaffId):void 0;return{lic:n,activeOp:o,isLocalStaff:!!(o&&o.active&&o.companyId===(a==null?void 0:a.id)),isPortalStaff:n.sessionRole===`staff`}}async function L(e){let{isLocalStaff:t,isPortalStaff:n}=await pe();if(t||n)throw Error(`Only the shop Owner can ${e}.`)}async function R(){let{lic:e,activeOp:t,isLocalStaff:n,isPortalStaff:r}=await pe();if((n||r)&&!(r?e.staffCanTakeBackup&&(!n||t!=null&&t.canTakeBackup):t!=null&&t.canTakeBackup))throw Error(`Staff members cannot take backup without Owner permission.`)}var z=`estimate-book`,B=2;async function V(e){let t=[],n=``;for(;;){let r=n?await e.where(`id`).above(n).limit(I).toArray():await e.orderBy(`id`).limit(I).toArray();if(r.length===0)break;n=r[r.length-1].id;for(let e=0;e<r.length;e++)t.push(r[e]);if(r.length<I)break;await P()}return t}async function me(){var e;await R();let[t,n,r,a,o,s,c]=await Promise.all([j.companies.toArray(),j.meta.get(v),j.staff.toArray(),j.deletedBills.toArray(),j.stockAdjustments.toArray(),j.tallyMerges.toArray(),j.tallyConfigs.toArray()]),l=c.map(u),d=await V(j.customers),f=await V(j.items),p=await V(j.estimates),m=await V(j.payments),h=await V(j.purchases),g=await V(j.journals);return{app:z,version:B,exportedAt:new Date().toISOString(),data:{companies:t,customers:d,items:f.map(e=>i(e)),estimates:p,payments:m,purchases:h,journals:g,staff:r,deletedBills:a,stockAdjustments:o,tallyMerges:s,tallyConfigs:l,activeCompanyId:(e=n==null?void 0:n.value)==null?null:e}}}async function he(){var e;await R();let[t,n,r,a,o,s,c]=await Promise.all([j.companies.toArray(),j.meta.get(v),j.staff.toArray(),j.deletedBills.toArray(),j.stockAdjustments.toArray(),j.tallyMerges.toArray(),j.tallyConfigs.toArray()]),l=c.map(u),d=[`{"app":${JSON.stringify(z)},"version":${B},"exportedAt":${JSON.stringify(new Date().toISOString())},"data":{"companies":${JSON.stringify(t)}`],f=async(e,t,n)=>{d.push(`,"${e}":[`);let r=``,i=!0;for(;;){let e=r?await t.where(`id`).above(r).limit(I).toArray():await t.orderBy(`id`).limit(I).toArray();if(e.length===0)break;r=e[e.length-1].id;let a=e.map(e=>JSON.stringify(n?n(e):e)).join(`,`);if(d.push(i?a:`,${a}`),i=!1,e.length<I)break;await P()}d.push(`]`)};return await f(`customers`,j.customers),await f(`items`,j.items,e=>i(e)),await f(`estimates`,j.estimates),await f(`payments`,j.payments),await f(`purchases`,j.purchases),await f(`journals`,j.journals),d.push(`,"staff":${JSON.stringify(r)},"deletedBills":${JSON.stringify(a)},"stockAdjustments":${JSON.stringify(o)},"tallyMerges":${JSON.stringify(s)},"tallyConfigs":${JSON.stringify(l)},"activeCompanyId":${JSON.stringify((e=n==null?void 0:n.value)==null?null:e)}}}`),new Blob(d,{type:`application/json`})}function ge(){return`estimate-book-backup-${d()}.ebb`}var H=new Uint8Array([69,66,75,69,78,67,48,49]),U=41,W=25e4;function G(){var e;let t=typeof globalThis<`u`?(e=globalThis.crypto)==null?void 0:e.subtle:void 0;if(!t)throw Error(`Encrypted backup requires a secure browser context (HTTPS, localhost, or Android app).`);return t}async function _e(e){if(typeof CompressionStream!=`function`)return{bytes:e,compressed:!1};try{let t=new Blob([e]).stream().pipeThrough(new CompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return{bytes:new Uint8Array(n),compressed:!0}}catch(t){return{bytes:e,compressed:!1}}}async function ve(e){if(typeof DecompressionStream!=`function`)throw Error(`This device does not support gzip decompression needed for this backup file.`);let t=new Blob([e]).stream().pipeThrough(new DecompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return new Uint8Array(n)}async function ye(e,t,n,r){let i=G(),a=await i.importKey(`raw`,new TextEncoder().encode(e),`PBKDF2`,!1,[`deriveKey`]);return i.deriveKey({name:`PBKDF2`,salt:t,iterations:n,hash:`SHA-256`},a,{name:`AES-GCM`,length:256},!1,[r])}function be(e){if(e.length<57)return!1;for(let t=0;t<H.length;t++)if(e[t]!==H[t])return!1;return!0}async function xe(e){await R();let t=e;if(t.length<6)throw Error(`Use a backup password of at least 6 characters.`);G();let n=de();if(n)try{var r;let[e,a]=await Promise.all([j.companies.toArray(),j.meta.get(v)]);await n.encryptInit({app:z,version:B,exportedAt:new Date().toISOString(),companies:e,activeCompanyId:(r=a==null?void 0:a.value)==null?null:r});let o=async(e,t,r)=>{let i=``;for(;;){let a=i?await t.where(`id`).above(i).limit(I).toArray():await t.orderBy(`id`).limit(I).toArray();if(a.length===0)break;i=a[a.length-1].id;let o=r?a.map(r):a;if(await n.encryptChunk(e,o),a.length<I)break;await P()}};await o(`customers`,j.customers),await o(`items`,j.items,e=>i(e)),await o(`estimates`,j.estimates),await o(`payments`,j.payments),await o(`purchases`,j.purchases),await o(`journals`,j.journals),await o(`staff`,j.staff),await o(`deletedBills`,j.deletedBills),await o(`stockAdjustments`,j.stockAdjustments),await o(`tallyMerges`,j.tallyMerges);let s=(await j.tallyConfigs.toArray()).map(u);s.length>0&&await n.encryptChunk(`tallyConfigs`,s);let c=await n.encryptFinish(t,W);return new Blob([c],{type:`application/octet-stream`})}finally{n.close()}let a=G(),o=await me(),{bytes:s,compressed:c}=await _e(new TextEncoder().encode(JSON.stringify(o))),l=new Uint8Array(16),d=new Uint8Array(12);crypto.getRandomValues(l),crypto.getRandomValues(d);let f=new Uint8Array(U);f.set(H,0),f[8]=+!!c,new DataView(f.buffer).setUint32(9,W,!1),f.set(l,13),f.set(d,29);let p=await ye(t,l,W,`encrypt`),m=await a.encrypt({name:`AES-GCM`,iv:d,additionalData:f},p,s),h=new Uint8Array(U+m.byteLength);return h.set(f,0),h.set(new Uint8Array(m),U),new Blob([h],{type:`application/octet-stream`})}async function Se(e,t){if(!be(e))throw Error(`This file is not an encrypted EstiPro backup (.ebb).`);if(!t)throw Error(`Enter the backup password to unlock this file.`);let n=G(),r=e.slice(0,U),i=r[8],a=new DataView(r.buffer,r.byteOffset,r.byteLength).getUint32(9,!1);if(a<1e4||a>5e6||i!==0&&i!==1)throw Error(`Backup header is invalid or corrupted.`);let o=e.slice(13,29),s=e.slice(29,41),c=e.slice(U),l=await ye(t,o,a,`decrypt`),u;try{u=await n.decrypt({name:`AES-GCM`,iv:s,additionalData:r},l,c)}catch(e){throw Error(`Incorrect backup password or corrupted backup file.`)}let d=i===1?await ve(new Uint8Array(u)):new Uint8Array(u);return we(new TextDecoder().decode(d))}var K=e=>!!e&&typeof e==`object`&&!Array.isArray(e),Ce=e=>K(e)&&typeof e.id==`string`&&e.id.length>0;function we(e){let t;try{t=JSON.parse(e)}catch(e){throw Error(`This file is not a valid backup (it is not JSON).`)}if(!K(t)||t.app!==z||!K(t.data))throw Error(`This file is not an EstiPro backup.`);if(typeof t.version!=`number`||t.version>B)throw Error(`This backup was made by a newer version of the app. Please update the app first.`);let n=t.data,r=e=>Array.isArray(n[e])?n[e].filter(Ce):[],a=e=>K(e)&&typeof e.companyId==`string`&&e.companyId.length>0,o=e=>Array.isArray(n[e])?n[e].filter(a):[],s=r(`companies`).filter(e=>K(e.settings)&&typeof e.name==`string`);if(s.length===0)throw Error(`This backup has no company in it.`);return{app:z,version:t.version,exportedAt:typeof t.exportedAt==`string`?t.exportedAt:``,data:{companies:s,customers:r(`customers`),items:r(`items`).map(e=>i(e)),estimates:r(`estimates`).filter(e=>Array.isArray(e.lines)),payments:r(`payments`),purchases:r(`purchases`).filter(e=>Array.isArray(e.lines)),journals:r(`journals`).filter(e=>Array.isArray(e.lines)),staff:r(`staff`),deletedBills:r(`deletedBills`),stockAdjustments:r(`stockAdjustments`),tallyMerges:r(`tallyMerges`),tallyConfigs:o(`tallyConfigs`).map(u),activeCompanyId:typeof n.activeCompanyId==`string`?n.activeCompanyId:null}}}function Te(e){return{companies:e.data.companies.length,customers:e.data.customers.length,items:e.data.items.length,estimates:e.data.estimates.length,payments:e.data.payments.length,exportedAt:e.exportedAt}}function q(e,t){return e.map(e=>({...e,updatedAt:Math.max(t,Number(e.updatedAt)||0)}))}async function Ee(e,t){let r=Date.now();return await j.transaction(`rw`,[j.companies,j.syncOutbox,j.meta],async()=>{A(o.currentTransaction),await j.syncOutbox.clear(),await n(0);let i=e.map(e=>e.id),a=await ce(i),s=e.reduce((e,t)=>Math.max(e,Number(t.updatedAt)||0),0);r=Math.max(Date.now(),s+1,a+1);let c=e.map(e=>({...e,updatedAt:Math.max(r,Number(e.updatedAt)||0)}));await j.companies.clear(),await j.companies.bulkPut(c),await j.meta.put({key:v,value:t}),await j.meta.delete(M),await j.meta.put({key:E,value:{companyIds:i,restoredAt:r}})}),r}async function J(e){let t=[],n=``,r=0;for(;;){let i=n?await e.where(`id`).above(n).limit(F).toArray():await e.orderBy(`id`).limit(F).toArray();if(i.length===0)break;n=i[i.length-1].id,r+=i.length;let a=new TextEncoder().encode(JSON.stringify(i));if(t.push(await _e(a)),i.length<F)break;await P()}return{slices:t,count:r}}async function Y(e,t){if(t.length!==0)try{await j.transaction(`rw`,[e],async()=>{await e.bulkAdd(t)})}catch(n){if(n&&typeof n==`object`&&/Constraint|BulkError/i.test(String(n.name||``)))await j.transaction(`rw`,[e],async()=>{await e.bulkPut(t)});else throw n}}async function X(e,t,n){if(e.count!==0)for(let r=0;r<e.slices.length;r++){let i=e.slices[r],a=i.compressed?await ve(i.bytes):i.bytes,o=JSON.parse(new TextDecoder().decode(a));o.length&&(await Y(t,o),n==null||n(o.length)),await P()}}async function Z(e,t,n,r){for(let i=0;i<t.length;i+=n){let a=t.slice(i,i+n);await Y(e,a),await(r==null?void 0:r(a.length)),await P()}}async function De(e){let t=j.backendDB();t?(await new Promise((n,r)=>{let i=t.transaction(e.name,`readwrite`),a=i.objectStore(e.name).clear();a.onerror=()=>r(a.error),i.oncomplete=()=>n(),i.onerror=()=>r(i.error),i.onabort=()=>r(i.error||Error(`Clear aborted for ${e.name}`))}),e.name===`customers`&&S.customers++,e.name===`items`&&S.items++):await j.transaction(`rw`,[e],async()=>{await e.clear()})}async function Oe(){let t=[j.customers,j.items,j.estimates,j.payments,j.purchases,j.journals,j.staff,j.deletedBills,j.stockAdjustments,j.tallyMerges,j.tallyConfigs,j.txns,j.drafts,j.customerBalances,j.companyStats,j.monthStats,j.itemStocks];for(let e of t)await De(e),await P();await j.meta.delete(s),await j.meta.delete(C),await j.meta.delete(e),await j.meta.delete(r),await f(),D()}async function ke(e){var t;e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:0,total:7});let[n,r,i,a,o,s,c,l,u,d,f,p]=await Promise.all([j.companies.toArray(),j.meta.get(v),j.staff.toArray(),j.deletedBills.toArray(),j.stockAdjustments.toArray(),j.tallyMerges.toArray(),j.tallyConfigs.toArray(),j.drafts.toArray(),j.syncOutbox.toArray(),j.transaction(`r`,[j.meta],()=>x()),j.meta.get(M),j.meta.get(E)]);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:1,total:7});let m=await J(j.customers);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:2,total:7});let h=await J(j.items);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:3,total:7});let g=await J(j.estimates);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:4,total:7});let _=await J(j.payments);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:5,total:7});let y=await J(j.purchases);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:6,total:7});let b=await J(j.journals),S=await J(j.txns);return e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:7,total:7}),{companies:n,activeCompanyId:typeof(r==null?void 0:r.value)==`string`?r.value:null,staff:i,deletedBills:a,stockAdjustments:o,tallyMerges:s,tallyConfigs:c,drafts:l,syncOutbox:u,deletedCompanies:d,syncSeededScope:typeof(f==null?void 0:f.value)==`string`?f.value:null,pendingRestore:(t=p==null?void 0:p.value)==null?null:t,customers:m,items:h,estimates:g,payments:_,purchases:y,journals:b,txns:S}}async function Ae(e,t,r){r==null||r({stage:`rollback`,label:`Restore failed — rolling back to previous data…`,done:0,total:100}),await Oe(),await j.transaction(`rw`,[j.companies,j.syncOutbox,j.meta],async()=>{A(o.currentTransaction),await j.companies.clear(),e.companies.length&&await j.companies.bulkPut(e.companies),await j.syncOutbox.clear(),e.syncOutbox.length&&await j.syncOutbox.bulkPut(e.syncOutbox),await n(e.syncOutbox.length),await p(e.deletedCompanies),e.syncSeededScope===null?await j.meta.delete(M):await j.meta.put({key:M,value:e.syncSeededScope}),e.pendingRestore?await j.meta.put({key:E,value:e.pendingRestore}):await j.meta.delete(E),e.activeCompanyId?await j.meta.put({key:v,value:e.activeCompanyId}):await j.meta.delete(v)}),await P(),await Z(j.staff,e.staff,t),await Z(j.deletedBills,e.deletedBills,t),await Z(j.stockAdjustments,e.stockAdjustments,t),await Z(j.tallyMerges,e.tallyMerges,t),await Z(j.tallyConfigs,e.tallyConfigs,t),await Z(j.drafts,e.drafts,t),await X(e.customers,j.customers),await X(e.items,j.items),await X(e.estimates,j.estimates),await X(e.payments,j.payments),await X(e.purchases,j.purchases),await X(e.journals,j.journals),await X(e.txns,j.txns),e.companies.length>0&&(await h({forceRestart:!0,customerChunkSize:120,txnChunkSize:200}),await re({forceRestart:!0,chunkSize:400}),await w()&&await k({forceRestart:!0,chunkSize:400})),await b(),await a(e.companies.map(e=>e.id)),r==null||r({stage:`rollback`,label:`Previous data restored cleanly.`,done:100,total:100})}async function je(e,t){let n=de();if(!n){var r,i,o,s,c,l,u,d,f,p,m,g,_,v,y;let n=t.encrypted?await Se(e,(r=t.password)==null?``:r):we(new TextDecoder().decode(e));return{summary:Te(n),meta:{app:n.app,version:n.version,exportedAt:n.exportedAt,companies:n.data.companies,activeCompanyId:n.data.activeCompanyId,counts:{companies:n.data.companies.length,customers:n.data.customers.length,items:n.data.items.length,estimates:n.data.estimates.length,payments:n.data.payments.length,purchases:(i=(o=n.data.purchases)==null?void 0:o.length)==null?0:i,journals:(s=(c=n.data.journals)==null?void 0:c.length)==null?0:s,staff:(l=(u=n.data.staff)==null?void 0:u.length)==null?0:l,deletedBills:(d=(f=n.data.deletedBills)==null?void 0:f.length)==null?0:d,stockAdjustments:(p=(m=n.data.stockAdjustments)==null?void 0:m.length)==null?0:p,tallyMerges:(g=(_=n.data.tallyMerges)==null?void 0:_.length)==null?0:g,tallyConfigs:(v=(y=n.data.tallyConfigs)==null?void 0:y.length)==null?0:v}},restore:e=>Me(n,e),close:()=>{}}}let x;try{var S;x=await n.open(e,t.encrypted,(S=t.password)==null?``:S)}catch(e){throw n.close(),e}return{summary:{companies:x.counts.companies,customers:x.counts.customers,items:x.counts.items,estimates:x.counts.estimates,payments:x.counts.payments,exportedAt:x.exportedAt},meta:x,close:()=>n.close(),restore:async(e={})=>{var t,r,i,o,s;await L(`restore a backup`);let c=Math.max(50,(t=e.chunkSize)==null?F:t),l=(r=x.companies.find(e=>e.id===x.activeCompanyId))==null?x.companies[0]:r;if(!l||typeof l.id!=`string`)throw Error(`This backup has an invalid active company record.`);let u=x.counts.companies+x.counts.customers+x.counts.items+x.counts.estimates*2+x.counts.payments*2+x.counts.purchases*2+x.counts.journals*2+x.counts.staff+x.counts.deletedBills+((i=x.counts.stockAdjustments)==null?0:i)+((o=x.counts.tallyMerges)==null?0:o)+((s=x.counts.tallyConfigs)==null?0:s),d=await ke(e.onProgress),f=0,p=0,m=async(t,n)=>{var r;f+=t,p++,(r=e.onProgress)==null||r.call(e,{stage:`restoring`,label:n,done:Math.min(f,Math.max(u,1)),total:Math.max(u,1)}),e.onAfterChunk&&await e.onAfterChunk(p)},g=async(e,t,r,i,a)=>{for(let o=0;o<t;o+=c){let t=await n.readChunk(e,o,c);if(t.length===0)break;let s=(a==null?void 0:a.stampTs)===void 0?t:q(t,a.stampTs);if(await Y(r,s),await m(s.length,i),a!=null&&a.deriveTxns){let e=a.deriveTxns(s);e.length&&(await Y(j.txns,e),await m(e.length,`Rebuilding ledger entries…`))}await P()}await n.dropStore(e)};try{var _,v,y,S;(_=e.onProgress)==null||_.call(e,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(u,1)}),await Oe();let t=await Ee(x.companies,l.id);if(await m(x.companies.length,`Restoring company settings…`),await P(),await g(`customers`,x.counts.customers,j.customers,`Restoring customers…`,{stampTs:t}),await g(`items`,x.counts.items,j.items,`Restoring items…`,{stampTs:t}),await g(`estimates`,x.counts.estimates,j.estimates,`Restoring estimates…`,{stampTs:t,deriveTxns:e=>{let t=[];for(let n=0;n<e.length;n++)e[n].deletedAt||t.push(ee(e[n]));return t}}),await g(`payments`,x.counts.payments,j.payments,`Restoring payments…`,{stampTs:t,deriveTxns:e=>e.map(te)}),await g(`purchases`,x.counts.purchases,j.purchases,`Restoring purchases…`,{stampTs:t,deriveTxns:e=>e.flatMap(ne)}),await g(`journals`,x.counts.journals,j.journals,`Restoring journal entries…`,{stampTs:t,deriveTxns:e=>e.flatMap(ie)}),await g(`staff`,x.counts.staff,j.staff,`Restoring staff profiles…`,{stampTs:t}),await g(`deletedBills`,x.counts.deletedBills,j.deletedBills,`Restoring audit logs…`),((v=x.counts.stockAdjustments)==null?0:v)>0){var C;await g(`stockAdjustments`,(C=x.counts.stockAdjustments)==null?0:C,j.stockAdjustments,`Restoring stock adjustments…`,{stampTs:t})}if(((y=x.counts.tallyMerges)==null?0:y)>0){var T;await g(`tallyMerges`,(T=x.counts.tallyMerges)==null?0:T,j.tallyMerges,`Restoring Tally merges…`,{stampTs:t})}if(((S=x.counts.tallyConfigs)==null?0:S)>0){var E;await g(`tallyConfigs`,(E=x.counts.tallyConfigs)==null?0:E,j.tallyConfigs,`Restoring Tally setup…`,{stampTs:t})}await h({forceRestart:!0,customerChunkSize:120,txnChunkSize:200,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding customer balances…`,done:t.done,total:t.total})}}),await re({forceRestart:!0,chunkSize:500,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding item search index…`,done:t.done,total:t.total})}}),await w()&&await k({forceRestart:!0,chunkSize:500,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:t.processed,total:t.total})}}),await b(),await a(x.companies.map(e=>e.id))}catch(t){throw await Ae(d,c,e.onProgress),t}finally{n.close()}}}}async function Me(e,t={}){var n,r;await L(`restore a backup`);let{companies:i,customers:o,items:s,estimates:c,payments:l,purchases:u=[],journals:d=[],staff:f=[],deletedBills:p=[],stockAdjustments:m=[],tallyMerges:g=[],tallyConfigs:_=[],activeCompanyId:v}=e.data;if(!Array.isArray(i)||i.length===0)throw Error(`This backup has no valid company in it.`);let y=(n=i.find(e=>e.id===v))==null?i[0]:n;if(!y||typeof y.id!=`string`)throw Error(`This backup has an invalid active company record.`);let x=Math.max(50,(r=t.chunkSize)==null?F:r),S=c.filter(e=>!e.deletedAt).length,C=i.length+o.length+s.length+c.length+l.length+u.length+d.length+f.length+p.length+m.length+g.length+_.length+S+l.length+u.length+d.length,T=await ke(t.onProgress),E=0,D=0,O=async(e,n)=>{var r;E+=e,D++,(r=t.onProgress)==null||r.call(t,{stage:`restoring`,label:n,done:Math.min(E,Math.max(C,1)),total:Math.max(C,1)}),t.onAfterChunk&&await t.onAfterChunk(D)};try{var A;(A=t.onProgress)==null||A.call(t,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(C,1)}),await Oe();let e=await Ee(i,y.id);await O(i.length,`Restoring company settings…`),await P(),await Z(j.customers,q(o,e),x,e=>O(e,`Restoring customers…`)),await Z(j.items,q(s,e),x,e=>O(e,`Restoring items…`)),await Z(j.estimates,q(c,e),x,e=>O(e,`Restoring estimates…`)),await Z(j.payments,q(l,e),x,e=>O(e,`Restoring payments…`)),u.length&&await Z(j.purchases,q(u,e),x,e=>O(e,`Restoring purchases…`)),d.length&&await Z(j.journals,q(d,e),x,e=>O(e,`Restoring journal entries…`)),f.length&&await Z(j.staff,q(f,e),x,e=>O(e,`Restoring staff profiles…`)),p.length&&await Z(j.deletedBills,p,x,e=>O(e,`Restoring audit logs…`)),m.length&&await Z(j.stockAdjustments,q(m,e),x,e=>O(e,`Restoring stock adjustments…`)),g.length&&await Z(j.tallyMerges,q(g,e),x,e=>O(e,`Restoring Tally merges…`)),_.length&&await Z(j.tallyConfigs,q(_,e),x,e=>O(e,`Restoring Tally setup…`));for(let e=0;e<c.length;e+=x){let t=c.slice(e,e+x),n=[];for(let e=0;e<t.length;e++)t[e].deletedAt||n.push(ee(t[e]));n.length&&(await j.transaction(`rw`,[j.txns],async()=>{await j.txns.bulkPut(n)}),await O(n.length,`Rebuilding ledger entries…`)),await P()}for(let e=0;e<l.length;e+=x){let t=l.slice(e,e+x).map(te);t.length&&(await j.transaction(`rw`,[j.txns],async()=>{await j.txns.bulkPut(t)}),await O(t.length,`Rebuilding payment entries…`)),await P()}for(let e=0;e<u.length;e+=x){let t=u.slice(e,e+x).flatMap(ne);t.length&&(await j.transaction(`rw`,[j.txns],async()=>{await j.txns.bulkPut(t)}),await O(t.length,`Rebuilding purchase entries…`)),await P()}for(let e=0;e<d.length;e+=x){let t=d.slice(e,e+x).flatMap(ie);t.length&&(await j.transaction(`rw`,[j.txns],async()=>{await j.txns.bulkPut(t)}),await O(t.length,`Rebuilding journal entries…`)),await P()}await h({forceRestart:!0,customerChunkSize:150,txnChunkSize:200,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding customer balances…`,done:e.done,total:e.total})}}),await re({forceRestart:!0,chunkSize:500,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding item search index…`,done:e.done,total:e.total})}}),(s.some(e=>{var t;return((t=e.openingQty)==null?0:t)>0})||await w())&&await k({forceRestart:!0,chunkSize:500,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:e.processed,total:e.total})}}),await b(),await a(i.map(e=>e.id))}catch(e){throw await Ae(T,x,t.onProgress),e}}var Q={A6:{x:0,y:-73},A5:{x:0,y:0}};function $(e,t){return typeof e==`number`&&Number.isFinite(e)?Math.max(0,Math.min(25,e)):t}var Ne={A6:7.6,A5:9.6},Pe={A6:{min:5.5,max:12},A5:{min:7,max:14}};function Fe(e,t){let n=Ne[e];if(typeof t!=`number`||!Number.isFinite(t))return n;let{min:r,max:i}=Pe[e];return Math.round(Math.max(r,Math.min(i,t))*10)/10}var Ie={printSize:`A6`,estPrefix:`EST-`,startNo:1,nextNo:1,currency:`₹`,countryCode:`91`,docLanguage:`en`,printOffsets:{A6:{...Q.A6},A5:{...Q.A5}},printFontSizes:{...Ne},printMarginY:3,printMarginX:6,printMarginLeft:6,printMarginRight:6,printMarginTop:3,printMarginBottom:3,drawCutBorder:!0,autoRoundOff:!0};function Le(e,t){var n,r,i;let a=Q[t],o=e==null||(n=e.printOffsets)==null?void 0:n[t],s=typeof(o==null?void 0:o.x)==`number`&&Number.isFinite(o.x)?o.x:a.x,c=typeof(o==null?void 0:o.y)==`number`&&Number.isFinite(o.y)?o.y:a.y,l=$(e==null?void 0:e.printMarginY,3),u=$(e==null?void 0:e.printMarginX,6),d=$(e==null?void 0:e.printMarginLeft,u),f=$(e==null?void 0:e.printMarginRight,u),p=$(e==null?void 0:e.printMarginTop,l);return{xOffset:s,yOffset:c,marginLeft:d,marginRight:f,marginTop:p,marginBottom:$(e==null?void 0:e.printMarginBottom,l),marginY:p,marginX:d,drawCutBorder:(r=e==null?void 0:e.drawCutBorder)==null||r,fontSizePt:Fe(t,e==null||(i=e.printFontSizes)==null?void 0:i[t])}}async function Re(e,t){if(await j.companies.count()>0){var n;if(((n=(await y()).activation)==null?void 0:n.sessionRole)===`staff`)throw Error(`Staff members cannot create a new company. Ask the shop Owner to add companies.`);let e=await ae(v),t=e?await j.companies.get(e):(await j.companies.toArray())[0];if(t!=null&&t.settings.activeStaffId){let e=await j.staff.get(t.settings.activeStaffId);if(e&&e.active&&e.companyId===t.id)throw Error(`Staff members cannot create a new company. Switch to Owner mode first.`)}}let r=Date.now(),i={...Ie,...t},a={id:oe(),name:e.name.trim(),address:e.address.trim(),mobile:e.mobile.trim(),logo:e.logo||void 0,settings:{...i,nextNo:Math.max(i.nextNo,i.startNo)},createdAt:r,updatedAt:r};return await j.transaction(`rw`,j.companies,j.meta,async()=>{await j.companies.add(a),await T(v,a.id)}),O(),await c({records:[{entityType:`company`,entityId:a.id,data:a,updatedAt:a.updatedAt}]}),a}async function ze(e,t){let n=Date.now();await j.companies.update(e,{name:t.name.trim(),address:t.address.trim(),mobile:t.mobile.trim(),logo:t.logo||void 0,updatedAt:n});let r=await j.companies.get(e);r&&await c({records:[{entityType:`company`,entityId:r.id,data:r,updatedAt:r.updatedAt}]})}async function Be(e){var t;let n=await j.estimates.where(`[companyId+number]`).between([e,-1/0],[e,1/0]).last();return(t=n==null?void 0:n.number)==null?0:t}async function Ve(e,t){let n=await j.transaction(`rw`,j.companies,j.estimates,async()=>{let n=await j.companies.get(e);if(!n)return;let r={...n.settings,...t,printOffsets:t.printOffsets?{...n.settings.printOffsets,...t.printOffsets}:n.settings.printOffsets,printFontSizes:t.printFontSizes?{...n.settings.printFontSizes,...t.printFontSizes}:n.settings.printFontSizes};if(t.startNo!==void 0&&t.nextNo===void 0){let n=Math.max(1,Math.floor(t.startNo)||1);r.startNo=n,r.nextNo=Math.max(n,await Be(e)+1)}let i={...n,settings:r,updatedAt:Date.now()};return await j.companies.put(i),i}),r=Object.keys(t).some(e=>e!==`activeStaffId`&&e!==`ownerPin`);n&&r&&await c({records:[{entityType:`company`,entityId:n.id,data:n,updatedAt:n.updatedAt}]})}async function He(e){await T(v,e)}async function Ue(e){var n;await L(`delete a company`);let[r,i]=await Promise.all([j.companies.get(e),y().then(t)]);i.isActivated&&await m();let a=Math.max(Date.now(),((n=r==null?void 0:r.updatedAt)==null?0:n)+1);await j.transaction(`rw`,_,async()=>{await se(e,a),i.isActivated&&await g([],[{entityType:`company`,entityId:e,deleted:!0,updatedAt:a}])}),i.isActivated&&l()}export{Re as a,He as c,L as d,ge as f,je as g,be as h,Fe as i,ze as l,he as m,Q as n,Ue as o,xe as p,Pe as r,Le as s,Ne as t,Ve as u};