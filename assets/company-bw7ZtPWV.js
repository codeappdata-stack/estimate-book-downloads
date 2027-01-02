import{At as e,C as t,Ci as n,Dn as r,Dt as i,Ei as a,En as o,Fa as s,Fn as c,H as l,In as u,J as d,Ln as f,Lt as p,Mt as m,Nn as h,Nt as g,Oi as _,Ot as v,Pt as y,Tn as ee,Tt as b,W as x,X as S,Y as C,b as w,bi as T,ct as te,d as E,h as D,in as O,io as k,jt as ne,ki as re,kt as A,ln as ie,p as j,tt as ae,vi as M,wn as oe,xi as se,zi as N}from"./TopBar-BZAuDpX6.js";import{t as P}from"./defineProperty-BbfpZ9Tg.js";var ce=`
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
`;function le(){return typeof Worker==`function`&&typeof Blob==`function`&&typeof URL<`u`&&typeof URL.createObjectURL==`function`}function ue(){if(!le())return null;try{return new de}catch(e){return null}}var de=class{constructor(){P(this,`worker`,void 0),P(this,`url`,void 0),P(this,`seq`,0),P(this,`pending`,new Map),P(this,`closed`,!1);let e=new Blob([ce],{type:`text/javascript`});this.url=URL.createObjectURL(e);try{this.worker=new Worker(this.url)}catch(e){try{URL.revokeObjectURL(this.url)}catch(e){}throw e}this.worker.onmessage=e=>{let t=e.data;if(!t||typeof t.id!=`number`)return;let n=this.pending.get(t.id);n&&(this.pending.delete(t.id),t.op===`error`?n.reject(Error(t.message||`Backup worker failed`)):n.resolve(t))},this.worker.onerror=e=>{let t=Error(e.message||`Backup worker error`);for(let[,e]of this.pending)e.reject(t);this.pending.clear()}}call(e,t){if(this.closed)return Promise.reject(Error(`Backup worker closed`));let n=++this.seq;return new Promise((r,i)=>{this.pending.set(n,{resolve:r,reject:i}),this.worker.postMessage({...e,id:n},t==null?[]:t)})}async open(e,t,n=``){let r=e.slice();return(await this.call({op:`open`,encrypted:t,password:n,buffer:r.buffer},[r.buffer])).meta}async readChunk(e,t,n){return(await this.call({op:`next`,store:e,offset:t,limit:n})).rows}async dropStore(e){await this.call({op:`dropStore`,store:e})}async encryptInit(e){await this.call({op:`encryptInit`,meta:e})}async encryptChunk(e,t){t.length!==0&&await this.call({op:`encryptChunk`,store:e,rows:t})}async encryptFinish(e,t){let n=await this.call({op:`encryptFinish`,password:e,iterations:t});return new Uint8Array(n.buffer)}close(){if(!this.closed){this.closed=!0;try{this.worker.postMessage({op:`close`})}catch(e){}this.worker.terminate(),URL.revokeObjectURL(this.url)}}},F=()=>new Promise(e=>setTimeout(e,4)),I=300,L=400;async function fe(){var e;let r=t(await w()),i=await n(M),a=await T.companies.toArray(),o=(e=i?a.find(e=>e.id===i):void 0)==null?a[0]:e,s=o!=null&&o.settings.activeStaffId?await T.staff.get(o.settings.activeStaffId):void 0;return{lic:r,activeOp:s,isLocalStaff:!!(s&&s.active&&s.companyId===(o==null?void 0:o.id)),isPortalStaff:r.sessionRole===`staff`}}async function R(e){let{isLocalStaff:t,isPortalStaff:n}=await fe();if(t||n)throw Error(`Only the shop Owner can ${e}.`)}async function z(){let{lic:e,activeOp:t,isLocalStaff:n,isPortalStaff:r}=await fe();if((n||r)&&!(r?e.staffCanTakeBackup&&(!n||t!=null&&t.canTakeBackup):t!=null&&t.canTakeBackup))throw Error(`Staff members cannot take backup without Owner permission.`)}var B=`estimate-book`,V=2;async function H(e){let t=[],n=``;for(;;){let r=n?await e.where(`id`).above(n).limit(L).toArray():await e.orderBy(`id`).limit(L).toArray();if(r.length===0)break;n=r[r.length-1].id;for(let e=0;e<r.length;e++)t.push(r[e]);if(r.length<L)break;await F()}return t}async function pe(){var e;await z();let[t,n,r,i,a,o,s]=await Promise.all([T.companies.toArray(),T.meta.get(M),T.staff.toArray(),T.deletedBills.toArray(),T.stockAdjustments.toArray(),T.tallyMerges.toArray(),T.tallyConfigs.toArray()]),c=s.map(b),l=await H(T.customers),u=await H(T.items),d=await H(T.estimates),f=await H(T.payments),p=await H(T.purchases),m=await H(T.journals);return{app:B,version:V,exportedAt:new Date().toISOString(),data:{companies:t,customers:l,items:u.map(e=>N(e)),estimates:d,payments:f,purchases:p,journals:m,staff:r,deletedBills:i,stockAdjustments:a,tallyMerges:o,tallyConfigs:c,activeCompanyId:(e=n==null?void 0:n.value)==null?null:e}}}async function me(){var e;await z();let[t,n,r,i,a,o,s]=await Promise.all([T.companies.toArray(),T.meta.get(M),T.staff.toArray(),T.deletedBills.toArray(),T.stockAdjustments.toArray(),T.tallyMerges.toArray(),T.tallyConfigs.toArray()]),c=s.map(b),l=[`{"app":${JSON.stringify(B)},"version":${V},"exportedAt":${JSON.stringify(new Date().toISOString())},"data":{"companies":${JSON.stringify(t)}`],u=async(e,t,n)=>{l.push(`,"${e}":[`);let r=``,i=!0;for(;;){let e=r?await t.where(`id`).above(r).limit(L).toArray():await t.orderBy(`id`).limit(L).toArray();if(e.length===0)break;r=e[e.length-1].id;let a=e.map(e=>JSON.stringify(n?n(e):e)).join(`,`);if(l.push(i?a:`,${a}`),i=!1,e.length<L)break;await F()}l.push(`]`)};return await u(`customers`,T.customers),await u(`items`,T.items,e=>N(e)),await u(`estimates`,T.estimates),await u(`payments`,T.payments),await u(`purchases`,T.purchases),await u(`journals`,T.journals),l.push(`,"staff":${JSON.stringify(r)},"deletedBills":${JSON.stringify(i)},"stockAdjustments":${JSON.stringify(a)},"tallyMerges":${JSON.stringify(o)},"tallyConfigs":${JSON.stringify(c)},"activeCompanyId":${JSON.stringify((e=n==null?void 0:n.value)==null?null:e)}}}`),new Blob(l,{type:`application/json`})}function he(){return`estimate-book-backup-${s()}.ebb`}var U=new Uint8Array([69,66,75,69,78,67,48,49]),W=41,ge=25e4;function G(){var e;let t=typeof globalThis<`u`?(e=globalThis.crypto)==null?void 0:e.subtle:void 0;if(!t)throw Error(`Encrypted backup requires a secure browser context (HTTPS, localhost, or Android app).`);return t}async function _e(e){if(typeof CompressionStream!=`function`)return{bytes:e,compressed:!1};try{let t=new Blob([e]).stream().pipeThrough(new CompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return{bytes:new Uint8Array(n),compressed:!0}}catch(t){return{bytes:e,compressed:!1}}}async function ve(e){if(typeof DecompressionStream!=`function`)throw Error(`This device does not support gzip decompression needed for this backup file.`);let t=new Blob([e]).stream().pipeThrough(new DecompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return new Uint8Array(n)}async function ye(e,t,n,r){let i=G(),a=await i.importKey(`raw`,new TextEncoder().encode(e),`PBKDF2`,!1,[`deriveKey`]);return i.deriveKey({name:`PBKDF2`,salt:t,iterations:n,hash:`SHA-256`},a,{name:`AES-GCM`,length:256},!1,[r])}function be(e){if(e.length<57)return!1;for(let t=0;t<U.length;t++)if(e[t]!==U[t])return!1;return!0}async function xe(e){await z();let t=e;if(t.length<6)throw Error(`Use a backup password of at least 6 characters.`);G();let n=ue();if(n)try{var r;let[e,i]=await Promise.all([T.companies.toArray(),T.meta.get(M)]);await n.encryptInit({app:B,version:V,exportedAt:new Date().toISOString(),companies:e,activeCompanyId:(r=i==null?void 0:i.value)==null?null:r});let a=async(e,t,r)=>{let i=``;for(;;){let a=i?await t.where(`id`).above(i).limit(L).toArray():await t.orderBy(`id`).limit(L).toArray();if(a.length===0)break;i=a[a.length-1].id;let o=r?a.map(r):a;if(await n.encryptChunk(e,o),a.length<L)break;await F()}};await a(`customers`,T.customers),await a(`items`,T.items,e=>N(e)),await a(`estimates`,T.estimates),await a(`payments`,T.payments),await a(`purchases`,T.purchases),await a(`journals`,T.journals),await a(`staff`,T.staff),await a(`deletedBills`,T.deletedBills),await a(`stockAdjustments`,T.stockAdjustments),await a(`tallyMerges`,T.tallyMerges);let o=(await T.tallyConfigs.toArray()).map(b);o.length>0&&await n.encryptChunk(`tallyConfigs`,o);let s=await n.encryptFinish(t,ge);return new Blob([s],{type:`application/octet-stream`})}finally{n.close()}let i=G(),a=await pe(),{bytes:o,compressed:s}=await _e(new TextEncoder().encode(JSON.stringify(a))),c=new Uint8Array(16),l=new Uint8Array(12);crypto.getRandomValues(c),crypto.getRandomValues(l);let u=new Uint8Array(W);u.set(U,0),u[8]=+!!s,new DataView(u.buffer).setUint32(9,ge,!1),u.set(c,13),u.set(l,29);let d=await ye(t,c,ge,`encrypt`),f=await i.encrypt({name:`AES-GCM`,iv:l,additionalData:u},d,o),p=new Uint8Array(W+f.byteLength);return p.set(u,0),p.set(new Uint8Array(f),W),new Blob([p],{type:`application/octet-stream`})}async function Se(e,t){if(!be(e))throw Error(`This file is not an encrypted EstiPro backup (.ebb).`);if(!t)throw Error(`Enter the backup password to unlock this file.`);let n=G(),r=e.slice(0,W),i=r[8],a=new DataView(r.buffer,r.byteOffset,r.byteLength).getUint32(9,!1);if(a<1e4||a>5e6||i!==0&&i!==1)throw Error(`Backup header is invalid or corrupted.`);let o=e.slice(13,29),s=e.slice(29,41),c=e.slice(W),l=await ye(t,o,a,`decrypt`),u;try{u=await n.decrypt({name:`AES-GCM`,iv:s,additionalData:r},l,c)}catch(e){throw Error(`Incorrect backup password or corrupted backup file.`)}let d=i===1?await ve(new Uint8Array(u)):new Uint8Array(u);return we(new TextDecoder().decode(d))}var K=e=>!!e&&typeof e==`object`&&!Array.isArray(e),Ce=e=>K(e)&&typeof e.id==`string`&&e.id.length>0;function we(e){let t;try{t=JSON.parse(e)}catch(e){throw Error(`This file is not a valid backup (it is not JSON).`)}if(!K(t)||t.app!==B||!K(t.data))throw Error(`This file is not an EstiPro backup.`);if(typeof t.version!=`number`||t.version>V)throw Error(`This backup was made by a newer version of the app. Please update the app first.`);let n=t.data,r=e=>Array.isArray(n[e])?n[e].filter(Ce):[],i=e=>K(e)&&typeof e.companyId==`string`&&e.companyId.length>0,a=e=>Array.isArray(n[e])?n[e].filter(i):[],o=r(`companies`).filter(e=>K(e.settings)&&typeof e.name==`string`);if(o.length===0)throw Error(`This backup has no company in it.`);return{app:B,version:t.version,exportedAt:typeof t.exportedAt==`string`?t.exportedAt:``,data:{companies:o,customers:r(`customers`),items:r(`items`).map(e=>N(e)),estimates:r(`estimates`).filter(e=>Array.isArray(e.lines)),payments:r(`payments`),purchases:r(`purchases`).filter(e=>Array.isArray(e.lines)),journals:r(`journals`).filter(e=>Array.isArray(e.lines)),staff:r(`staff`),deletedBills:r(`deletedBills`),stockAdjustments:r(`stockAdjustments`),tallyMerges:r(`tallyMerges`),tallyConfigs:a(`tallyConfigs`).map(b),activeCompanyId:typeof n.activeCompanyId==`string`?n.activeCompanyId:null}}}function Te(e){return{companies:e.data.companies.length,customers:e.data.customers.length,items:e.data.items.length,estimates:e.data.estimates.length,payments:e.data.payments.length,exportedAt:e.exportedAt}}function q(e,t){return e.map(e=>({...e,updatedAt:Math.max(t,Number(e.updatedAt)||0)}))}async function Ee(t,n){let r=Date.now();return await T.transaction(`rw`,[T.companies,T.syncOutbox,T.meta],async()=>{a(k.currentTransaction),await T.syncOutbox.clear(),await u(0);let o=t.map(e=>e.id),s=await e(o),c=t.reduce((e,t)=>Math.max(e,Number(t.updatedAt)||0),0);r=Math.max(Date.now(),c+1,s+1);let l=t.map(e=>({...e,updatedAt:Math.max(r,Number(e.updatedAt)||0)}));await T.companies.clear(),await T.companies.bulkPut(l),await T.meta.put({key:M,value:n}),await T.meta.delete(A),await T.meta.put({key:i,value:{companyIds:o,restoredAt:r}})}),r}async function J(e){let t=[],n=``,r=0;for(;;){let i=n?await e.where(`id`).above(n).limit(I).toArray():await e.orderBy(`id`).limit(I).toArray();if(i.length===0)break;n=i[i.length-1].id,r+=i.length;let a=new TextEncoder().encode(JSON.stringify(i));if(t.push(await _e(a)),i.length<I)break;await F()}return{slices:t,count:r}}async function Y(e,t){if(t.length!==0)try{await T.transaction(`rw`,[e],async()=>{await e.bulkAdd(t)})}catch(n){if(n&&typeof n==`object`&&/Constraint|BulkError/i.test(String(n.name||``)))await T.transaction(`rw`,[e],async()=>{await e.bulkPut(t)});else throw n}}async function X(e,t,n){if(e.count!==0)for(let r=0;r<e.slices.length;r++){let i=e.slices[r],a=i.compressed?await ve(i.bytes):i.bytes,o=JSON.parse(new TextDecoder().decode(a));o.length&&(await Y(t,o),n==null||n(o.length)),await F()}}async function Z(e,t,n,r){for(let i=0;i<t.length;i+=n){let a=t.slice(i,i+n);await Y(e,a),await(r==null?void 0:r(a.length)),await F()}}async function De(e){let t=T.backendDB();t?(await new Promise((n,r)=>{let i=t.transaction(e.name,`readwrite`),a=i.objectStore(e.name).clear();a.onerror=()=>r(a.error),i.oncomplete=()=>n(),i.onerror=()=>r(i.error),i.onabort=()=>r(i.error||Error(`Clear aborted for ${e.name}`))}),e.name===`customers`&&se.customers++,e.name===`items`&&se.items++):await T.transaction(`rw`,[e],async()=>{await e.clear()})}async function Oe(){let e=[T.customers,T.items,T.estimates,T.payments,T.purchases,T.journals,T.staff,T.deletedBills,T.stockAdjustments,T.tallyMerges,T.tallyConfigs,T.txns,T.drafts,T.customerBalances,T.companyStats,T.monthStats,T.itemStocks];for(let t of e)await De(t),await F();await T.meta.delete(O),await T.meta.delete(E),await T.meta.delete(S),await T.meta.delete(y),await c(),D()}async function ke(e){var t;e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:0,total:7});let[n,r,a,o,s,c,l,u,d,f,p,m]=await Promise.all([T.companies.toArray(),T.meta.get(M),T.staff.toArray(),T.deletedBills.toArray(),T.stockAdjustments.toArray(),T.tallyMerges.toArray(),T.tallyConfigs.toArray(),T.drafts.toArray(),T.syncOutbox.toArray(),T.transaction(`r`,[T.meta],()=>ne()),T.meta.get(A),T.meta.get(i)]);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:1,total:7});let h=await J(T.customers);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:2,total:7});let g=await J(T.items);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:3,total:7});let _=await J(T.estimates);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:4,total:7});let v=await J(T.payments);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:5,total:7});let y=await J(T.purchases);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:6,total:7});let ee=await J(T.journals),b=await J(T.txns);return e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:7,total:7}),{companies:n,activeCompanyId:typeof(r==null?void 0:r.value)==`string`?r.value:null,staff:a,deletedBills:o,stockAdjustments:s,tallyMerges:c,tallyConfigs:l,drafts:u,syncOutbox:d,deletedCompanies:f,syncSeededScope:typeof(p==null?void 0:p.value)==`string`?p.value:null,pendingRestore:(t=m==null?void 0:m.value)==null?null:t,customers:h,items:g,estimates:_,payments:v,purchases:y,journals:ee,txns:b}}async function Ae(e,t,n){n==null||n({stage:`rollback`,label:`Restore failed — rolling back to previous data…`,done:0,total:100}),await Oe(),await T.transaction(`rw`,[T.companies,T.syncOutbox,T.meta],async()=>{a(k.currentTransaction),await T.companies.clear(),e.companies.length&&await T.companies.bulkPut(e.companies),await T.syncOutbox.clear(),e.syncOutbox.length&&await T.syncOutbox.bulkPut(e.syncOutbox),await u(e.syncOutbox.length),await g(e.deletedCompanies),e.syncSeededScope===null?await T.meta.delete(A):await T.meta.put({key:A,value:e.syncSeededScope}),e.pendingRestore?await T.meta.put({key:i,value:e.pendingRestore}):await T.meta.delete(i),e.activeCompanyId?await T.meta.put({key:M,value:e.activeCompanyId}):await T.meta.delete(M)}),await F(),await Z(T.staff,e.staff,t),await Z(T.deletedBills,e.deletedBills,t),await Z(T.stockAdjustments,e.stockAdjustments,t),await Z(T.tallyMerges,e.tallyMerges,t),await Z(T.tallyConfigs,e.tallyConfigs,t),await Z(T.drafts,e.drafts,t),await X(e.customers,T.customers),await X(e.items,T.items),await X(e.estimates,T.estimates),await X(e.payments,T.payments),await X(e.purchases,T.purchases),await X(e.journals,T.journals),await X(e.txns,T.txns),e.companies.length>0&&(await ie({forceRestart:!0,customerChunkSize:120,txnChunkSize:200}),await j({forceRestart:!0,chunkSize:400}),await te()&&await ae({forceRestart:!0,chunkSize:400})),await h(),await p(e.companies.map(e=>e.id)),n==null||n({stage:`rollback`,label:`Previous data restored cleanly.`,done:100,total:100})}async function je(e,t){let n=ue();if(!n){var i,a,s,c,l,u,d,f,m,g,_,v,y,b,x;let n=t.encrypted?await Se(e,(i=t.password)==null?``:i):we(new TextDecoder().decode(e));return{summary:Te(n),meta:{app:n.app,version:n.version,exportedAt:n.exportedAt,companies:n.data.companies,activeCompanyId:n.data.activeCompanyId,counts:{companies:n.data.companies.length,customers:n.data.customers.length,items:n.data.items.length,estimates:n.data.estimates.length,payments:n.data.payments.length,purchases:(a=(s=n.data.purchases)==null?void 0:s.length)==null?0:a,journals:(c=(l=n.data.journals)==null?void 0:l.length)==null?0:c,staff:(u=(d=n.data.staff)==null?void 0:d.length)==null?0:u,deletedBills:(f=(m=n.data.deletedBills)==null?void 0:m.length)==null?0:f,stockAdjustments:(g=(_=n.data.stockAdjustments)==null?void 0:_.length)==null?0:g,tallyMerges:(v=(y=n.data.tallyMerges)==null?void 0:y.length)==null?0:v,tallyConfigs:(b=(x=n.data.tallyConfigs)==null?void 0:x.length)==null?0:b}},restore:e=>Me(n,e),close:()=>{}}}let S;try{var C;S=await n.open(e,t.encrypted,(C=t.password)==null?``:C)}catch(e){throw n.close(),e}return{summary:{companies:S.counts.companies,customers:S.counts.customers,items:S.counts.items,estimates:S.counts.estimates,payments:S.counts.payments,exportedAt:S.exportedAt},meta:S,close:()=>n.close(),restore:async(e={})=>{var t,i,a,s,c;await R(`restore a backup`);let l=Math.max(50,(t=e.chunkSize)==null?I:t),u=(i=S.companies.find(e=>e.id===S.activeCompanyId))==null?S.companies[0]:i;if(!u||typeof u.id!=`string`)throw Error(`This backup has an invalid active company record.`);let d=S.counts.companies+S.counts.customers+S.counts.items+S.counts.estimates*2+S.counts.payments*2+S.counts.purchases*2+S.counts.journals*2+S.counts.staff+S.counts.deletedBills+((a=S.counts.stockAdjustments)==null?0:a)+((s=S.counts.tallyMerges)==null?0:s)+((c=S.counts.tallyConfigs)==null?0:c),f=await ke(e.onProgress),m=0,g=0,_=async(t,n)=>{var r;m+=t,g++,(r=e.onProgress)==null||r.call(e,{stage:`restoring`,label:n,done:Math.min(m,Math.max(d,1)),total:Math.max(d,1)}),e.onAfterChunk&&await e.onAfterChunk(g)},v=async(e,t,r,i,a)=>{for(let o=0;o<t;o+=l){let t=await n.readChunk(e,o,l);if(t.length===0)break;let s=(a==null?void 0:a.stampTs)===void 0?t:q(t,a.stampTs);if(await Y(r,s),await _(s.length,i),a!=null&&a.deriveTxns){let e=a.deriveTxns(s);e.length&&(await Y(T.txns,e),await _(e.length,`Rebuilding ledger entries…`))}await F()}await n.dropStore(e)};try{var y,b,x,C;(y=e.onProgress)==null||y.call(e,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(d,1)}),await Oe();let t=await Ee(S.companies,u.id);if(await _(S.companies.length,`Restoring company settings…`),await F(),await v(`customers`,S.counts.customers,T.customers,`Restoring customers…`,{stampTs:t}),await v(`items`,S.counts.items,T.items,`Restoring items…`,{stampTs:t}),await v(`estimates`,S.counts.estimates,T.estimates,`Restoring estimates…`,{stampTs:t,deriveTxns:e=>{let t=[];for(let n=0;n<e.length;n++)e[n].deletedAt||t.push(oe(e[n]));return t}}),await v(`payments`,S.counts.payments,T.payments,`Restoring payments…`,{stampTs:t,deriveTxns:e=>e.map(ee)}),await v(`purchases`,S.counts.purchases,T.purchases,`Restoring purchases…`,{stampTs:t,deriveTxns:e=>e.flatMap(r)}),await v(`journals`,S.counts.journals,T.journals,`Restoring journal entries…`,{stampTs:t,deriveTxns:e=>e.flatMap(o)}),await v(`staff`,S.counts.staff,T.staff,`Restoring staff profiles…`,{stampTs:t}),await v(`deletedBills`,S.counts.deletedBills,T.deletedBills,`Restoring audit logs…`),((b=S.counts.stockAdjustments)==null?0:b)>0){var w;await v(`stockAdjustments`,(w=S.counts.stockAdjustments)==null?0:w,T.stockAdjustments,`Restoring stock adjustments…`,{stampTs:t})}if(((x=S.counts.tallyMerges)==null?0:x)>0){var E;await v(`tallyMerges`,(E=S.counts.tallyMerges)==null?0:E,T.tallyMerges,`Restoring Tally merges…`,{stampTs:t})}if(((C=S.counts.tallyConfigs)==null?0:C)>0){var D;await v(`tallyConfigs`,(D=S.counts.tallyConfigs)==null?0:D,T.tallyConfigs,`Restoring Tally setup…`,{stampTs:t})}await ie({forceRestart:!0,customerChunkSize:120,txnChunkSize:200,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding customer balances…`,done:t.done,total:t.total})}}),await j({forceRestart:!0,chunkSize:500,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding item search index…`,done:t.done,total:t.total})}}),await te()&&await ae({forceRestart:!0,chunkSize:500,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:t.processed,total:t.total})}}),await h(),await p(S.companies.map(e=>e.id))}catch(t){throw await Ae(f,l,e.onProgress),t}finally{n.close()}}}}async function Me(e,t={}){var n,i;await R(`restore a backup`);let{companies:a,customers:s,items:c,estimates:l,payments:u,purchases:d=[],journals:f=[],staff:m=[],deletedBills:g=[],stockAdjustments:_=[],tallyMerges:v=[],tallyConfigs:y=[],activeCompanyId:b}=e.data;if(!Array.isArray(a)||a.length===0)throw Error(`This backup has no valid company in it.`);let x=(n=a.find(e=>e.id===b))==null?a[0]:n;if(!x||typeof x.id!=`string`)throw Error(`This backup has an invalid active company record.`);let S=Math.max(50,(i=t.chunkSize)==null?I:i),C=l.filter(e=>!e.deletedAt).length,w=a.length+s.length+c.length+l.length+u.length+d.length+f.length+m.length+g.length+_.length+v.length+y.length+C+u.length+d.length+f.length,E=await ke(t.onProgress),D=0,O=0,k=async(e,n)=>{var r;D+=e,O++,(r=t.onProgress)==null||r.call(t,{stage:`restoring`,label:n,done:Math.min(D,Math.max(w,1)),total:Math.max(w,1)}),t.onAfterChunk&&await t.onAfterChunk(O)};try{var ne;(ne=t.onProgress)==null||ne.call(t,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(w,1)}),await Oe();let e=await Ee(a,x.id);await k(a.length,`Restoring company settings…`),await F(),await Z(T.customers,q(s,e),S,e=>k(e,`Restoring customers…`)),await Z(T.items,q(c,e),S,e=>k(e,`Restoring items…`)),await Z(T.estimates,q(l,e),S,e=>k(e,`Restoring estimates…`)),await Z(T.payments,q(u,e),S,e=>k(e,`Restoring payments…`)),d.length&&await Z(T.purchases,q(d,e),S,e=>k(e,`Restoring purchases…`)),f.length&&await Z(T.journals,q(f,e),S,e=>k(e,`Restoring journal entries…`)),m.length&&await Z(T.staff,q(m,e),S,e=>k(e,`Restoring staff profiles…`)),g.length&&await Z(T.deletedBills,g,S,e=>k(e,`Restoring audit logs…`)),_.length&&await Z(T.stockAdjustments,q(_,e),S,e=>k(e,`Restoring stock adjustments…`)),v.length&&await Z(T.tallyMerges,q(v,e),S,e=>k(e,`Restoring Tally merges…`)),y.length&&await Z(T.tallyConfigs,q(y,e),S,e=>k(e,`Restoring Tally setup…`));for(let e=0;e<l.length;e+=S){let t=l.slice(e,e+S),n=[];for(let e=0;e<t.length;e++)t[e].deletedAt||n.push(oe(t[e]));n.length&&(await T.transaction(`rw`,[T.txns],async()=>{await T.txns.bulkPut(n)}),await k(n.length,`Rebuilding ledger entries…`)),await F()}for(let e=0;e<u.length;e+=S){let t=u.slice(e,e+S).map(ee);t.length&&(await T.transaction(`rw`,[T.txns],async()=>{await T.txns.bulkPut(t)}),await k(t.length,`Rebuilding payment entries…`)),await F()}for(let e=0;e<d.length;e+=S){let t=d.slice(e,e+S).flatMap(r);t.length&&(await T.transaction(`rw`,[T.txns],async()=>{await T.txns.bulkPut(t)}),await k(t.length,`Rebuilding purchase entries…`)),await F()}for(let e=0;e<f.length;e+=S){let t=f.slice(e,e+S).flatMap(o);t.length&&(await T.transaction(`rw`,[T.txns],async()=>{await T.txns.bulkPut(t)}),await k(t.length,`Rebuilding journal entries…`)),await F()}await ie({forceRestart:!0,customerChunkSize:150,txnChunkSize:200,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding customer balances…`,done:e.done,total:e.total})}}),await j({forceRestart:!0,chunkSize:500,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding item search index…`,done:e.done,total:e.total})}}),(c.some(e=>{var t;return((t=e.openingQty)==null?0:t)>0})||await te())&&await ae({forceRestart:!0,chunkSize:500,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:e.processed,total:e.total})}}),await h(),await p(a.map(e=>e.id))}catch(e){throw await Ae(E,S,t.onProgress),e}}var Q={A6:{x:0,y:-73},A5:{x:0,y:0}};function $(e,t){return typeof e==`number`&&Number.isFinite(e)?Math.max(0,Math.min(25,e)):t}var Ne={A6:7.6,A5:9.6},Pe={A6:{min:5.5,max:12},A5:{min:7,max:14}};function Fe(e,t){let n=Ne[e];if(typeof t!=`number`||!Number.isFinite(t))return n;let{min:r,max:i}=Pe[e];return Math.round(Math.max(r,Math.min(i,t))*10)/10}var Ie={printSize:`A6`,estPrefix:`EST-`,startNo:1,nextNo:1,currency:`₹`,countryCode:`91`,docLanguage:`en`,printOffsets:{A6:{...Q.A6},A5:{...Q.A5}},printFontSizes:{...Ne},printMarginY:3,printMarginX:6,printMarginLeft:6,printMarginRight:6,printMarginTop:3,printMarginBottom:3,drawCutBorder:!0,autoRoundOff:!0};function Le(e,t){var n,r,i;let a=Q[t],o=e==null||(n=e.printOffsets)==null?void 0:n[t],s=typeof(o==null?void 0:o.x)==`number`&&Number.isFinite(o.x)?o.x:a.x,c=typeof(o==null?void 0:o.y)==`number`&&Number.isFinite(o.y)?o.y:a.y,l=$(e==null?void 0:e.printMarginY,3),u=$(e==null?void 0:e.printMarginX,6),d=$(e==null?void 0:e.printMarginLeft,u),f=$(e==null?void 0:e.printMarginRight,u),p=$(e==null?void 0:e.printMarginTop,l);return{xOffset:s,yOffset:c,marginLeft:d,marginRight:f,marginTop:p,marginBottom:$(e==null?void 0:e.printMarginBottom,l),marginY:p,marginX:d,drawCutBorder:(r=e==null?void 0:e.drawCutBorder)==null||r,fontSizePt:Fe(t,e==null||(i=e.printFontSizes)==null?void 0:i[t])}}async function Re(e,t){if(await T.companies.count()>0){var r;if(((r=(await w()).activation)==null?void 0:r.sessionRole)===`staff`)throw Error(`Staff members cannot create a new company. Ask the shop Owner to add companies.`);let e=await n(M),t=e?await T.companies.get(e):(await T.companies.toArray())[0];if(t!=null&&t.settings.activeStaffId){let e=await T.staff.get(t.settings.activeStaffId);if(e&&e.active&&e.companyId===t.id)throw Error(`Staff members cannot create a new company. Switch to Owner mode first.`)}}let i=Date.now(),a={...Ie,...t},o={id:f(),name:e.name.trim(),address:e.address.trim(),mobile:e.mobile.trim(),logo:e.logo||void 0,settings:{...a,nextNo:Math.max(a.nextNo,a.startNo)},createdAt:i,updatedAt:i};return await T.transaction(`rw`,T.companies,T.meta,async()=>{await T.companies.add(o),await re(M,o.id)}),_(),await l({records:[{entityType:`company`,entityId:o.id,data:o,updatedAt:o.updatedAt}]}),o}async function ze(e,t){let n=Date.now();await T.companies.update(e,{name:t.name.trim(),address:t.address.trim(),mobile:t.mobile.trim(),logo:t.logo||void 0,updatedAt:n});let r=await T.companies.get(e);r&&await l({records:[{entityType:`company`,entityId:r.id,data:r,updatedAt:r.updatedAt}]})}async function Be(e){var t;let n=await T.estimates.where(`[companyId+number]`).between([e,-1/0],[e,1/0]).last();return(t=n==null?void 0:n.number)==null?0:t}async function Ve(e,t){let n=await T.transaction(`rw`,T.companies,T.estimates,async()=>{let n=await T.companies.get(e);if(!n)return;let r={...n.settings,...t,printOffsets:t.printOffsets?{...n.settings.printOffsets,...t.printOffsets}:n.settings.printOffsets,printFontSizes:t.printFontSizes?{...n.settings.printFontSizes,...t.printFontSizes}:n.settings.printFontSizes};if(t.startNo!==void 0&&t.nextNo===void 0){let n=Math.max(1,Math.floor(t.startNo)||1);r.startNo=n,r.nextNo=Math.max(n,await Be(e)+1)}let i={...n,settings:r,updatedAt:Date.now()};return await T.companies.put(i),i}),r=Object.keys(t).some(e=>e!==`activeStaffId`&&e!==`ownerPin`);n&&r&&await l({records:[{entityType:`company`,entityId:n.id,data:n,updatedAt:n.updatedAt}]})}async function He(e){await re(M,e)}async function Ue(e){var n;await R(`delete a company`);let[r,i]=await Promise.all([T.companies.get(e),w().then(t)]);i.isActivated&&await x();let a=Math.max(Date.now(),((n=r==null?void 0:r.updatedAt)==null?0:n)+1);await T.transaction(`rw`,v,async()=>{await m(e,a),i.isActivated&&await C([],[{entityType:`company`,entityId:e,deleted:!0,updatedAt:a}])}),i.isActivated&&d()}export{Re as a,He as c,R as d,he as f,je as g,be as h,Fe as i,ze as l,me as m,Q as n,Ue as o,xe as p,Pe as r,Le as s,Ne as t,Ve as u};