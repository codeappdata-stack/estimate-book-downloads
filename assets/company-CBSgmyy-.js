import{$n as e,Ar as t,Cr as n,Ct as r,Gr as i,Hr as a,In as o,Ir as s,It as c,Jn as l,Kt as u,Lr as d,Mr as f,Nr as p,Nt as m,Pa as h,Pr as g,Qn as _,Sr as v,Tt as y,Un as b,Ut as x,Wr as S,Xn as C,Yn as w,Zn as ee,_n as T,dn as E,er as D,fa as O,jn as k,or as A,pn as j,ri as te,ti as M,tr as ne,vn as re,wr as ie,xr as ae,xt as oe,zr as se}from"./TopBar-DzYthF5F.js";import{t as N}from"./defineProperty-BbfpZ9Tg.js";var ce=`
const ENC_MAGIC = [0x45, 0x42, 0x4b, 0x45, 0x4e, 0x43, 0x30, 0x31];
const ENC_HEADER_LEN = 41;
const STORE_KEYS = ['customers', 'items', 'estimates', 'payments', 'purchases', 'journals', 'staff', 'deletedBills', 'stockAdjustments'];

let parsedStores = null;
let encMeta = null;
let encBuckets = null;

function isObj(v) { return !!v && typeof v === 'object' && !Array.isArray(v); }
function hasId(v) { return isObj(v) && typeof v.id === 'string' && v.id.length > 0; }
function dedupeById(arr) {
  if (arr.length <= 1) return arr;
  const map = new Map();
  for (let i = 0; i < arr.length; i++) map.set(arr[i].id, arr[i]);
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
        if (bytes.length < ENC_HEADER_LEN + 16) throw new Error('This file is not an encrypted Estimate Book backup (.ebb).');
        for (let i = 0; i < ENC_MAGIC.length; i++) {
          if (bytes[i] !== ENC_MAGIC[i]) throw new Error('This file is not an encrypted Estimate Book backup (.ebb).');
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
        throw new Error('This file is not an Estimate Book backup.');
      }
      if (typeof raw.version !== 'number' || raw.version > 2) {
        throw new Error('This backup was made by a newer version of the app. Please update the app first.');
      }
      const d = raw.data;
      const filterList = (k) => (Array.isArray(d[k]) ? d[k].filter(hasId) : []);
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
`;function le(){return typeof Worker==`function`&&typeof Blob==`function`&&typeof URL<`u`&&typeof URL.createObjectURL==`function`}function ue(){if(!le())return null;try{return new de}catch(e){return null}}var de=class{constructor(){N(this,`worker`,void 0),N(this,`url`,void 0),N(this,`seq`,0),N(this,`pending`,new Map),N(this,`closed`,!1);let e=new Blob([ce],{type:`text/javascript`});this.url=URL.createObjectURL(e);try{this.worker=new Worker(this.url)}catch(e){try{URL.revokeObjectURL(this.url)}catch(e){}throw e}this.worker.onmessage=e=>{let t=e.data;if(!t||typeof t.id!=`number`)return;let n=this.pending.get(t.id);n&&(this.pending.delete(t.id),t.op===`error`?n.reject(Error(t.message||`Backup worker failed`)):n.resolve(t))},this.worker.onerror=e=>{let t=Error(e.message||`Backup worker error`);for(let[,e]of this.pending)e.reject(t);this.pending.clear()}}call(e,t){if(this.closed)return Promise.reject(Error(`Backup worker closed`));let n=++this.seq;return new Promise((r,i)=>{this.pending.set(n,{resolve:r,reject:i}),this.worker.postMessage({...e,id:n},t==null?[]:t)})}async open(e,t,n=``){let r=e.slice();return(await this.call({op:`open`,encrypted:t,password:n,buffer:r.buffer},[r.buffer])).meta}async readChunk(e,t,n){return(await this.call({op:`next`,store:e,offset:t,limit:n})).rows}async dropStore(e){await this.call({op:`dropStore`,store:e})}async encryptInit(e){await this.call({op:`encryptInit`,meta:e})}async encryptChunk(e,t){t.length!==0&&await this.call({op:`encryptChunk`,store:e,rows:t})}async encryptFinish(e,t){let n=await this.call({op:`encryptFinish`,password:e,iterations:t});return new Uint8Array(n.buffer)}close(){if(!this.closed){this.closed=!0;try{this.worker.postMessage({op:`close`})}catch(e){}this.worker.terminate(),URL.revokeObjectURL(this.url)}}},P=()=>new Promise(e=>setTimeout(e,4)),F=300,I=400;async function fe(){var e;let t=u(await x()),n=await se(g),r=await s.companies.toArray(),i=(e=n?r.find(e=>e.id===n):void 0)==null?r[0]:e,a=i!=null&&i.settings.activeStaffId?await s.staff.get(i.settings.activeStaffId):void 0;return{lic:t,activeOp:a,isLocalStaff:!!(a&&a.active&&a.companyId===(i==null?void 0:i.id)),isPortalStaff:t.sessionRole===`staff`}}async function L(e){let{isLocalStaff:t,isPortalStaff:n}=await fe();if(t||n)throw Error(`Only the shop Owner can ${e}.`)}async function R(){let{lic:e,activeOp:t,isLocalStaff:n,isPortalStaff:r}=await fe();if((n||r)&&!(r?e.staffCanTakeBackup&&(!n||t!=null&&t.canTakeBackup):t!=null&&t.canTakeBackup))throw Error(`Staff members cannot take backup without Owner permission.`)}var z=`estimate-book`,B=2;async function V(e){let t=[],n=``;for(;;){let r=n?await e.where(`id`).above(n).limit(I).toArray():await e.orderBy(`id`).limit(I).toArray();if(r.length===0)break;n=r[r.length-1].id;for(let e=0;e<r.length;e++)t.push(r[e]);if(r.length<I)break;await P()}return t}async function pe(){var e;await R();let[t,n,r,i,a]=await Promise.all([s.companies.toArray(),s.meta.get(g),s.staff.toArray(),s.deletedBills.toArray(),s.stockAdjustments.toArray()]),o=await V(s.customers),c=await V(s.items),l=await V(s.estimates),u=await V(s.payments),d=await V(s.purchases),f=await V(s.journals);return{app:z,version:B,exportedAt:new Date().toISOString(),data:{companies:t,customers:o,items:c.map(e=>M(e)),estimates:l,payments:u,purchases:d,journals:f,staff:r,deletedBills:i,stockAdjustments:a,activeCompanyId:(e=n==null?void 0:n.value)==null?null:e}}}async function me(){var e;await R();let[t,n,r,i,a]=await Promise.all([s.companies.toArray(),s.meta.get(g),s.staff.toArray(),s.deletedBills.toArray(),s.stockAdjustments.toArray()]),o=[`{"app":${JSON.stringify(z)},"version":${B},"exportedAt":${JSON.stringify(new Date().toISOString())},"data":{"companies":${JSON.stringify(t)}`],c=async(e,t,n)=>{o.push(`,"${e}":[`);let r=``,i=!0;for(;;){let e=r?await t.where(`id`).above(r).limit(I).toArray():await t.orderBy(`id`).limit(I).toArray();if(e.length===0)break;r=e[e.length-1].id;let a=e.map(e=>JSON.stringify(n?n(e):e)).join(`,`);if(o.push(i?a:`,${a}`),i=!1,e.length<I)break;await P()}o.push(`]`)};return await c(`customers`,s.customers),await c(`items`,s.items,e=>M(e)),await c(`estimates`,s.estimates),await c(`payments`,s.payments),await c(`purchases`,s.purchases),await c(`journals`,s.journals),o.push(`,"staff":${JSON.stringify(r)},"deletedBills":${JSON.stringify(i)},"stockAdjustments":${JSON.stringify(a)},"activeCompanyId":${JSON.stringify((e=n==null?void 0:n.value)==null?null:e)}}}`),new Blob(o,{type:`application/json`})}function he(){return`estimate-book-backup-${O()}.ebb`}var H=new Uint8Array([69,66,75,69,78,67,48,49]),U=41,W=25e4;function G(){var e;let t=typeof globalThis<`u`?(e=globalThis.crypto)==null?void 0:e.subtle:void 0;if(!t)throw Error(`Encrypted backup requires a secure browser context (HTTPS, localhost, or Android app).`);return t}async function ge(e){if(typeof CompressionStream!=`function`)return{bytes:e,compressed:!1};try{let t=new Blob([e]).stream().pipeThrough(new CompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return{bytes:new Uint8Array(n),compressed:!0}}catch(t){return{bytes:e,compressed:!1}}}async function _e(e){if(typeof DecompressionStream!=`function`)throw Error(`This device does not support gzip decompression needed for this backup file.`);let t=new Blob([e]).stream().pipeThrough(new DecompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return new Uint8Array(n)}async function ve(e,t,n,r){let i=G(),a=await i.importKey(`raw`,new TextEncoder().encode(e),`PBKDF2`,!1,[`deriveKey`]);return i.deriveKey({name:`PBKDF2`,salt:t,iterations:n,hash:`SHA-256`},a,{name:`AES-GCM`,length:256},!1,[r])}function ye(e){if(e.length<57)return!1;for(let t=0;t<H.length;t++)if(e[t]!==H[t])return!1;return!0}async function be(e){await R();let t=e;if(t.length<6)throw Error(`Use a backup password of at least 6 characters.`);G();let n=ue();if(n)try{var r;let[e,i]=await Promise.all([s.companies.toArray(),s.meta.get(g)]);await n.encryptInit({app:z,version:B,exportedAt:new Date().toISOString(),companies:e,activeCompanyId:(r=i==null?void 0:i.value)==null?null:r});let a=async(e,t,r)=>{let i=``;for(;;){let a=i?await t.where(`id`).above(i).limit(I).toArray():await t.orderBy(`id`).limit(I).toArray();if(a.length===0)break;i=a[a.length-1].id;let o=r?a.map(r):a;if(await n.encryptChunk(e,o),a.length<I)break;await P()}};await a(`customers`,s.customers),await a(`items`,s.items,e=>M(e)),await a(`estimates`,s.estimates),await a(`payments`,s.payments),await a(`purchases`,s.purchases),await a(`journals`,s.journals),await a(`staff`,s.staff),await a(`deletedBills`,s.deletedBills),await a(`stockAdjustments`,s.stockAdjustments);let o=await n.encryptFinish(t,W);return new Blob([o],{type:`application/octet-stream`})}finally{n.close()}let i=G(),a=await pe(),{bytes:o,compressed:c}=await ge(new TextEncoder().encode(JSON.stringify(a))),l=new Uint8Array(16),u=new Uint8Array(12);crypto.getRandomValues(l),crypto.getRandomValues(u);let d=new Uint8Array(U);d.set(H,0),d[8]=+!!c,new DataView(d.buffer).setUint32(9,W,!1),d.set(l,13),d.set(u,29);let f=await ve(t,l,W,`encrypt`),p=await i.encrypt({name:`AES-GCM`,iv:u,additionalData:d},f,o),m=new Uint8Array(U+p.byteLength);return m.set(d,0),m.set(new Uint8Array(p),U),new Blob([m],{type:`application/octet-stream`})}async function xe(e,t){if(!ye(e))throw Error(`This file is not an encrypted Estimate Book backup (.ebb).`);if(!t)throw Error(`Enter the backup password to unlock this file.`);let n=G(),r=e.slice(0,U),i=r[8],a=new DataView(r.buffer,r.byteOffset,r.byteLength).getUint32(9,!1);if(a<1e4||a>5e6||i!==0&&i!==1)throw Error(`Backup header is invalid or corrupted.`);let o=e.slice(13,29),s=e.slice(29,41),c=e.slice(U),l=await ve(t,o,a,`decrypt`),u;try{u=await n.decrypt({name:`AES-GCM`,iv:s,additionalData:r},l,c)}catch(e){throw Error(`Incorrect backup password or corrupted backup file.`)}let d=i===1?await _e(new Uint8Array(u)):new Uint8Array(u);return Ce(new TextDecoder().decode(d))}var K=e=>!!e&&typeof e==`object`&&!Array.isArray(e),Se=e=>K(e)&&typeof e.id==`string`&&e.id.length>0;function Ce(e){let t;try{t=JSON.parse(e)}catch(e){throw Error(`This file is not a valid backup (it is not JSON).`)}if(!K(t)||t.app!==z||!K(t.data))throw Error(`This file is not an Estimate Book backup.`);if(typeof t.version!=`number`||t.version>B)throw Error(`This backup was made by a newer version of the app. Please update the app first.`);let n=t.data,r=e=>Array.isArray(n[e])?n[e].filter(Se):[],i=r(`companies`).filter(e=>K(e.settings)&&typeof e.name==`string`);if(i.length===0)throw Error(`This backup has no company in it.`);return{app:z,version:t.version,exportedAt:typeof t.exportedAt==`string`?t.exportedAt:``,data:{companies:i,customers:r(`customers`),items:r(`items`).map(e=>M(e)),estimates:r(`estimates`).filter(e=>Array.isArray(e.lines)),payments:r(`payments`),purchases:r(`purchases`).filter(e=>Array.isArray(e.lines)),journals:r(`journals`).filter(e=>Array.isArray(e.lines)),staff:r(`staff`),deletedBills:r(`deletedBills`),stockAdjustments:r(`stockAdjustments`),activeCompanyId:typeof n.activeCompanyId==`string`?n.activeCompanyId:null}}}function we(e){return{companies:e.data.companies.length,customers:e.data.customers.length,items:e.data.items.length,estimates:e.data.estimates.length,payments:e.data.payments.length,exportedAt:e.exportedAt}}function q(e,t){return e.map(e=>({...e,updatedAt:Math.max(t,Number(e.updatedAt)||0)}))}async function Te(e,t){let n=Date.now();return await s.transaction(`rw`,[s.companies,s.syncOutbox,s.meta],async()=>{a(h.currentTransaction),await s.syncOutbox.clear(),await p(0);let r=e.map(e=>e.id),i=await ee(r),o=e.reduce((e,t)=>Math.max(e,Number(t.updatedAt)||0),0);n=Math.max(Date.now(),o+1,i+1);let c=e.map(e=>({...e,updatedAt:Math.max(n,Number(e.updatedAt)||0)}));await s.companies.clear(),await s.companies.bulkPut(c),await s.meta.put({key:g,value:t}),await s.meta.delete(C),await s.meta.put({key:l,value:{companyIds:r,restoredAt:n}})}),n}async function J(e){let t=[],n=``,r=0;for(;;){let i=n?await e.where(`id`).above(n).limit(F).toArray():await e.orderBy(`id`).limit(F).toArray();if(i.length===0)break;n=i[i.length-1].id,r+=i.length;let a=new TextEncoder().encode(JSON.stringify(i));if(t.push(await ge(a)),i.length<F)break;await P()}return{slices:t,count:r}}async function Y(e,t){if(t.length!==0)try{await s.transaction(`rw`,[e],async()=>{await e.bulkAdd(t)})}catch(n){if(n&&typeof n==`object`&&/Constraint|BulkError/i.test(String(n.name||``)))await s.transaction(`rw`,[e],async()=>{await e.bulkPut(t)});else throw n}}async function X(e,t,n){if(e.count!==0)for(let r=0;r<e.slices.length;r++){let i=e.slices[r],a=i.compressed?await _e(i.bytes):i.bytes,o=JSON.parse(new TextDecoder().decode(a));o.length&&(await Y(t,o),n==null||n(o.length)),await P()}}async function Z(e,t,n,r){for(let i=0;i<t.length;i+=n){let a=t.slice(i,i+n);await Y(e,a),await(r==null?void 0:r(a.length)),await P()}}async function Ee(e){let t=s.backendDB();t?(await new Promise((n,r)=>{let i=t.transaction(e.name,`readwrite`),a=i.objectStore(e.name).clear();a.onerror=()=>r(a.error),i.oncomplete=()=>n(),i.onerror=()=>r(i.error),i.onabort=()=>r(i.error||Error(`Clear aborted for ${e.name}`))}),e.name===`customers`&&d.customers++,e.name===`items`&&d.items++):await s.transaction(`rw`,[e],async()=>{await e.clear()})}async function Q(){let e=[s.customers,s.items,s.estimates,s.payments,s.purchases,s.journals,s.staff,s.deletedBills,s.stockAdjustments,s.txns,s.drafts,s.customerBalances,s.companyStats,s.monthStats,s.itemStocks];for(let t of e)await Ee(t),await P();await s.meta.delete(ne),await s.meta.delete(oe),await s.meta.delete(k),await s.meta.delete(m),await f(),y()}async function De(e){var t;e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:0,total:7});let[n,r,i,a,o,c,u,d,f,p]=await Promise.all([s.companies.toArray(),s.meta.get(g),s.staff.toArray(),s.deletedBills.toArray(),s.stockAdjustments.toArray(),s.drafts.toArray(),s.syncOutbox.toArray(),s.transaction(`r`,[s.meta],()=>_()),s.meta.get(C),s.meta.get(l)]);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:1,total:7});let m=await J(s.customers);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:2,total:7});let h=await J(s.items);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:3,total:7});let v=await J(s.estimates);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:4,total:7});let y=await J(s.payments);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:5,total:7});let b=await J(s.purchases);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:6,total:7});let x=await J(s.journals),S=await J(s.txns);return e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:7,total:7}),{companies:n,activeCompanyId:typeof(r==null?void 0:r.value)==`string`?r.value:null,staff:i,deletedBills:a,stockAdjustments:o,drafts:c,syncOutbox:u,deletedCompanies:d,syncSeededScope:typeof(f==null?void 0:f.value)==`string`?f.value:null,pendingRestore:(t=p==null?void 0:p.value)==null?null:t,customers:m,items:h,estimates:v,payments:y,purchases:b,journals:x,txns:S}}async function Oe(e,n,i){i==null||i({stage:`rollback`,label:`Restore failed — rolling back to previous data…`,done:0,total:100}),await Q(),await s.transaction(`rw`,[s.companies,s.syncOutbox,s.meta],async()=>{a(h.currentTransaction),await s.companies.clear(),e.companies.length&&await s.companies.bulkPut(e.companies),await s.syncOutbox.clear(),e.syncOutbox.length&&await s.syncOutbox.bulkPut(e.syncOutbox),await p(e.syncOutbox.length),await D(e.deletedCompanies),e.syncSeededScope===null?await s.meta.delete(C):await s.meta.put({key:C,value:e.syncSeededScope}),e.pendingRestore?await s.meta.put({key:l,value:e.pendingRestore}):await s.meta.delete(l),e.activeCompanyId?await s.meta.put({key:g,value:e.activeCompanyId}):await s.meta.delete(g)}),await P(),await Z(s.staff,e.staff,n),await Z(s.deletedBills,e.deletedBills,n),await Z(s.stockAdjustments,e.stockAdjustments,n),await Z(s.drafts,e.drafts,n),await X(e.customers,s.customers),await X(e.items,s.items),await X(e.estimates,s.estimates),await X(e.payments,s.payments),await X(e.purchases,s.purchases),await X(e.journals,s.journals),await X(e.txns,s.txns),e.companies.length>0&&(await A({forceRestart:!0,customerChunkSize:120,txnChunkSize:200}),await r({forceRestart:!0,chunkSize:400}),await b()&&await o({forceRestart:!0,chunkSize:400})),await t(),await c(e.companies.map(e=>e.id)),i==null||i({stage:`rollback`,label:`Previous data restored cleanly.`,done:100,total:100})}async function ke(e,i){let a=ue();if(!a){var l,u,d,f,p,m,h,g,_,y,x;let t=i.encrypted?await xe(e,(l=i.password)==null?``:l):Ce(new TextDecoder().decode(e));return{summary:we(t),meta:{app:t.app,version:t.version,exportedAt:t.exportedAt,companies:t.data.companies,activeCompanyId:t.data.activeCompanyId,counts:{companies:t.data.companies.length,customers:t.data.customers.length,items:t.data.items.length,estimates:t.data.estimates.length,payments:t.data.payments.length,purchases:(u=(d=t.data.purchases)==null?void 0:d.length)==null?0:u,journals:(f=(p=t.data.journals)==null?void 0:p.length)==null?0:f,staff:(m=(h=t.data.staff)==null?void 0:h.length)==null?0:m,deletedBills:(g=(_=t.data.deletedBills)==null?void 0:_.length)==null?0:g,stockAdjustments:(y=(x=t.data.stockAdjustments)==null?void 0:x.length)==null?0:y}},restore:e=>Ae(t,e),close:()=>{}}}let S;try{var C;S=await a.open(e,i.encrypted,(C=i.password)==null?``:C)}catch(e){throw a.close(),e}return{summary:{companies:S.counts.companies,customers:S.counts.customers,items:S.counts.items,estimates:S.counts.estimates,payments:S.counts.payments,exportedAt:S.exportedAt},meta:S,close:()=>a.close(),restore:async(e={})=>{var i,l,u;await L(`restore a backup`);let d=Math.max(50,(i=e.chunkSize)==null?F:i),f=(l=S.companies.find(e=>e.id===S.activeCompanyId))==null?S.companies[0]:l;if(!f||typeof f.id!=`string`)throw Error(`This backup has an invalid active company record.`);let p=S.counts.companies+S.counts.customers+S.counts.items+S.counts.estimates*2+S.counts.payments*2+S.counts.purchases*2+S.counts.journals*2+S.counts.staff+S.counts.deletedBills+((u=S.counts.stockAdjustments)==null?0:u),m=await De(e.onProgress),h=0,g=0,_=async(t,n)=>{var r;h+=t,g++,(r=e.onProgress)==null||r.call(e,{stage:`restoring`,label:n,done:Math.min(h,Math.max(p,1)),total:Math.max(p,1)}),e.onAfterChunk&&await e.onAfterChunk(g)},y=async(e,t,n,r,i)=>{for(let o=0;o<t;o+=d){let t=await a.readChunk(e,o,d);if(t.length===0)break;let c=(i==null?void 0:i.stampTs)===void 0?t:q(t,i.stampTs);if(await Y(n,c),await _(c.length,r),i!=null&&i.deriveTxns){let e=i.deriveTxns(c);e.length&&(await Y(s.txns,e),await _(e.length,`Rebuilding ledger entries…`))}await P()}await a.dropStore(e)};try{var x,C;(x=e.onProgress)==null||x.call(e,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(p,1)}),await Q();let i=await Te(S.companies,f.id);if(await _(S.companies.length,`Restoring company settings…`),await P(),await y(`customers`,S.counts.customers,s.customers,`Restoring customers…`,{stampTs:i}),await y(`items`,S.counts.items,s.items,`Restoring items…`,{stampTs:i}),await y(`estimates`,S.counts.estimates,s.estimates,`Restoring estimates…`,{stampTs:i,deriveTxns:e=>{let t=[];for(let n=0;n<e.length;n++)e[n].deletedAt||t.push(ae(e[n]));return t}}),await y(`payments`,S.counts.payments,s.payments,`Restoring payments…`,{stampTs:i,deriveTxns:e=>e.map(v)}),await y(`purchases`,S.counts.purchases,s.purchases,`Restoring purchases…`,{stampTs:i,deriveTxns:e=>e.flatMap(ie)}),await y(`journals`,S.counts.journals,s.journals,`Restoring journal entries…`,{stampTs:i,deriveTxns:e=>e.flatMap(n)}),await y(`staff`,S.counts.staff,s.staff,`Restoring staff profiles…`,{stampTs:i}),await y(`deletedBills`,S.counts.deletedBills,s.deletedBills,`Restoring audit logs…`),((C=S.counts.stockAdjustments)==null?0:C)>0){var w;await y(`stockAdjustments`,(w=S.counts.stockAdjustments)==null?0:w,s.stockAdjustments,`Restoring stock adjustments…`,{stampTs:i})}await A({forceRestart:!0,customerChunkSize:120,txnChunkSize:200,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding customer balances…`,done:t.done,total:t.total})}}),await r({forceRestart:!0,chunkSize:500,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding item search index…`,done:t.done,total:t.total})}}),await b()&&await o({forceRestart:!0,chunkSize:500,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:t.processed,total:t.total})}}),await t(),await c(S.companies.map(e=>e.id))}catch(t){throw await Oe(m,d,e.onProgress),t}finally{a.close()}}}}async function Ae(e,i={}){var a,l;await L(`restore a backup`);let{companies:u,customers:d,items:f,estimates:p,payments:m,purchases:h=[],journals:g=[],staff:_=[],deletedBills:y=[],stockAdjustments:x=[],activeCompanyId:S}=e.data;if(!Array.isArray(u)||u.length===0)throw Error(`This backup has no valid company in it.`);let C=(a=u.find(e=>e.id===S))==null?u[0]:a;if(!C||typeof C.id!=`string`)throw Error(`This backup has an invalid active company record.`);let w=Math.max(50,(l=i.chunkSize)==null?F:l),ee=p.filter(e=>!e.deletedAt).length,T=u.length+d.length+f.length+p.length+m.length+h.length+g.length+_.length+y.length+x.length+ee+m.length+h.length+g.length,E=await De(i.onProgress),D=0,O=0,k=async(e,t)=>{var n;D+=e,O++,(n=i.onProgress)==null||n.call(i,{stage:`restoring`,label:t,done:Math.min(D,Math.max(T,1)),total:Math.max(T,1)}),i.onAfterChunk&&await i.onAfterChunk(O)};try{var j;(j=i.onProgress)==null||j.call(i,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(T,1)}),await Q();let e=await Te(u,C.id);await k(u.length,`Restoring company settings…`),await P(),await Z(s.customers,q(d,e),w,e=>k(e,`Restoring customers…`)),await Z(s.items,q(f,e),w,e=>k(e,`Restoring items…`)),await Z(s.estimates,q(p,e),w,e=>k(e,`Restoring estimates…`)),await Z(s.payments,q(m,e),w,e=>k(e,`Restoring payments…`)),h.length&&await Z(s.purchases,q(h,e),w,e=>k(e,`Restoring purchases…`)),g.length&&await Z(s.journals,q(g,e),w,e=>k(e,`Restoring journal entries…`)),_.length&&await Z(s.staff,q(_,e),w,e=>k(e,`Restoring staff profiles…`)),y.length&&await Z(s.deletedBills,y,w,e=>k(e,`Restoring audit logs…`)),x.length&&await Z(s.stockAdjustments,q(x,e),w,e=>k(e,`Restoring stock adjustments…`));for(let e=0;e<p.length;e+=w){let t=p.slice(e,e+w),n=[];for(let e=0;e<t.length;e++)t[e].deletedAt||n.push(ae(t[e]));n.length&&(await s.transaction(`rw`,[s.txns],async()=>{await s.txns.bulkPut(n)}),await k(n.length,`Rebuilding ledger entries…`)),await P()}for(let e=0;e<m.length;e+=w){let t=m.slice(e,e+w).map(v);t.length&&(await s.transaction(`rw`,[s.txns],async()=>{await s.txns.bulkPut(t)}),await k(t.length,`Rebuilding payment entries…`)),await P()}for(let e=0;e<h.length;e+=w){let t=h.slice(e,e+w).flatMap(ie);t.length&&(await s.transaction(`rw`,[s.txns],async()=>{await s.txns.bulkPut(t)}),await k(t.length,`Rebuilding purchase entries…`)),await P()}for(let e=0;e<g.length;e+=w){let t=g.slice(e,e+w).flatMap(n);t.length&&(await s.transaction(`rw`,[s.txns],async()=>{await s.txns.bulkPut(t)}),await k(t.length,`Rebuilding journal entries…`)),await P()}await A({forceRestart:!0,customerChunkSize:150,txnChunkSize:200,onProgress:e=>{var t;(t=i.onProgress)==null||t.call(i,{stage:`ledger`,label:`Rebuilding customer balances…`,done:e.done,total:e.total})}}),await r({forceRestart:!0,chunkSize:500,onProgress:e=>{var t;(t=i.onProgress)==null||t.call(i,{stage:`ledger`,label:`Rebuilding item search index…`,done:e.done,total:e.total})}}),(f.some(e=>{var t;return((t=e.openingQty)==null?0:t)>0})||await b())&&await o({forceRestart:!0,chunkSize:500,onProgress:e=>{var t;(t=i.onProgress)==null||t.call(i,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:e.processed,total:e.total})}}),await t(),await c(u.map(e=>e.id))}catch(e){throw await Oe(E,w,i.onProgress),e}}var $={A6:{x:0,y:-73},A5:{x:0,y:0}},je={A6:7.6,A5:9.6},Me={A6:{min:5.5,max:12},A5:{min:7,max:14}};function Ne(e,t){let n=je[e];if(typeof t!=`number`||!Number.isFinite(t))return n;let{min:r,max:i}=Me[e];return Math.round(Math.max(r,Math.min(i,t))*10)/10}var Pe={printSize:`A6`,estPrefix:`EST-`,startNo:1,nextNo:1,currency:`₹`,countryCode:`91`,docLanguage:`en`,printOffsets:{A6:{...$.A6},A5:{...$.A5}},printFontSizes:{...je},printMarginY:3,printMarginX:6,drawCutBorder:!0,autoRoundOff:!0};function Fe(e,t){var n,r,i;let a=$[t],o=e==null||(n=e.printOffsets)==null?void 0:n[t];return{xOffset:typeof(o==null?void 0:o.x)==`number`&&Number.isFinite(o.x)?o.x:a.x,yOffset:typeof(o==null?void 0:o.y)==`number`&&Number.isFinite(o.y)?o.y:a.y,marginY:typeof(e==null?void 0:e.printMarginY)==`number`&&Number.isFinite(e.printMarginY)?Math.max(0,Math.min(25,e.printMarginY)):3,marginX:typeof(e==null?void 0:e.printMarginX)==`number`&&Number.isFinite(e.printMarginX)?Math.max(0,Math.min(25,e.printMarginX)):6,drawCutBorder:(r=e==null?void 0:e.drawCutBorder)==null||r,fontSizePt:Ne(t,e==null||(i=e.printFontSizes)==null?void 0:i[t])}}async function Ie(e,t){if(await s.companies.count()>0){var n;if(((n=(await x()).activation)==null?void 0:n.sessionRole)===`staff`)throw Error(`Staff members cannot create a new company. Ask the shop Owner to add companies.`);let e=await se(g),t=e?await s.companies.get(e):(await s.companies.toArray())[0];if(t!=null&&t.settings.activeStaffId){let e=await s.staff.get(t.settings.activeStaffId);if(e&&e.active&&e.companyId===t.id)throw Error(`Staff members cannot create a new company. Switch to Owner mode first.`)}}let r=Date.now(),a={...Pe,...t},o={id:te(),name:e.name.trim(),address:e.address.trim(),mobile:e.mobile.trim(),logo:e.logo||void 0,settings:{...a,nextNo:Math.max(a.nextNo,a.startNo)},createdAt:r,updatedAt:r};return await s.transaction(`rw`,s.companies,s.meta,async()=>{await s.companies.add(o),await i(g,o.id)}),S(),await E({records:[{entityType:`company`,entityId:o.id,data:o,updatedAt:o.updatedAt}]}),o}async function Le(e,t){let n=Date.now();await s.companies.update(e,{name:t.name.trim(),address:t.address.trim(),mobile:t.mobile.trim(),logo:t.logo||void 0,updatedAt:n});let r=await s.companies.get(e);r&&await E({records:[{entityType:`company`,entityId:r.id,data:r,updatedAt:r.updatedAt}]})}async function Re(e){var t;let n=await s.estimates.where(`[companyId+number]`).between([e,-1/0],[e,1/0]).last();return(t=n==null?void 0:n.number)==null?0:t}async function ze(e,t){let n=await s.transaction(`rw`,s.companies,s.estimates,async()=>{let n=await s.companies.get(e);if(!n)return;let r={...n.settings,...t,printOffsets:t.printOffsets?{...n.settings.printOffsets,...t.printOffsets}:n.settings.printOffsets,printFontSizes:t.printFontSizes?{...n.settings.printFontSizes,...t.printFontSizes}:n.settings.printFontSizes};if(t.startNo!==void 0&&t.nextNo===void 0){let n=Math.max(1,Math.floor(t.startNo)||1);r.startNo=n,r.nextNo=Math.max(n,await Re(e)+1)}let i={...n,settings:r,updatedAt:Date.now()};return await s.companies.put(i),i}),r=Object.keys(t).some(e=>e!==`activeStaffId`&&e!==`ownerPin`);n&&r&&await E({records:[{entityType:`company`,entityId:n.id,data:n,updatedAt:n.updatedAt}]})}async function Be(e){await i(g,e)}async function Ve(t){var n;await L(`delete a company`);let[r,i]=await Promise.all([s.companies.get(t),x().then(u)]);i.isActivated&&await j();let a=Math.max(Date.now(),((n=r==null?void 0:r.updatedAt)==null?0:n)+1);await s.transaction(`rw`,w,async()=>{await e(t,a),i.isActivated&&await re([],[{entityType:`company`,entityId:t,deleted:!0,updatedAt:a}])}),i.isActivated&&T()}export{Ie as a,Be as c,L as d,he as f,ke as g,ye as h,Ne as i,Le as l,me as m,$ as n,Ve as o,be as p,Me as r,Fe as s,je as t,ze as u};