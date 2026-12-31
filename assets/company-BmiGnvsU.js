import{$ as e,C as t,Cn as n,Ct as r,Et as i,Gt as a,H as o,J as s,Q as c,Sn as l,St as u,Ua as d,W as f,Xt as p,Y as m,_t as h,ai as g,b as _,ba as v,bn as y,bt as b,ci as x,d as S,di as C,dn as ee,dt as te,fn as ne,gt as w,h as T,it as E,mi as D,mn as re,oi as O,p as ie,pi as k,pn as ae,ri as A,vt as j,wi as M,wn as oe,xt as se,yt as ce}from"./TopBar-BeYOy9_S.js";import{t as N}from"./defineProperty-BbfpZ9Tg.js";var le=`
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
`;function ue(){return typeof Worker==`function`&&typeof Blob==`function`&&typeof URL<`u`&&typeof URL.createObjectURL==`function`}function de(){if(!ue())return null;try{return new fe}catch(e){return null}}var fe=class{constructor(){N(this,`worker`,void 0),N(this,`url`,void 0),N(this,`seq`,0),N(this,`pending`,new Map),N(this,`closed`,!1);let e=new Blob([le],{type:`text/javascript`});this.url=URL.createObjectURL(e);try{this.worker=new Worker(this.url)}catch(e){try{URL.revokeObjectURL(this.url)}catch(e){}throw e}this.worker.onmessage=e=>{let t=e.data;if(!t||typeof t.id!=`number`)return;let n=this.pending.get(t.id);n&&(this.pending.delete(t.id),t.op===`error`?n.reject(Error(t.message||`Backup worker failed`)):n.resolve(t))},this.worker.onerror=e=>{let t=Error(e.message||`Backup worker error`);for(let[,e]of this.pending)e.reject(t);this.pending.clear()}}call(e,t){if(this.closed)return Promise.reject(Error(`Backup worker closed`));let n=++this.seq;return new Promise((r,i)=>{this.pending.set(n,{resolve:r,reject:i}),this.worker.postMessage({...e,id:n},t==null?[]:t)})}async open(e,t,n=``){let r=e.slice();return(await this.call({op:`open`,encrypted:t,password:n,buffer:r.buffer},[r.buffer])).meta}async readChunk(e,t,n){return(await this.call({op:`next`,store:e,offset:t,limit:n})).rows}async dropStore(e){await this.call({op:`dropStore`,store:e})}async encryptInit(e){await this.call({op:`encryptInit`,meta:e})}async encryptChunk(e,t){t.length!==0&&await this.call({op:`encryptChunk`,store:e,rows:t})}async encryptFinish(e,t){let n=await this.call({op:`encryptFinish`,password:e,iterations:t});return new Uint8Array(n.buffer)}close(){if(!this.closed){this.closed=!0;try{this.worker.postMessage({op:`close`})}catch(e){}this.worker.terminate(),URL.revokeObjectURL(this.url)}}},P=()=>new Promise(e=>setTimeout(e,4)),F=300,I=400;async function pe(){var e;let n=t(await _()),r=await x(A),i=await g.companies.toArray(),a=(e=r?i.find(e=>e.id===r):void 0)==null?i[0]:e,o=a!=null&&a.settings.activeStaffId?await g.staff.get(a.settings.activeStaffId):void 0;return{lic:n,activeOp:o,isLocalStaff:!!(o&&o.active&&o.companyId===(a==null?void 0:a.id)),isPortalStaff:n.sessionRole===`staff`}}async function L(e){let{isLocalStaff:t,isPortalStaff:n}=await pe();if(t||n)throw Error(`Only the shop Owner can ${e}.`)}async function R(){let{lic:e,activeOp:t,isLocalStaff:n,isPortalStaff:r}=await pe();if((n||r)&&!(r?e.staffCanTakeBackup&&(!n||t!=null&&t.canTakeBackup):t!=null&&t.canTakeBackup))throw Error(`Staff members cannot take backup without Owner permission.`)}var z=`estimate-book`,B=2;async function V(e){let t=[],n=``;for(;;){let r=n?await e.where(`id`).above(n).limit(I).toArray():await e.orderBy(`id`).limit(I).toArray();if(r.length===0)break;n=r[r.length-1].id;for(let e=0;e<r.length;e++)t.push(r[e]);if(r.length<I)break;await P()}return t}async function me(){var e;await R();let[t,n,r,i,a,o,s]=await Promise.all([g.companies.toArray(),g.meta.get(A),g.staff.toArray(),g.deletedBills.toArray(),g.stockAdjustments.toArray(),g.tallyMerges.toArray(),g.tallyConfigs.toArray()]),l=s.map(c),u=await V(g.customers),d=await V(g.items),f=await V(g.estimates),p=await V(g.payments),m=await V(g.purchases),h=await V(g.journals);return{app:z,version:B,exportedAt:new Date().toISOString(),data:{companies:t,customers:u,items:d.map(e=>M(e)),estimates:f,payments:p,purchases:m,journals:h,staff:r,deletedBills:i,stockAdjustments:a,tallyMerges:o,tallyConfigs:l,activeCompanyId:(e=n==null?void 0:n.value)==null?null:e}}}async function he(){var e;await R();let[t,n,r,i,a,o,s]=await Promise.all([g.companies.toArray(),g.meta.get(A),g.staff.toArray(),g.deletedBills.toArray(),g.stockAdjustments.toArray(),g.tallyMerges.toArray(),g.tallyConfigs.toArray()]),l=s.map(c),u=[`{"app":${JSON.stringify(z)},"version":${B},"exportedAt":${JSON.stringify(new Date().toISOString())},"data":{"companies":${JSON.stringify(t)}`],d=async(e,t,n)=>{u.push(`,"${e}":[`);let r=``,i=!0;for(;;){let e=r?await t.where(`id`).above(r).limit(I).toArray():await t.orderBy(`id`).limit(I).toArray();if(e.length===0)break;r=e[e.length-1].id;let a=e.map(e=>JSON.stringify(n?n(e):e)).join(`,`);if(u.push(i?a:`,${a}`),i=!1,e.length<I)break;await P()}u.push(`]`)};return await d(`customers`,g.customers),await d(`items`,g.items,e=>M(e)),await d(`estimates`,g.estimates),await d(`payments`,g.payments),await d(`purchases`,g.purchases),await d(`journals`,g.journals),u.push(`,"staff":${JSON.stringify(r)},"deletedBills":${JSON.stringify(i)},"stockAdjustments":${JSON.stringify(a)},"tallyMerges":${JSON.stringify(o)},"tallyConfigs":${JSON.stringify(l)},"activeCompanyId":${JSON.stringify((e=n==null?void 0:n.value)==null?null:e)}}}`),new Blob(u,{type:`application/json`})}function ge(){return`estimate-book-backup-${v()}.ebb`}var H=new Uint8Array([69,66,75,69,78,67,48,49]),U=41,W=25e4;function G(){var e;let t=typeof globalThis<`u`?(e=globalThis.crypto)==null?void 0:e.subtle:void 0;if(!t)throw Error(`Encrypted backup requires a secure browser context (HTTPS, localhost, or Android app).`);return t}async function _e(e){if(typeof CompressionStream!=`function`)return{bytes:e,compressed:!1};try{let t=new Blob([e]).stream().pipeThrough(new CompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return{bytes:new Uint8Array(n),compressed:!0}}catch(t){return{bytes:e,compressed:!1}}}async function ve(e){if(typeof DecompressionStream!=`function`)throw Error(`This device does not support gzip decompression needed for this backup file.`);let t=new Blob([e]).stream().pipeThrough(new DecompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return new Uint8Array(n)}async function ye(e,t,n,r){let i=G(),a=await i.importKey(`raw`,new TextEncoder().encode(e),`PBKDF2`,!1,[`deriveKey`]);return i.deriveKey({name:`PBKDF2`,salt:t,iterations:n,hash:`SHA-256`},a,{name:`AES-GCM`,length:256},!1,[r])}function be(e){if(e.length<57)return!1;for(let t=0;t<H.length;t++)if(e[t]!==H[t])return!1;return!0}async function xe(e){await R();let t=e;if(t.length<6)throw Error(`Use a backup password of at least 6 characters.`);G();let n=de();if(n)try{var r;let[e,i]=await Promise.all([g.companies.toArray(),g.meta.get(A)]);await n.encryptInit({app:z,version:B,exportedAt:new Date().toISOString(),companies:e,activeCompanyId:(r=i==null?void 0:i.value)==null?null:r});let a=async(e,t,r)=>{let i=``;for(;;){let a=i?await t.where(`id`).above(i).limit(I).toArray():await t.orderBy(`id`).limit(I).toArray();if(a.length===0)break;i=a[a.length-1].id;let o=r?a.map(r):a;if(await n.encryptChunk(e,o),a.length<I)break;await P()}};await a(`customers`,g.customers),await a(`items`,g.items,e=>M(e)),await a(`estimates`,g.estimates),await a(`payments`,g.payments),await a(`purchases`,g.purchases),await a(`journals`,g.journals),await a(`staff`,g.staff),await a(`deletedBills`,g.deletedBills),await a(`stockAdjustments`,g.stockAdjustments),await a(`tallyMerges`,g.tallyMerges);let o=(await g.tallyConfigs.toArray()).map(c);o.length>0&&await n.encryptChunk(`tallyConfigs`,o);let s=await n.encryptFinish(t,W);return new Blob([s],{type:`application/octet-stream`})}finally{n.close()}let i=G(),a=await me(),{bytes:o,compressed:s}=await _e(new TextEncoder().encode(JSON.stringify(a))),l=new Uint8Array(16),u=new Uint8Array(12);crypto.getRandomValues(l),crypto.getRandomValues(u);let d=new Uint8Array(U);d.set(H,0),d[8]=+!!s,new DataView(d.buffer).setUint32(9,W,!1),d.set(l,13),d.set(u,29);let f=await ye(t,l,W,`encrypt`),p=await i.encrypt({name:`AES-GCM`,iv:u,additionalData:d},f,o),m=new Uint8Array(U+p.byteLength);return m.set(d,0),m.set(new Uint8Array(p),U),new Blob([m],{type:`application/octet-stream`})}async function Se(e,t){if(!be(e))throw Error(`This file is not an encrypted EstiPro backup (.ebb).`);if(!t)throw Error(`Enter the backup password to unlock this file.`);let n=G(),r=e.slice(0,U),i=r[8],a=new DataView(r.buffer,r.byteOffset,r.byteLength).getUint32(9,!1);if(a<1e4||a>5e6||i!==0&&i!==1)throw Error(`Backup header is invalid or corrupted.`);let o=e.slice(13,29),s=e.slice(29,41),c=e.slice(U),l=await ye(t,o,a,`decrypt`),u;try{u=await n.decrypt({name:`AES-GCM`,iv:s,additionalData:r},l,c)}catch(e){throw Error(`Incorrect backup password or corrupted backup file.`)}let d=i===1?await ve(new Uint8Array(u)):new Uint8Array(u);return we(new TextDecoder().decode(d))}var K=e=>!!e&&typeof e==`object`&&!Array.isArray(e),Ce=e=>K(e)&&typeof e.id==`string`&&e.id.length>0;function we(e){let t;try{t=JSON.parse(e)}catch(e){throw Error(`This file is not a valid backup (it is not JSON).`)}if(!K(t)||t.app!==z||!K(t.data))throw Error(`This file is not an EstiPro backup.`);if(typeof t.version!=`number`||t.version>B)throw Error(`This backup was made by a newer version of the app. Please update the app first.`);let n=t.data,r=e=>Array.isArray(n[e])?n[e].filter(Ce):[],i=e=>K(e)&&typeof e.companyId==`string`&&e.companyId.length>0,a=e=>Array.isArray(n[e])?n[e].filter(i):[],o=r(`companies`).filter(e=>K(e.settings)&&typeof e.name==`string`);if(o.length===0)throw Error(`This backup has no company in it.`);return{app:z,version:t.version,exportedAt:typeof t.exportedAt==`string`?t.exportedAt:``,data:{companies:o,customers:r(`customers`),items:r(`items`).map(e=>M(e)),estimates:r(`estimates`).filter(e=>Array.isArray(e.lines)),payments:r(`payments`),purchases:r(`purchases`).filter(e=>Array.isArray(e.lines)),journals:r(`journals`).filter(e=>Array.isArray(e.lines)),staff:r(`staff`),deletedBills:r(`deletedBills`),stockAdjustments:r(`stockAdjustments`),tallyMerges:r(`tallyMerges`),tallyConfigs:a(`tallyConfigs`).map(c),activeCompanyId:typeof n.activeCompanyId==`string`?n.activeCompanyId:null}}}function Te(e){return{companies:e.data.companies.length,customers:e.data.customers.length,items:e.data.items.length,estimates:e.data.estimates.length,payments:e.data.payments.length,exportedAt:e.exportedAt}}function q(e,t){return e.map(e=>({...e,updatedAt:Math.max(t,Number(e.updatedAt)||0)}))}async function Ee(e,t){let r=Date.now();return await g.transaction(`rw`,[g.companies,g.syncOutbox,g.meta],async()=>{C(d.currentTransaction),await g.syncOutbox.clear(),await n(0);let i=e.map(e=>e.id),a=await ce(i),o=e.reduce((e,t)=>Math.max(e,Number(t.updatedAt)||0),0);r=Math.max(Date.now(),o+1,a+1);let s=e.map(e=>({...e,updatedAt:Math.max(r,Number(e.updatedAt)||0)}));await g.companies.clear(),await g.companies.bulkPut(s),await g.meta.put({key:A,value:t}),await g.meta.delete(j),await g.meta.put({key:w,value:{companyIds:i,restoredAt:r}})}),r}async function J(e){let t=[],n=``,r=0;for(;;){let i=n?await e.where(`id`).above(n).limit(F).toArray():await e.orderBy(`id`).limit(F).toArray();if(i.length===0)break;n=i[i.length-1].id,r+=i.length;let a=new TextEncoder().encode(JSON.stringify(i));if(t.push(await _e(a)),i.length<F)break;await P()}return{slices:t,count:r}}async function Y(e,t){if(t.length!==0)try{await g.transaction(`rw`,[e],async()=>{await e.bulkAdd(t)})}catch(n){if(n&&typeof n==`object`&&/Constraint|BulkError/i.test(String(n.name||``)))await g.transaction(`rw`,[e],async()=>{await e.bulkPut(t)});else throw n}}async function X(e,t,n){if(e.count!==0)for(let r=0;r<e.slices.length;r++){let i=e.slices[r],a=i.compressed?await ve(i.bytes):i.bytes,o=JSON.parse(new TextDecoder().decode(a));o.length&&(await Y(t,o),n==null||n(o.length)),await P()}}async function Z(e,t,n,r){for(let i=0;i<t.length;i+=n){let a=t.slice(i,i+n);await Y(e,a),await(r==null?void 0:r(a.length)),await P()}}async function De(e){let t=g.backendDB();t?(await new Promise((n,r)=>{let i=t.transaction(e.name,`readwrite`),a=i.objectStore(e.name).clear();a.onerror=()=>r(a.error),i.oncomplete=()=>n(),i.onerror=()=>r(i.error),i.onabort=()=>r(i.error||Error(`Clear aborted for ${e.name}`))}),e.name===`customers`&&O.customers++,e.name===`items`&&O.items++):await g.transaction(`rw`,[e],async()=>{await e.clear()})}async function Oe(){let t=[g.customers,g.items,g.estimates,g.payments,g.purchases,g.journals,g.staff,g.deletedBills,g.stockAdjustments,g.tallyMerges,g.tallyConfigs,g.txns,g.drafts,g.customerBalances,g.companyStats,g.monthStats,g.itemStocks];for(let e of t)await De(e),await P();await g.meta.delete(a),await g.meta.delete(S),await g.meta.delete(e),await g.meta.delete(r),await l(),T()}async function ke(e){var t;e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:0,total:7});let[n,r,i,a,o,s,c,l,u,d,f,p]=await Promise.all([g.companies.toArray(),g.meta.get(A),g.staff.toArray(),g.deletedBills.toArray(),g.stockAdjustments.toArray(),g.tallyMerges.toArray(),g.tallyConfigs.toArray(),g.drafts.toArray(),g.syncOutbox.toArray(),g.transaction(`r`,[g.meta],()=>b()),g.meta.get(j),g.meta.get(w)]);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:1,total:7});let m=await J(g.customers);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:2,total:7});let h=await J(g.items);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:3,total:7});let _=await J(g.estimates);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:4,total:7});let v=await J(g.payments);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:5,total:7});let y=await J(g.purchases);e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:6,total:7});let x=await J(g.journals),S=await J(g.txns);return e==null||e({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:7,total:7}),{companies:n,activeCompanyId:typeof(r==null?void 0:r.value)==`string`?r.value:null,staff:i,deletedBills:a,stockAdjustments:o,tallyMerges:s,tallyConfigs:c,drafts:l,syncOutbox:u,deletedCompanies:d,syncSeededScope:typeof(f==null?void 0:f.value)==`string`?f.value:null,pendingRestore:(t=p==null?void 0:p.value)==null?null:t,customers:m,items:h,estimates:_,payments:v,purchases:y,journals:x,txns:S}}async function Ae(e,t,r){r==null||r({stage:`rollback`,label:`Restore failed — rolling back to previous data…`,done:0,total:100}),await Oe(),await g.transaction(`rw`,[g.companies,g.syncOutbox,g.meta],async()=>{C(d.currentTransaction),await g.companies.clear(),e.companies.length&&await g.companies.bulkPut(e.companies),await g.syncOutbox.clear(),e.syncOutbox.length&&await g.syncOutbox.bulkPut(e.syncOutbox),await n(e.syncOutbox.length),await u(e.deletedCompanies),e.syncSeededScope===null?await g.meta.delete(j):await g.meta.put({key:j,value:e.syncSeededScope}),e.pendingRestore?await g.meta.put({key:w,value:e.pendingRestore}):await g.meta.delete(w),e.activeCompanyId?await g.meta.put({key:A,value:e.activeCompanyId}):await g.meta.delete(A)}),await P(),await Z(g.staff,e.staff,t),await Z(g.deletedBills,e.deletedBills,t),await Z(g.stockAdjustments,e.stockAdjustments,t),await Z(g.tallyMerges,e.tallyMerges,t),await Z(g.tallyConfigs,e.tallyConfigs,t),await Z(g.drafts,e.drafts,t),await X(e.customers,g.customers),await X(e.items,g.items),await X(e.estimates,g.estimates),await X(e.payments,g.payments),await X(e.purchases,g.purchases),await X(e.journals,g.journals),await X(e.txns,g.txns),e.companies.length>0&&(await p({forceRestart:!0,customerChunkSize:120,txnChunkSize:200}),await ie({forceRestart:!0,chunkSize:400}),await te()&&await E({forceRestart:!0,chunkSize:400})),await y(),await i(e.companies.map(e=>e.id)),r==null||r({stage:`rollback`,label:`Previous data restored cleanly.`,done:100,total:100})}async function je(e,t){let n=de();if(!n){var r,a,o,s,c,l,u,d,f,m,h,_,v,b,x;let n=t.encrypted?await Se(e,(r=t.password)==null?``:r):we(new TextDecoder().decode(e));return{summary:Te(n),meta:{app:n.app,version:n.version,exportedAt:n.exportedAt,companies:n.data.companies,activeCompanyId:n.data.activeCompanyId,counts:{companies:n.data.companies.length,customers:n.data.customers.length,items:n.data.items.length,estimates:n.data.estimates.length,payments:n.data.payments.length,purchases:(a=(o=n.data.purchases)==null?void 0:o.length)==null?0:a,journals:(s=(c=n.data.journals)==null?void 0:c.length)==null?0:s,staff:(l=(u=n.data.staff)==null?void 0:u.length)==null?0:l,deletedBills:(d=(f=n.data.deletedBills)==null?void 0:f.length)==null?0:d,stockAdjustments:(m=(h=n.data.stockAdjustments)==null?void 0:h.length)==null?0:m,tallyMerges:(_=(v=n.data.tallyMerges)==null?void 0:v.length)==null?0:_,tallyConfigs:(b=(x=n.data.tallyConfigs)==null?void 0:x.length)==null?0:b}},restore:e=>Me(n,e),close:()=>{}}}let S;try{var C;S=await n.open(e,t.encrypted,(C=t.password)==null?``:C)}catch(e){throw n.close(),e}return{summary:{companies:S.counts.companies,customers:S.counts.customers,items:S.counts.items,estimates:S.counts.estimates,payments:S.counts.payments,exportedAt:S.exportedAt},meta:S,close:()=>n.close(),restore:async(e={})=>{var t,r,a,o,s;await L(`restore a backup`);let c=Math.max(50,(t=e.chunkSize)==null?F:t),l=(r=S.companies.find(e=>e.id===S.activeCompanyId))==null?S.companies[0]:r;if(!l||typeof l.id!=`string`)throw Error(`This backup has an invalid active company record.`);let u=S.counts.companies+S.counts.customers+S.counts.items+S.counts.estimates*2+S.counts.payments*2+S.counts.purchases*2+S.counts.journals*2+S.counts.staff+S.counts.deletedBills+((a=S.counts.stockAdjustments)==null?0:a)+((o=S.counts.tallyMerges)==null?0:o)+((s=S.counts.tallyConfigs)==null?0:s),d=await ke(e.onProgress),f=0,m=0,h=async(t,n)=>{var r;f+=t,m++,(r=e.onProgress)==null||r.call(e,{stage:`restoring`,label:n,done:Math.min(f,Math.max(u,1)),total:Math.max(u,1)}),e.onAfterChunk&&await e.onAfterChunk(m)},_=async(e,t,r,i,a)=>{for(let o=0;o<t;o+=c){let t=await n.readChunk(e,o,c);if(t.length===0)break;let s=(a==null?void 0:a.stampTs)===void 0?t:q(t,a.stampTs);if(await Y(r,s),await h(s.length,i),a!=null&&a.deriveTxns){let e=a.deriveTxns(s);e.length&&(await Y(g.txns,e),await h(e.length,`Rebuilding ledger entries…`))}await P()}await n.dropStore(e)};try{var v,b,x,C;(v=e.onProgress)==null||v.call(e,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(u,1)}),await Oe();let t=await Ee(S.companies,l.id);if(await h(S.companies.length,`Restoring company settings…`),await P(),await _(`customers`,S.counts.customers,g.customers,`Restoring customers…`,{stampTs:t}),await _(`items`,S.counts.items,g.items,`Restoring items…`,{stampTs:t}),await _(`estimates`,S.counts.estimates,g.estimates,`Restoring estimates…`,{stampTs:t,deriveTxns:e=>{let t=[];for(let n=0;n<e.length;n++)e[n].deletedAt||t.push(ee(e[n]));return t}}),await _(`payments`,S.counts.payments,g.payments,`Restoring payments…`,{stampTs:t,deriveTxns:e=>e.map(ne)}),await _(`purchases`,S.counts.purchases,g.purchases,`Restoring purchases…`,{stampTs:t,deriveTxns:e=>e.flatMap(re)}),await _(`journals`,S.counts.journals,g.journals,`Restoring journal entries…`,{stampTs:t,deriveTxns:e=>e.flatMap(ae)}),await _(`staff`,S.counts.staff,g.staff,`Restoring staff profiles…`,{stampTs:t}),await _(`deletedBills`,S.counts.deletedBills,g.deletedBills,`Restoring audit logs…`),((b=S.counts.stockAdjustments)==null?0:b)>0){var w;await _(`stockAdjustments`,(w=S.counts.stockAdjustments)==null?0:w,g.stockAdjustments,`Restoring stock adjustments…`,{stampTs:t})}if(((x=S.counts.tallyMerges)==null?0:x)>0){var T;await _(`tallyMerges`,(T=S.counts.tallyMerges)==null?0:T,g.tallyMerges,`Restoring Tally merges…`,{stampTs:t})}if(((C=S.counts.tallyConfigs)==null?0:C)>0){var D;await _(`tallyConfigs`,(D=S.counts.tallyConfigs)==null?0:D,g.tallyConfigs,`Restoring Tally setup…`,{stampTs:t})}await p({forceRestart:!0,customerChunkSize:120,txnChunkSize:200,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding customer balances…`,done:t.done,total:t.total})}}),await ie({forceRestart:!0,chunkSize:500,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding item search index…`,done:t.done,total:t.total})}}),await te()&&await E({forceRestart:!0,chunkSize:500,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:t.processed,total:t.total})}}),await y(),await i(S.companies.map(e=>e.id))}catch(t){throw await Ae(d,c,e.onProgress),t}finally{n.close()}}}}async function Me(e,t={}){var n,r;await L(`restore a backup`);let{companies:a,customers:o,items:s,estimates:c,payments:l,purchases:u=[],journals:d=[],staff:f=[],deletedBills:m=[],stockAdjustments:h=[],tallyMerges:_=[],tallyConfigs:v=[],activeCompanyId:b}=e.data;if(!Array.isArray(a)||a.length===0)throw Error(`This backup has no valid company in it.`);let x=(n=a.find(e=>e.id===b))==null?a[0]:n;if(!x||typeof x.id!=`string`)throw Error(`This backup has an invalid active company record.`);let S=Math.max(50,(r=t.chunkSize)==null?F:r),C=c.filter(e=>!e.deletedAt).length,w=a.length+o.length+s.length+c.length+l.length+u.length+d.length+f.length+m.length+h.length+_.length+v.length+C+l.length+u.length+d.length,T=await ke(t.onProgress),D=0,O=0,k=async(e,n)=>{var r;D+=e,O++,(r=t.onProgress)==null||r.call(t,{stage:`restoring`,label:n,done:Math.min(D,Math.max(w,1)),total:Math.max(w,1)}),t.onAfterChunk&&await t.onAfterChunk(O)};try{var A;(A=t.onProgress)==null||A.call(t,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(w,1)}),await Oe();let e=await Ee(a,x.id);await k(a.length,`Restoring company settings…`),await P(),await Z(g.customers,q(o,e),S,e=>k(e,`Restoring customers…`)),await Z(g.items,q(s,e),S,e=>k(e,`Restoring items…`)),await Z(g.estimates,q(c,e),S,e=>k(e,`Restoring estimates…`)),await Z(g.payments,q(l,e),S,e=>k(e,`Restoring payments…`)),u.length&&await Z(g.purchases,q(u,e),S,e=>k(e,`Restoring purchases…`)),d.length&&await Z(g.journals,q(d,e),S,e=>k(e,`Restoring journal entries…`)),f.length&&await Z(g.staff,q(f,e),S,e=>k(e,`Restoring staff profiles…`)),m.length&&await Z(g.deletedBills,m,S,e=>k(e,`Restoring audit logs…`)),h.length&&await Z(g.stockAdjustments,q(h,e),S,e=>k(e,`Restoring stock adjustments…`)),_.length&&await Z(g.tallyMerges,q(_,e),S,e=>k(e,`Restoring Tally merges…`)),v.length&&await Z(g.tallyConfigs,q(v,e),S,e=>k(e,`Restoring Tally setup…`));for(let e=0;e<c.length;e+=S){let t=c.slice(e,e+S),n=[];for(let e=0;e<t.length;e++)t[e].deletedAt||n.push(ee(t[e]));n.length&&(await g.transaction(`rw`,[g.txns],async()=>{await g.txns.bulkPut(n)}),await k(n.length,`Rebuilding ledger entries…`)),await P()}for(let e=0;e<l.length;e+=S){let t=l.slice(e,e+S).map(ne);t.length&&(await g.transaction(`rw`,[g.txns],async()=>{await g.txns.bulkPut(t)}),await k(t.length,`Rebuilding payment entries…`)),await P()}for(let e=0;e<u.length;e+=S){let t=u.slice(e,e+S).flatMap(re);t.length&&(await g.transaction(`rw`,[g.txns],async()=>{await g.txns.bulkPut(t)}),await k(t.length,`Rebuilding purchase entries…`)),await P()}for(let e=0;e<d.length;e+=S){let t=d.slice(e,e+S).flatMap(ae);t.length&&(await g.transaction(`rw`,[g.txns],async()=>{await g.txns.bulkPut(t)}),await k(t.length,`Rebuilding journal entries…`)),await P()}await p({forceRestart:!0,customerChunkSize:150,txnChunkSize:200,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding customer balances…`,done:e.done,total:e.total})}}),await ie({forceRestart:!0,chunkSize:500,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding item search index…`,done:e.done,total:e.total})}}),(s.some(e=>{var t;return((t=e.openingQty)==null?0:t)>0})||await te())&&await E({forceRestart:!0,chunkSize:500,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:e.processed,total:e.total})}}),await y(),await i(a.map(e=>e.id))}catch(e){throw await Ae(T,S,t.onProgress),e}}var Q={A6:{x:0,y:-73},A5:{x:0,y:0}};function $(e,t){return typeof e==`number`&&Number.isFinite(e)?Math.max(0,Math.min(25,e)):t}var Ne={A6:7.6,A5:9.6},Pe={A6:{min:5.5,max:12},A5:{min:7,max:14}};function Fe(e,t){let n=Ne[e];if(typeof t!=`number`||!Number.isFinite(t))return n;let{min:r,max:i}=Pe[e];return Math.round(Math.max(r,Math.min(i,t))*10)/10}var Ie={printSize:`A6`,estPrefix:`EST-`,startNo:1,nextNo:1,currency:`₹`,countryCode:`91`,docLanguage:`en`,printOffsets:{A6:{...Q.A6},A5:{...Q.A5}},printFontSizes:{...Ne},printMarginY:3,printMarginX:6,printMarginLeft:6,printMarginRight:6,printMarginTop:3,printMarginBottom:3,drawCutBorder:!0,autoRoundOff:!0};function Le(e,t){var n,r,i;let a=Q[t],o=e==null||(n=e.printOffsets)==null?void 0:n[t],s=typeof(o==null?void 0:o.x)==`number`&&Number.isFinite(o.x)?o.x:a.x,c=typeof(o==null?void 0:o.y)==`number`&&Number.isFinite(o.y)?o.y:a.y,l=$(e==null?void 0:e.printMarginY,3),u=$(e==null?void 0:e.printMarginX,6),d=$(e==null?void 0:e.printMarginLeft,u),f=$(e==null?void 0:e.printMarginRight,u),p=$(e==null?void 0:e.printMarginTop,l);return{xOffset:s,yOffset:c,marginLeft:d,marginRight:f,marginTop:p,marginBottom:$(e==null?void 0:e.printMarginBottom,l),marginY:p,marginX:d,drawCutBorder:(r=e==null?void 0:e.drawCutBorder)==null||r,fontSizePt:Fe(t,e==null||(i=e.printFontSizes)==null?void 0:i[t])}}async function Re(e,t){if(await g.companies.count()>0){var n;if(((n=(await _()).activation)==null?void 0:n.sessionRole)===`staff`)throw Error(`Staff members cannot create a new company. Ask the shop Owner to add companies.`);let e=await x(A),t=e?await g.companies.get(e):(await g.companies.toArray())[0];if(t!=null&&t.settings.activeStaffId){let e=await g.staff.get(t.settings.activeStaffId);if(e&&e.active&&e.companyId===t.id)throw Error(`Staff members cannot create a new company. Switch to Owner mode first.`)}}let r=Date.now(),i={...Ie,...t},a={id:oe(),name:e.name.trim(),address:e.address.trim(),mobile:e.mobile.trim(),logo:e.logo||void 0,settings:{...i,nextNo:Math.max(i.nextNo,i.startNo)},createdAt:r,updatedAt:r};return await g.transaction(`rw`,g.companies,g.meta,async()=>{await g.companies.add(a),await D(A,a.id)}),k(),await o({records:[{entityType:`company`,entityId:a.id,data:a,updatedAt:a.updatedAt}]}),a}async function ze(e,t){let n=Date.now();await g.companies.update(e,{name:t.name.trim(),address:t.address.trim(),mobile:t.mobile.trim(),logo:t.logo||void 0,updatedAt:n});let r=await g.companies.get(e);r&&await o({records:[{entityType:`company`,entityId:r.id,data:r,updatedAt:r.updatedAt}]})}async function Be(e){var t;let n=await g.estimates.where(`[companyId+number]`).between([e,-1/0],[e,1/0]).last();return(t=n==null?void 0:n.number)==null?0:t}async function Ve(e,t){let n=await g.transaction(`rw`,g.companies,g.estimates,async()=>{let n=await g.companies.get(e);if(!n)return;let r={...n.settings,...t,printOffsets:t.printOffsets?{...n.settings.printOffsets,...t.printOffsets}:n.settings.printOffsets,printFontSizes:t.printFontSizes?{...n.settings.printFontSizes,...t.printFontSizes}:n.settings.printFontSizes};if(t.startNo!==void 0&&t.nextNo===void 0){let n=Math.max(1,Math.floor(t.startNo)||1);r.startNo=n,r.nextNo=Math.max(n,await Be(e)+1)}let i={...n,settings:r,updatedAt:Date.now()};return await g.companies.put(i),i}),r=Object.keys(t).some(e=>e!==`activeStaffId`&&e!==`ownerPin`);n&&r&&await o({records:[{entityType:`company`,entityId:n.id,data:n,updatedAt:n.updatedAt}]})}async function He(e){await D(A,e)}async function Ue(e){var n;await L(`delete a company`);let[r,i]=await Promise.all([g.companies.get(e),_().then(t)]);i.isActivated&&await f();let a=Math.max(Date.now(),((n=r==null?void 0:r.updatedAt)==null?0:n)+1);await g.transaction(`rw`,h,async()=>{await se(e,a),i.isActivated&&await m([],[{entityType:`company`,entityId:e,deleted:!0,updatedAt:a}])}),i.isActivated&&s()}export{Re as a,He as c,L as d,ge as f,je as g,be as h,Fe as i,ze as l,he as m,Q as n,Ue as o,xe as p,Pe as r,Le as s,Ne as t,Ve as u};