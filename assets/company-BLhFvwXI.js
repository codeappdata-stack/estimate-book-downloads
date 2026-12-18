import{$n as e,Br as t,Cr as n,Et as r,Fr as i,Gr as a,Kr as o,La as s,Ln as c,Lr as l,Lt as u,Mn as d,Nr as f,Pr as p,Pt as m,Qn as h,Rr as g,Sr as _,St as v,Tr as y,Ur as b,Wn as x,Wt as S,Xn as C,Yn as w,Zn as T,er as ee,fn as E,ha as D,ii as O,jr as k,mn as A,ni as j,nr as te,qt as ne,sr as M,tr as re,vn as ie,wr as ae,wt as N,yn as oe}from"./TopBar-BwLfmeEd.js";import{t as P}from"./defineProperty-BbfpZ9Tg.js";var se=`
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
`;function ce(){return typeof Worker==`function`&&typeof Blob==`function`&&typeof URL<`u`&&typeof URL.createObjectURL==`function`}function le(){if(!ce())return null;try{return new ue}catch(e){return null}}var ue=class{constructor(){P(this,`worker`,void 0),P(this,`url`,void 0),P(this,`seq`,0),P(this,`pending`,new Map),P(this,`closed`,!1);let e=new Blob([se],{type:`text/javascript`});this.url=URL.createObjectURL(e);try{this.worker=new Worker(this.url)}catch(e){try{URL.revokeObjectURL(this.url)}catch(e){}throw e}this.worker.onmessage=e=>{let t=e.data;if(!t||typeof t.id!=`number`)return;let n=this.pending.get(t.id);n&&(this.pending.delete(t.id),t.op===`error`?n.reject(Error(t.message||`Backup worker failed`)):n.resolve(t))},this.worker.onerror=e=>{let t=Error(e.message||`Backup worker error`);for(let[,e]of this.pending)e.reject(t);this.pending.clear()}}call(e,t){if(this.closed)return Promise.reject(Error(`Backup worker closed`));let n=++this.seq;return new Promise((r,i)=>{this.pending.set(n,{resolve:r,reject:i}),this.worker.postMessage({...e,id:n},t==null?[]:t)})}async open(e,t,n=``){let r=e.slice();return(await this.call({op:`open`,encrypted:t,password:n,buffer:r.buffer},[r.buffer])).meta}async readChunk(e,t,n){return(await this.call({op:`next`,store:e,offset:t,limit:n})).rows}async dropStore(e){await this.call({op:`dropStore`,store:e})}async encryptInit(e){await this.call({op:`encryptInit`,meta:e})}async encryptChunk(e,t){t.length!==0&&await this.call({op:`encryptChunk`,store:e,rows:t})}async encryptFinish(e,t){let n=await this.call({op:`encryptFinish`,password:e,iterations:t});return new Uint8Array(n.buffer)}close(){if(!this.closed){this.closed=!0;try{this.worker.postMessage({op:`close`})}catch(e){}this.worker.terminate(),URL.revokeObjectURL(this.url)}}},F=()=>new Promise(e=>setTimeout(e,4)),I=300,L=400;async function de(){var e;let n=ne(await S()),r=await t(i),a=await l.companies.toArray(),o=(e=r?a.find(e=>e.id===r):void 0)==null?a[0]:e,s=o!=null&&o.settings.activeStaffId?await l.staff.get(o.settings.activeStaffId):void 0;return{lic:n,activeOp:s,isLocalStaff:!!(s&&s.active&&s.companyId===(o==null?void 0:o.id)),isPortalStaff:n.sessionRole===`staff`}}async function R(e){let{isLocalStaff:t,isPortalStaff:n}=await de();if(t||n)throw Error(`Only the shop Owner can ${e}.`)}async function z(){let{lic:e,activeOp:t,isLocalStaff:n,isPortalStaff:r}=await de();if((n||r)&&!(r?e.staffCanTakeBackup&&(!n||t!=null&&t.canTakeBackup):t!=null&&t.canTakeBackup))throw Error(`Staff members cannot take backup without Owner permission.`)}var B=`estimate-book`,V=2;async function H(e){let t=[],n=``;for(;;){let r=n?await e.where(`id`).above(n).limit(L).toArray():await e.orderBy(`id`).limit(L).toArray();if(r.length===0)break;n=r[r.length-1].id;for(let e=0;e<r.length;e++)t.push(r[e]);if(r.length<L)break;await F()}return t}async function fe(){var e;await z();let[t,n,r,a,o]=await Promise.all([l.companies.toArray(),l.meta.get(i),l.staff.toArray(),l.deletedBills.toArray(),l.stockAdjustments.toArray()]),s=await H(l.customers),c=await H(l.items),u=await H(l.estimates),d=await H(l.payments),f=await H(l.purchases),p=await H(l.journals);return{app:B,version:V,exportedAt:new Date().toISOString(),data:{companies:t,customers:s,items:c.map(e=>j(e)),estimates:u,payments:d,purchases:f,journals:p,staff:r,deletedBills:a,stockAdjustments:o,activeCompanyId:(e=n==null?void 0:n.value)==null?null:e}}}async function pe(){var e;await z();let[t,n,r,a,o]=await Promise.all([l.companies.toArray(),l.meta.get(i),l.staff.toArray(),l.deletedBills.toArray(),l.stockAdjustments.toArray()]),s=[`{"app":${JSON.stringify(B)},"version":${V},"exportedAt":${JSON.stringify(new Date().toISOString())},"data":{"companies":${JSON.stringify(t)}`],c=async(e,t,n)=>{s.push(`,"${e}":[`);let r=``,i=!0;for(;;){let e=r?await t.where(`id`).above(r).limit(L).toArray():await t.orderBy(`id`).limit(L).toArray();if(e.length===0)break;r=e[e.length-1].id;let a=e.map(e=>JSON.stringify(n?n(e):e)).join(`,`);if(s.push(i?a:`,${a}`),i=!1,e.length<L)break;await F()}s.push(`]`)};return await c(`customers`,l.customers),await c(`items`,l.items,e=>j(e)),await c(`estimates`,l.estimates),await c(`payments`,l.payments),await c(`purchases`,l.purchases),await c(`journals`,l.journals),s.push(`,"staff":${JSON.stringify(r)},"deletedBills":${JSON.stringify(a)},"stockAdjustments":${JSON.stringify(o)},"activeCompanyId":${JSON.stringify((e=n==null?void 0:n.value)==null?null:e)}}}`),new Blob(s,{type:`application/json`})}function me(){return`estimate-book-backup-${D()}.ebb`}var U=new Uint8Array([69,66,75,69,78,67,48,49]),W=41,G=25e4;function K(){var e;let t=typeof globalThis<`u`?(e=globalThis.crypto)==null?void 0:e.subtle:void 0;if(!t)throw Error(`Encrypted backup requires a secure browser context (HTTPS, localhost, or Android app).`);return t}async function he(e){if(typeof CompressionStream!=`function`)return{bytes:e,compressed:!1};try{let t=new Blob([e]).stream().pipeThrough(new CompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return{bytes:new Uint8Array(n),compressed:!0}}catch(t){return{bytes:e,compressed:!1}}}async function ge(e){if(typeof DecompressionStream!=`function`)throw Error(`This device does not support gzip decompression needed for this backup file.`);let t=new Blob([e]).stream().pipeThrough(new DecompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return new Uint8Array(n)}async function _e(e,t,n,r){let i=K(),a=await i.importKey(`raw`,new TextEncoder().encode(e),`PBKDF2`,!1,[`deriveKey`]);return i.deriveKey({name:`PBKDF2`,salt:t,iterations:n,hash:`SHA-256`},a,{name:`AES-GCM`,length:256},!1,[r])}function ve(e){if(e.length<57)return!1;for(let t=0;t<U.length;t++)if(e[t]!==U[t])return!1;return!0}async function ye(e){await z();let t=e;if(t.length<6)throw Error(`Use a backup password of at least 6 characters.`);K();let n=le();if(n)try{var r;let[e,a]=await Promise.all([l.companies.toArray(),l.meta.get(i)]);await n.encryptInit({app:B,version:V,exportedAt:new Date().toISOString(),companies:e,activeCompanyId:(r=a==null?void 0:a.value)==null?null:r});let o=async(e,t,r)=>{let i=``;for(;;){let a=i?await t.where(`id`).above(i).limit(L).toArray():await t.orderBy(`id`).limit(L).toArray();if(a.length===0)break;i=a[a.length-1].id;let o=r?a.map(r):a;if(await n.encryptChunk(e,o),a.length<L)break;await F()}};await o(`customers`,l.customers),await o(`items`,l.items,e=>j(e)),await o(`estimates`,l.estimates),await o(`payments`,l.payments),await o(`purchases`,l.purchases),await o(`journals`,l.journals),await o(`staff`,l.staff),await o(`deletedBills`,l.deletedBills),await o(`stockAdjustments`,l.stockAdjustments);let s=await n.encryptFinish(t,G);return new Blob([s],{type:`application/octet-stream`})}finally{n.close()}let a=K(),o=await fe(),{bytes:s,compressed:c}=await he(new TextEncoder().encode(JSON.stringify(o))),u=new Uint8Array(16),d=new Uint8Array(12);crypto.getRandomValues(u),crypto.getRandomValues(d);let f=new Uint8Array(W);f.set(U,0),f[8]=+!!c,new DataView(f.buffer).setUint32(9,G,!1),f.set(u,13),f.set(d,29);let p=await _e(t,u,G,`encrypt`),m=await a.encrypt({name:`AES-GCM`,iv:d,additionalData:f},p,s),h=new Uint8Array(W+m.byteLength);return h.set(f,0),h.set(new Uint8Array(m),W),new Blob([h],{type:`application/octet-stream`})}async function be(e,t){if(!ve(e))throw Error(`This file is not an encrypted Estimate Book backup (.ebb).`);if(!t)throw Error(`Enter the backup password to unlock this file.`);let n=K(),r=e.slice(0,W),i=r[8],a=new DataView(r.buffer,r.byteOffset,r.byteLength).getUint32(9,!1);if(a<1e4||a>5e6||i!==0&&i!==1)throw Error(`Backup header is invalid or corrupted.`);let o=e.slice(13,29),s=e.slice(29,41),c=e.slice(W),l=await _e(t,o,a,`decrypt`),u;try{u=await n.decrypt({name:`AES-GCM`,iv:s,additionalData:r},l,c)}catch(e){throw Error(`Incorrect backup password or corrupted backup file.`)}let d=i===1?await ge(new Uint8Array(u)):new Uint8Array(u);return Se(new TextDecoder().decode(d))}var q=e=>!!e&&typeof e==`object`&&!Array.isArray(e),xe=e=>q(e)&&typeof e.id==`string`&&e.id.length>0;function Se(e){let t;try{t=JSON.parse(e)}catch(e){throw Error(`This file is not a valid backup (it is not JSON).`)}if(!q(t)||t.app!==B||!q(t.data))throw Error(`This file is not an Estimate Book backup.`);if(typeof t.version!=`number`||t.version>V)throw Error(`This backup was made by a newer version of the app. Please update the app first.`);let n=t.data,r=e=>Array.isArray(n[e])?n[e].filter(xe):[],i=r(`companies`).filter(e=>q(e.settings)&&typeof e.name==`string`);if(i.length===0)throw Error(`This backup has no company in it.`);return{app:B,version:t.version,exportedAt:typeof t.exportedAt==`string`?t.exportedAt:``,data:{companies:i,customers:r(`customers`),items:r(`items`).map(e=>j(e)),estimates:r(`estimates`).filter(e=>Array.isArray(e.lines)),payments:r(`payments`),purchases:r(`purchases`).filter(e=>Array.isArray(e.lines)),journals:r(`journals`).filter(e=>Array.isArray(e.lines)),staff:r(`staff`),deletedBills:r(`deletedBills`),stockAdjustments:r(`stockAdjustments`),activeCompanyId:typeof n.activeCompanyId==`string`?n.activeCompanyId:null}}}function Ce(e){return{companies:e.data.companies.length,customers:e.data.customers.length,items:e.data.items.length,estimates:e.data.estimates.length,payments:e.data.payments.length,exportedAt:e.exportedAt}}function J(e,t){return e.map(e=>({...e,updatedAt:Math.max(t,Number(e.updatedAt)||0)}))}async function we(e,t){let n=Date.now();return await l.transaction(`rw`,[l.companies,l.syncOutbox,l.meta],async()=>{b(s.currentTransaction),await l.syncOutbox.clear(),await p(0);let r=e.map(e=>e.id),a=await h(r),o=e.reduce((e,t)=>Math.max(e,Number(t.updatedAt)||0),0);n=Math.max(Date.now(),o+1,a+1);let c=e.map(e=>({...e,updatedAt:Math.max(n,Number(e.updatedAt)||0)}));await l.companies.clear(),await l.companies.bulkPut(c),await l.meta.put({key:i,value:t}),await l.meta.delete(T),await l.meta.put({key:w,value:{companyIds:r,restoredAt:n}})}),n}async function Y(e){let t=[],n=``,r=0;for(;;){let i=n?await e.where(`id`).above(n).limit(I).toArray():await e.orderBy(`id`).limit(I).toArray();if(i.length===0)break;n=i[i.length-1].id,r+=i.length;let a=new TextEncoder().encode(JSON.stringify(i));if(t.push(await he(a)),i.length<I)break;await F()}return{slices:t,count:r}}async function X(e,t){if(t.length!==0)try{await l.transaction(`rw`,[e],async()=>{await e.bulkAdd(t)})}catch(n){if(n&&typeof n==`object`&&/Constraint|BulkError/i.test(String(n.name||``)))await l.transaction(`rw`,[e],async()=>{await e.bulkPut(t)});else throw n}}async function Z(e,t,n){if(e.count!==0)for(let r=0;r<e.slices.length;r++){let i=e.slices[r],a=i.compressed?await ge(i.bytes):i.bytes,o=JSON.parse(new TextDecoder().decode(a));o.length&&(await X(t,o),n==null||n(o.length)),await F()}}async function Q(e,t,n,r){for(let i=0;i<t.length;i+=n){let a=t.slice(i,i+n);await X(e,a),await(r==null?void 0:r(a.length)),await F()}}async function Te(e){let t=l.backendDB();t?(await new Promise((n,r)=>{let i=t.transaction(e.name,`readwrite`),a=i.objectStore(e.name).clear();a.onerror=()=>r(a.error),i.oncomplete=()=>n(),i.onerror=()=>r(i.error),i.onabort=()=>r(i.error||Error(`Clear aborted for ${e.name}`))}),e.name===`customers`&&g.customers++,e.name===`items`&&g.items++):await l.transaction(`rw`,[e],async()=>{await e.clear()})}async function Ee(){let e=[l.customers,l.items,l.estimates,l.payments,l.purchases,l.journals,l.staff,l.deletedBills,l.stockAdjustments,l.txns,l.drafts,l.customerBalances,l.companyStats,l.monthStats,l.itemStocks];for(let t of e)await Te(t),await F();await l.meta.delete(te),await l.meta.delete(v),await l.meta.delete(d),await l.meta.delete(m),await f(),r()}async function De(t){var n;t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:0,total:7});let[r,a,o,s,c,u,d,f,p,m]=await Promise.all([l.companies.toArray(),l.meta.get(i),l.staff.toArray(),l.deletedBills.toArray(),l.stockAdjustments.toArray(),l.drafts.toArray(),l.syncOutbox.toArray(),l.transaction(`r`,[l.meta],()=>e()),l.meta.get(T),l.meta.get(w)]);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:1,total:7});let h=await Y(l.customers);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:2,total:7});let g=await Y(l.items);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:3,total:7});let _=await Y(l.estimates);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:4,total:7});let v=await Y(l.payments);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:5,total:7});let y=await Y(l.purchases);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:6,total:7});let b=await Y(l.journals),x=await Y(l.txns);return t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:7,total:7}),{companies:r,activeCompanyId:typeof(a==null?void 0:a.value)==`string`?a.value:null,staff:o,deletedBills:s,stockAdjustments:c,drafts:u,syncOutbox:d,deletedCompanies:f,syncSeededScope:typeof(p==null?void 0:p.value)==`string`?p.value:null,pendingRestore:(n=m==null?void 0:m.value)==null?null:n,customers:h,items:g,estimates:_,payments:v,purchases:y,journals:b,txns:x}}async function Oe(e,t,n){n==null||n({stage:`rollback`,label:`Restore failed — rolling back to previous data…`,done:0,total:100}),await Ee(),await l.transaction(`rw`,[l.companies,l.syncOutbox,l.meta],async()=>{b(s.currentTransaction),await l.companies.clear(),e.companies.length&&await l.companies.bulkPut(e.companies),await l.syncOutbox.clear(),e.syncOutbox.length&&await l.syncOutbox.bulkPut(e.syncOutbox),await p(e.syncOutbox.length),await re(e.deletedCompanies),e.syncSeededScope===null?await l.meta.delete(T):await l.meta.put({key:T,value:e.syncSeededScope}),e.pendingRestore?await l.meta.put({key:w,value:e.pendingRestore}):await l.meta.delete(w),e.activeCompanyId?await l.meta.put({key:i,value:e.activeCompanyId}):await l.meta.delete(i)}),await F(),await Q(l.staff,e.staff,t),await Q(l.deletedBills,e.deletedBills,t),await Q(l.stockAdjustments,e.stockAdjustments,t),await Q(l.drafts,e.drafts,t),await Z(e.customers,l.customers),await Z(e.items,l.items),await Z(e.estimates,l.estimates),await Z(e.payments,l.payments),await Z(e.purchases,l.purchases),await Z(e.journals,l.journals),await Z(e.txns,l.txns),e.companies.length>0&&(await M({forceRestart:!0,customerChunkSize:120,txnChunkSize:200}),await N({forceRestart:!0,chunkSize:400}),await x()&&await c({forceRestart:!0,chunkSize:400})),await k(),await u(e.companies.map(e=>e.id)),n==null||n({stage:`rollback`,label:`Previous data restored cleanly.`,done:100,total:100})}async function ke(e,t){let r=le();if(!r){var i,a,o,s,d,f,p,m,h,g,v;let n=t.encrypted?await be(e,(i=t.password)==null?``:i):Se(new TextDecoder().decode(e));return{summary:Ce(n),meta:{app:n.app,version:n.version,exportedAt:n.exportedAt,companies:n.data.companies,activeCompanyId:n.data.activeCompanyId,counts:{companies:n.data.companies.length,customers:n.data.customers.length,items:n.data.items.length,estimates:n.data.estimates.length,payments:n.data.payments.length,purchases:(a=(o=n.data.purchases)==null?void 0:o.length)==null?0:a,journals:(s=(d=n.data.journals)==null?void 0:d.length)==null?0:s,staff:(f=(p=n.data.staff)==null?void 0:p.length)==null?0:f,deletedBills:(m=(h=n.data.deletedBills)==null?void 0:h.length)==null?0:m,stockAdjustments:(g=(v=n.data.stockAdjustments)==null?void 0:v.length)==null?0:g}},restore:e=>Ae(n,e),close:()=>{}}}let b;try{var S;b=await r.open(e,t.encrypted,(S=t.password)==null?``:S)}catch(e){throw r.close(),e}return{summary:{companies:b.counts.companies,customers:b.counts.customers,items:b.counts.items,estimates:b.counts.estimates,payments:b.counts.payments,exportedAt:b.exportedAt},meta:b,close:()=>r.close(),restore:async(e={})=>{var t,i,a;await R(`restore a backup`);let o=Math.max(50,(t=e.chunkSize)==null?I:t),s=(i=b.companies.find(e=>e.id===b.activeCompanyId))==null?b.companies[0]:i;if(!s||typeof s.id!=`string`)throw Error(`This backup has an invalid active company record.`);let d=b.counts.companies+b.counts.customers+b.counts.items+b.counts.estimates*2+b.counts.payments*2+b.counts.purchases*2+b.counts.journals*2+b.counts.staff+b.counts.deletedBills+((a=b.counts.stockAdjustments)==null?0:a),f=await De(e.onProgress),p=0,m=0,h=async(t,n)=>{var r;p+=t,m++,(r=e.onProgress)==null||r.call(e,{stage:`restoring`,label:n,done:Math.min(p,Math.max(d,1)),total:Math.max(d,1)}),e.onAfterChunk&&await e.onAfterChunk(m)},g=async(e,t,n,i,a)=>{for(let s=0;s<t;s+=o){let t=await r.readChunk(e,s,o);if(t.length===0)break;let c=(a==null?void 0:a.stampTs)===void 0?t:J(t,a.stampTs);if(await X(n,c),await h(c.length,i),a!=null&&a.deriveTxns){let e=a.deriveTxns(c);e.length&&(await X(l.txns,e),await h(e.length,`Rebuilding ledger entries…`))}await F()}await r.dropStore(e)};try{var v,S;(v=e.onProgress)==null||v.call(e,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(d,1)}),await Ee();let t=await we(b.companies,s.id);if(await h(b.companies.length,`Restoring company settings…`),await F(),await g(`customers`,b.counts.customers,l.customers,`Restoring customers…`,{stampTs:t}),await g(`items`,b.counts.items,l.items,`Restoring items…`,{stampTs:t}),await g(`estimates`,b.counts.estimates,l.estimates,`Restoring estimates…`,{stampTs:t,deriveTxns:e=>{let t=[];for(let n=0;n<e.length;n++)e[n].deletedAt||t.push(_(e[n]));return t}}),await g(`payments`,b.counts.payments,l.payments,`Restoring payments…`,{stampTs:t,deriveTxns:e=>e.map(n)}),await g(`purchases`,b.counts.purchases,l.purchases,`Restoring purchases…`,{stampTs:t,deriveTxns:e=>e.flatMap(y)}),await g(`journals`,b.counts.journals,l.journals,`Restoring journal entries…`,{stampTs:t,deriveTxns:e=>e.flatMap(ae)}),await g(`staff`,b.counts.staff,l.staff,`Restoring staff profiles…`,{stampTs:t}),await g(`deletedBills`,b.counts.deletedBills,l.deletedBills,`Restoring audit logs…`),((S=b.counts.stockAdjustments)==null?0:S)>0){var C;await g(`stockAdjustments`,(C=b.counts.stockAdjustments)==null?0:C,l.stockAdjustments,`Restoring stock adjustments…`,{stampTs:t})}await M({forceRestart:!0,customerChunkSize:120,txnChunkSize:200,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding customer balances…`,done:t.done,total:t.total})}}),await N({forceRestart:!0,chunkSize:500,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding item search index…`,done:t.done,total:t.total})}}),await x()&&await c({forceRestart:!0,chunkSize:500,onProgress:t=>{var n;(n=e.onProgress)==null||n.call(e,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:t.processed,total:t.total})}}),await k(),await u(b.companies.map(e=>e.id))}catch(t){throw await Oe(f,o,e.onProgress),t}finally{r.close()}}}}async function Ae(e,t={}){var r,i;await R(`restore a backup`);let{companies:a,customers:o,items:s,estimates:d,payments:f,purchases:p=[],journals:m=[],staff:h=[],deletedBills:g=[],stockAdjustments:v=[],activeCompanyId:b}=e.data;if(!Array.isArray(a)||a.length===0)throw Error(`This backup has no valid company in it.`);let S=(r=a.find(e=>e.id===b))==null?a[0]:r;if(!S||typeof S.id!=`string`)throw Error(`This backup has an invalid active company record.`);let C=Math.max(50,(i=t.chunkSize)==null?I:i),w=d.filter(e=>!e.deletedAt).length,T=a.length+o.length+s.length+d.length+f.length+p.length+m.length+h.length+g.length+v.length+w+f.length+p.length+m.length,ee=await De(t.onProgress),E=0,D=0,O=async(e,n)=>{var r;E+=e,D++,(r=t.onProgress)==null||r.call(t,{stage:`restoring`,label:n,done:Math.min(E,Math.max(T,1)),total:Math.max(T,1)}),t.onAfterChunk&&await t.onAfterChunk(D)};try{var A;(A=t.onProgress)==null||A.call(t,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(T,1)}),await Ee();let e=await we(a,S.id);await O(a.length,`Restoring company settings…`),await F(),await Q(l.customers,J(o,e),C,e=>O(e,`Restoring customers…`)),await Q(l.items,J(s,e),C,e=>O(e,`Restoring items…`)),await Q(l.estimates,J(d,e),C,e=>O(e,`Restoring estimates…`)),await Q(l.payments,J(f,e),C,e=>O(e,`Restoring payments…`)),p.length&&await Q(l.purchases,J(p,e),C,e=>O(e,`Restoring purchases…`)),m.length&&await Q(l.journals,J(m,e),C,e=>O(e,`Restoring journal entries…`)),h.length&&await Q(l.staff,J(h,e),C,e=>O(e,`Restoring staff profiles…`)),g.length&&await Q(l.deletedBills,g,C,e=>O(e,`Restoring audit logs…`)),v.length&&await Q(l.stockAdjustments,J(v,e),C,e=>O(e,`Restoring stock adjustments…`));for(let e=0;e<d.length;e+=C){let t=d.slice(e,e+C),n=[];for(let e=0;e<t.length;e++)t[e].deletedAt||n.push(_(t[e]));n.length&&(await l.transaction(`rw`,[l.txns],async()=>{await l.txns.bulkPut(n)}),await O(n.length,`Rebuilding ledger entries…`)),await F()}for(let e=0;e<f.length;e+=C){let t=f.slice(e,e+C).map(n);t.length&&(await l.transaction(`rw`,[l.txns],async()=>{await l.txns.bulkPut(t)}),await O(t.length,`Rebuilding payment entries…`)),await F()}for(let e=0;e<p.length;e+=C){let t=p.slice(e,e+C).flatMap(y);t.length&&(await l.transaction(`rw`,[l.txns],async()=>{await l.txns.bulkPut(t)}),await O(t.length,`Rebuilding purchase entries…`)),await F()}for(let e=0;e<m.length;e+=C){let t=m.slice(e,e+C).flatMap(ae);t.length&&(await l.transaction(`rw`,[l.txns],async()=>{await l.txns.bulkPut(t)}),await O(t.length,`Rebuilding journal entries…`)),await F()}await M({forceRestart:!0,customerChunkSize:150,txnChunkSize:200,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding customer balances…`,done:e.done,total:e.total})}}),await N({forceRestart:!0,chunkSize:500,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding item search index…`,done:e.done,total:e.total})}}),(s.some(e=>{var t;return((t=e.openingQty)==null?0:t)>0})||await x())&&await c({forceRestart:!0,chunkSize:500,onProgress:e=>{var n;(n=t.onProgress)==null||n.call(t,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:e.processed,total:e.total})}}),await k(),await u(a.map(e=>e.id))}catch(e){throw await Oe(ee,C,t.onProgress),e}}var $={A6:{x:0,y:-73},A5:{x:0,y:0}},je={A6:7.6,A5:9.6},Me={A6:{min:5.5,max:12},A5:{min:7,max:14}};function Ne(e,t){let n=je[e];if(typeof t!=`number`||!Number.isFinite(t))return n;let{min:r,max:i}=Me[e];return Math.round(Math.max(r,Math.min(i,t))*10)/10}var Pe={printSize:`A6`,estPrefix:`EST-`,startNo:1,nextNo:1,currency:`₹`,countryCode:`91`,docLanguage:`en`,printOffsets:{A6:{...$.A6},A5:{...$.A5}},printFontSizes:{...je},printMarginY:3,printMarginX:6,drawCutBorder:!0,autoRoundOff:!0};function Fe(e,t){var n,r,i;let a=$[t],o=e==null||(n=e.printOffsets)==null?void 0:n[t];return{xOffset:typeof(o==null?void 0:o.x)==`number`&&Number.isFinite(o.x)?o.x:a.x,yOffset:typeof(o==null?void 0:o.y)==`number`&&Number.isFinite(o.y)?o.y:a.y,marginY:typeof(e==null?void 0:e.printMarginY)==`number`&&Number.isFinite(e.printMarginY)?Math.max(0,Math.min(25,e.printMarginY)):3,marginX:typeof(e==null?void 0:e.printMarginX)==`number`&&Number.isFinite(e.printMarginX)?Math.max(0,Math.min(25,e.printMarginX)):6,drawCutBorder:(r=e==null?void 0:e.drawCutBorder)==null||r,fontSizePt:Ne(t,e==null||(i=e.printFontSizes)==null?void 0:i[t])}}async function Ie(e,n){if(await l.companies.count()>0){var r;if(((r=(await S()).activation)==null?void 0:r.sessionRole)===`staff`)throw Error(`Staff members cannot create a new company. Ask the shop Owner to add companies.`);let e=await t(i),n=e?await l.companies.get(e):(await l.companies.toArray())[0];if(n!=null&&n.settings.activeStaffId){let e=await l.staff.get(n.settings.activeStaffId);if(e&&e.active&&e.companyId===n.id)throw Error(`Staff members cannot create a new company. Switch to Owner mode first.`)}}let s=Date.now(),c={...Pe,...n},u={id:O(),name:e.name.trim(),address:e.address.trim(),mobile:e.mobile.trim(),logo:e.logo||void 0,settings:{...c,nextNo:Math.max(c.nextNo,c.startNo)},createdAt:s,updatedAt:s};return await l.transaction(`rw`,l.companies,l.meta,async()=>{await l.companies.add(u),await o(i,u.id)}),a(),await E({records:[{entityType:`company`,entityId:u.id,data:u,updatedAt:u.updatedAt}]}),u}async function Le(e,t){let n=Date.now();await l.companies.update(e,{name:t.name.trim(),address:t.address.trim(),mobile:t.mobile.trim(),logo:t.logo||void 0,updatedAt:n});let r=await l.companies.get(e);r&&await E({records:[{entityType:`company`,entityId:r.id,data:r,updatedAt:r.updatedAt}]})}async function Re(e){var t;let n=await l.estimates.where(`[companyId+number]`).between([e,-1/0],[e,1/0]).last();return(t=n==null?void 0:n.number)==null?0:t}async function ze(e,t){let n=await l.transaction(`rw`,l.companies,l.estimates,async()=>{let n=await l.companies.get(e);if(!n)return;let r={...n.settings,...t,printOffsets:t.printOffsets?{...n.settings.printOffsets,...t.printOffsets}:n.settings.printOffsets,printFontSizes:t.printFontSizes?{...n.settings.printFontSizes,...t.printFontSizes}:n.settings.printFontSizes};if(t.startNo!==void 0&&t.nextNo===void 0){let n=Math.max(1,Math.floor(t.startNo)||1);r.startNo=n,r.nextNo=Math.max(n,await Re(e)+1)}let i={...n,settings:r,updatedAt:Date.now()};return await l.companies.put(i),i}),r=Object.keys(t).some(e=>e!==`activeStaffId`&&e!==`ownerPin`);n&&r&&await E({records:[{entityType:`company`,entityId:n.id,data:n,updatedAt:n.updatedAt}]})}async function Be(e){await o(i,e)}async function Ve(e){var t;await R(`delete a company`);let[n,r]=await Promise.all([l.companies.get(e),S().then(ne)]);r.isActivated&&await A();let i=Math.max(Date.now(),((t=n==null?void 0:n.updatedAt)==null?0:t)+1);await l.transaction(`rw`,C,async()=>{await ee(e,i),r.isActivated&&await oe([],[{entityType:`company`,entityId:e,deleted:!0,updatedAt:i}])}),r.isActivated&&ie()}export{Ie as a,Be as c,R as d,me as f,ke as g,ve as h,Ne as i,Le as l,pe as m,$ as n,Ve as o,ye as p,Me as r,Fe as s,je as t,ze as u};