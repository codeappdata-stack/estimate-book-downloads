import{Ar as e,Ct as t,Dr as n,In as r,It as i,Jn as a,Kt as o,Nr as s,Nt as c,Or as l,Rr as u,Tr as d,Tt as f,Un as p,Ut as m,Xn as h,Yn as g,Yr as _,Zr as v,_n as y,_r as ee,dn as b,gr as x,jn as S,jr as C,oa as w,pn as te,tr as T,vn as E,vr as ne,xt as re,yr as ie,zr as D}from"./TopBar-kXsfbIkt.js";import{t as O}from"./defineProperty-BbfpZ9Tg.js";var k=`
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
`;function A(){return typeof Worker==`function`&&typeof Blob==`function`&&typeof URL<`u`&&typeof URL.createObjectURL==`function`}var ae=class{constructor(){O(this,`worker`,void 0),O(this,`url`,void 0),O(this,`seq`,0),O(this,`pending`,new Map),O(this,`closed`,!1);let e=new Blob([k],{type:`text/javascript`});this.url=URL.createObjectURL(e),this.worker=new Worker(this.url),this.worker.onmessage=e=>{let t=e.data;if(!t||typeof t.id!=`number`)return;let n=this.pending.get(t.id);n&&(this.pending.delete(t.id),t.op===`error`?n.reject(Error(t.message||`Backup worker failed`)):n.resolve(t))},this.worker.onerror=e=>{let t=Error(e.message||`Backup worker error`);for(let[,e]of this.pending)e.reject(t);this.pending.clear()}}call(e,t){if(this.closed)return Promise.reject(Error(`Backup worker closed`));let n=++this.seq;return new Promise((r,i)=>{this.pending.set(n,{resolve:r,reject:i}),this.worker.postMessage({...e,id:n},t==null?[]:t)})}async open(e,t,n=``){let r=e.slice();return(await this.call({op:`open`,encrypted:t,password:n,buffer:r.buffer},[r.buffer])).meta}async readChunk(e,t,n){return(await this.call({op:`next`,store:e,offset:t,limit:n})).rows}async dropStore(e){await this.call({op:`dropStore`,store:e})}async encryptInit(e){await this.call({op:`encryptInit`,meta:e})}async encryptChunk(e,t){t.length!==0&&await this.call({op:`encryptChunk`,store:e,rows:t})}async encryptFinish(e,t){let n=await this.call({op:`encryptFinish`,password:e,iterations:t});return new Uint8Array(n.buffer)}close(){if(!this.closed){this.closed=!0;try{this.worker.postMessage({op:`close`})}catch(e){}this.worker.terminate(),URL.revokeObjectURL(this.url)}}},j=()=>new Promise(e=>setTimeout(e,4)),M=300,N=400;async function oe(){var t;let n=o(await m()),r=await s(l),i=await e.companies.toArray(),a=(t=r?i.find(e=>e.id===r):void 0)==null?i[0]:t,c=a!=null&&a.settings.activeStaffId?await e.staff.get(a.settings.activeStaffId):void 0;return{lic:n,activeOp:c,isLocalStaff:!!(c&&c.active&&c.companyId===(a==null?void 0:a.id)),isPortalStaff:n.sessionRole===`staff`}}async function P(e){let{isLocalStaff:t,isPortalStaff:n}=await oe();if(t||n)throw Error(`Only the shop Owner can ${e}.`)}async function F(){let{lic:e,activeOp:t,isLocalStaff:n,isPortalStaff:r}=await oe();if((n||r)&&!(r?e.staffCanTakeBackup&&(!n||t!=null&&t.canTakeBackup):t!=null&&t.canTakeBackup))throw Error(`Staff members cannot take backup without Owner permission.`)}var I=`estimate-book`,L=2;async function R(e){let t=[],n=``;for(;;){let r=n?await e.where(`id`).above(n).limit(N).toArray():await e.orderBy(`id`).limit(N).toArray();if(r.length===0)break;n=r[r.length-1].id;for(let e=0;e<r.length;e++)t.push(r[e]);if(r.length<N)break;await j()}return t}async function se(){var t;await F();let[n,r,i,a,o]=await Promise.all([e.companies.toArray(),e.meta.get(l),e.staff.toArray(),e.deletedBills.toArray(),e.stockAdjustments.toArray()]),s=await R(e.customers),c=await R(e.items),u=await R(e.estimates),d=await R(e.payments),f=await R(e.purchases),p=await R(e.journals);return{app:I,version:L,exportedAt:new Date().toISOString(),data:{companies:n,customers:s,items:c.map(e=>_(e)),estimates:u,payments:d,purchases:f,journals:p,staff:i,deletedBills:a,stockAdjustments:o,activeCompanyId:(t=r==null?void 0:r.value)==null?null:t}}}async function ce(){var t;await F();let[n,r,i,a,o]=await Promise.all([e.companies.toArray(),e.meta.get(l),e.staff.toArray(),e.deletedBills.toArray(),e.stockAdjustments.toArray()]),s=[`{"app":${JSON.stringify(I)},"version":${L},"exportedAt":${JSON.stringify(new Date().toISOString())},"data":{"companies":${JSON.stringify(n)}`],c=async(e,t,n)=>{s.push(`,"${e}":[`);let r=``,i=!0;for(;;){let e=r?await t.where(`id`).above(r).limit(N).toArray():await t.orderBy(`id`).limit(N).toArray();if(e.length===0)break;r=e[e.length-1].id;let a=e.map(e=>JSON.stringify(n?n(e):e)).join(`,`);if(s.push(i?a:`,${a}`),i=!1,e.length<N)break;await j()}s.push(`]`)};return await c(`customers`,e.customers),await c(`items`,e.items,e=>_(e)),await c(`estimates`,e.estimates),await c(`payments`,e.payments),await c(`purchases`,e.purchases),await c(`journals`,e.journals),s.push(`,"staff":${JSON.stringify(i)},"deletedBills":${JSON.stringify(a)},"stockAdjustments":${JSON.stringify(o)},"activeCompanyId":${JSON.stringify((t=r==null?void 0:r.value)==null?null:t)}}}`),new Blob(s,{type:`application/json`})}function le(){return`estimate-book-backup-${w()}.ebb`}var z=new Uint8Array([69,66,75,69,78,67,48,49]),B=41,V=25e4;function H(){var e;let t=typeof globalThis<`u`?(e=globalThis.crypto)==null?void 0:e.subtle:void 0;if(!t)throw Error(`Encrypted backup requires a secure browser context (HTTPS, localhost, or Android app).`);return t}async function U(e){if(typeof CompressionStream!=`function`)return{bytes:e,compressed:!1};try{let t=new Blob([e]).stream().pipeThrough(new CompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return{bytes:new Uint8Array(n),compressed:!0}}catch(t){return{bytes:e,compressed:!1}}}async function W(e){if(typeof DecompressionStream!=`function`)throw Error(`This device does not support gzip decompression needed for this backup file.`);let t=new Blob([e]).stream().pipeThrough(new DecompressionStream(`gzip`)),n=await new Response(t).arrayBuffer();return new Uint8Array(n)}async function ue(e,t,n,r){let i=H(),a=await i.importKey(`raw`,new TextEncoder().encode(e),`PBKDF2`,!1,[`deriveKey`]);return i.deriveKey({name:`PBKDF2`,salt:t,iterations:n,hash:`SHA-256`},a,{name:`AES-GCM`,length:256},!1,[r])}function de(e){if(e.length<57)return!1;for(let t=0;t<z.length;t++)if(e[t]!==z[t])return!1;return!0}async function fe(t){await F();let n=t;if(n.length<6)throw Error(`Use a backup password of at least 6 characters.`);if(H(),A()){let t=new ae;try{var r;let[i,a]=await Promise.all([e.companies.toArray(),e.meta.get(l)]);await t.encryptInit({app:I,version:L,exportedAt:new Date().toISOString(),companies:i,activeCompanyId:(r=a==null?void 0:a.value)==null?null:r});let o=async(e,n,r)=>{let i=``;for(;;){let a=i?await n.where(`id`).above(i).limit(N).toArray():await n.orderBy(`id`).limit(N).toArray();if(a.length===0)break;i=a[a.length-1].id;let o=r?a.map(r):a;if(await t.encryptChunk(e,o),a.length<N)break;await j()}};await o(`customers`,e.customers),await o(`items`,e.items,e=>_(e)),await o(`estimates`,e.estimates),await o(`payments`,e.payments),await o(`purchases`,e.purchases),await o(`journals`,e.journals),await o(`staff`,e.staff),await o(`deletedBills`,e.deletedBills),await o(`stockAdjustments`,e.stockAdjustments);let s=await t.encryptFinish(n,V);return new Blob([s],{type:`application/octet-stream`})}finally{t.close()}}let i=H(),a=await se(),{bytes:o,compressed:s}=await U(new TextEncoder().encode(JSON.stringify(a))),c=new Uint8Array(16),u=new Uint8Array(12);crypto.getRandomValues(c),crypto.getRandomValues(u);let d=new Uint8Array(B);d.set(z,0),d[8]=+!!s,new DataView(d.buffer).setUint32(9,V,!1),d.set(c,13),d.set(u,29);let f=await ue(n,c,V,`encrypt`),p=await i.encrypt({name:`AES-GCM`,iv:u,additionalData:d},f,o),m=new Uint8Array(B+p.byteLength);return m.set(d,0),m.set(new Uint8Array(p),B),new Blob([m],{type:`application/octet-stream`})}async function pe(e,t){if(!de(e))throw Error(`This file is not an encrypted Estimate Book backup (.ebb).`);if(!t)throw Error(`Enter the backup password to unlock this file.`);let n=H(),r=e.slice(0,B),i=r[8],a=new DataView(r.buffer,r.byteOffset,r.byteLength).getUint32(9,!1);if(a<1e4||a>5e6||i!==0&&i!==1)throw Error(`Backup header is invalid or corrupted.`);let o=e.slice(13,29),s=e.slice(29,41),c=e.slice(B),l=await ue(t,o,a,`decrypt`),u;try{u=await n.decrypt({name:`AES-GCM`,iv:s,additionalData:r},l,c)}catch(e){throw Error(`Incorrect backup password or corrupted backup file.`)}let d=i===1?await W(new Uint8Array(u)):new Uint8Array(u);return he(new TextDecoder().decode(d))}var G=e=>!!e&&typeof e==`object`&&!Array.isArray(e),me=e=>G(e)&&typeof e.id==`string`&&e.id.length>0;function he(e){let t;try{t=JSON.parse(e)}catch(e){throw Error(`This file is not a valid backup (it is not JSON).`)}if(!G(t)||t.app!==I||!G(t.data))throw Error(`This file is not an Estimate Book backup.`);if(typeof t.version!=`number`||t.version>L)throw Error(`This backup was made by a newer version of the app. Please update the app first.`);let n=t.data,r=e=>Array.isArray(n[e])?n[e].filter(me):[],i=r(`companies`).filter(e=>G(e.settings)&&typeof e.name==`string`);if(i.length===0)throw Error(`This backup has no company in it.`);return{app:I,version:t.version,exportedAt:typeof t.exportedAt==`string`?t.exportedAt:``,data:{companies:i,customers:r(`customers`),items:r(`items`).map(e=>_(e)),estimates:r(`estimates`).filter(e=>Array.isArray(e.lines)),payments:r(`payments`),purchases:r(`purchases`).filter(e=>Array.isArray(e.lines)),journals:r(`journals`).filter(e=>Array.isArray(e.lines)),staff:r(`staff`),deletedBills:r(`deletedBills`),stockAdjustments:r(`stockAdjustments`),activeCompanyId:typeof n.activeCompanyId==`string`?n.activeCompanyId:null}}}function ge(e){return{companies:e.data.companies.length,customers:e.data.customers.length,items:e.data.items.length,estimates:e.data.estimates.length,payments:e.data.payments.length,exportedAt:e.exportedAt}}async function K(e){let t=[],n=``,r=0;for(;;){let i=n?await e.where(`id`).above(n).limit(M).toArray():await e.orderBy(`id`).limit(M).toArray();if(i.length===0)break;n=i[i.length-1].id,r+=i.length;let a=new TextEncoder().encode(JSON.stringify(i));if(t.push(await U(a)),i.length<M)break;await j()}return{slices:t,count:r}}async function q(t,n){if(n.length!==0)try{await e.transaction(`rw`,[t],async()=>{await t.bulkAdd(n)})}catch(r){if(r&&typeof r==`object`&&/Constraint|BulkError/i.test(String(r.name||``)))await e.transaction(`rw`,[t],async()=>{await t.bulkPut(n)});else throw r}}async function J(e,t,n){if(e.count!==0)for(let r=0;r<e.slices.length;r++){let i=e.slices[r],a=i.compressed?await W(i.bytes):i.bytes,o=JSON.parse(new TextDecoder().decode(a));o.length&&(await q(t,o),n==null||n(o.length)),await j()}}async function Y(e,t,n,r){for(let i=0;i<t.length;i+=n){let a=t.slice(i,i+n);await q(e,a),await(r==null?void 0:r(a.length)),await j()}}async function _e(t){let n=e.backendDB();n?(await new Promise((e,r)=>{let i=n.transaction(t.name,`readwrite`),a=i.objectStore(t.name).clear();a.onerror=()=>r(a.error),i.oncomplete=()=>e(),i.onerror=()=>r(i.error),i.onabort=()=>r(i.error||Error(`Clear aborted for ${t.name}`))}),t.name===`customers`&&C.customers++,t.name===`items`&&C.items++):await e.transaction(`rw`,[t],async()=>{await t.clear()})}async function X(){let t=[e.customers,e.items,e.estimates,e.payments,e.purchases,e.journals,e.staff,e.deletedBills,e.stockAdjustments,e.txns,e.drafts,e.customerBalances,e.companyStats,e.monthStats,e.itemStocks];for(let e of t)await _e(e),await j();await e.meta.delete(h),await e.meta.delete(re),await e.meta.delete(S),await e.meta.delete(c),await n(),f()}async function ve(t){t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:0,total:7});let[n,r,i,a,o,s]=await Promise.all([e.companies.toArray(),e.meta.get(l),e.staff.toArray(),e.deletedBills.toArray(),e.stockAdjustments.toArray(),e.drafts.toArray()]);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:1,total:7});let c=await K(e.customers);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:2,total:7});let u=await K(e.items);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:3,total:7});let d=await K(e.estimates);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:4,total:7});let f=await K(e.payments);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:5,total:7});let p=await K(e.purchases);t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:6,total:7});let m=await K(e.journals),h=await K(e.txns);return t==null||t({stage:`snapshot`,label:`Saving pre-restore safety snapshot…`,done:7,total:7}),{companies:n,activeCompanyId:typeof(r==null?void 0:r.value)==`string`?r.value:null,staff:i,deletedBills:a,stockAdjustments:o,drafts:s,customers:c,items:u,estimates:d,payments:f,purchases:p,journals:m,txns:h}}async function Z(n,a,o){o==null||o({stage:`rollback`,label:`Restore failed — rolling back to previous data…`,done:0,total:100}),await X(),await e.transaction(`rw`,[e.companies,e.meta],async()=>{await e.companies.clear(),n.companies.length&&await e.companies.bulkPut(n.companies),n.activeCompanyId?await e.meta.put({key:l,value:n.activeCompanyId}):await e.meta.delete(l)}),await j(),await Y(e.staff,n.staff,a),await Y(e.deletedBills,n.deletedBills,a),await Y(e.stockAdjustments,n.stockAdjustments,a),await Y(e.drafts,n.drafts,a),await J(n.customers,e.customers),await J(n.items,e.items),await J(n.estimates,e.estimates),await J(n.payments,e.payments),await J(n.purchases,e.purchases),await J(n.journals,e.journals),await J(n.txns,e.txns),n.companies.length>0&&(await T({forceRestart:!0,customerChunkSize:120,txnChunkSize:200}),await t({forceRestart:!0,chunkSize:400}),await p()&&await r({forceRestart:!0,chunkSize:400})),await d(),await i(n.companies.map(e=>e.id)),o==null||o({stage:`rollback`,label:`Previous data restored cleanly.`,done:100,total:100})}async function ye(n,a){if(!A()){var o,s,c,u,f,m,h,g,_,v,y;let e=a.encrypted?await pe(n,(o=a.password)==null?``:o):he(new TextDecoder().decode(n));return{summary:ge(e),meta:{app:e.app,version:e.version,exportedAt:e.exportedAt,companies:e.data.companies,activeCompanyId:e.data.activeCompanyId,counts:{companies:e.data.companies.length,customers:e.data.customers.length,items:e.data.items.length,estimates:e.data.estimates.length,payments:e.data.payments.length,purchases:(s=(c=e.data.purchases)==null?void 0:c.length)==null?0:s,journals:(u=(f=e.data.journals)==null?void 0:f.length)==null?0:u,staff:(m=(h=e.data.staff)==null?void 0:h.length)==null?0:m,deletedBills:(g=(_=e.data.deletedBills)==null?void 0:_.length)==null?0:g,stockAdjustments:(v=(y=e.data.stockAdjustments)==null?void 0:y.length)==null?0:v}},restore:t=>be(e,t),close:()=>{}}}let b=new ae,S;try{var C;S=await b.open(n,a.encrypted,(C=a.password)==null?``:C)}catch(e){throw b.close(),e}return{summary:{companies:S.counts.companies,customers:S.counts.customers,items:S.counts.items,estimates:S.counts.estimates,payments:S.counts.payments,exportedAt:S.exportedAt},meta:S,close:()=>b.close(),restore:async(n={})=>{var a,o,s;await P(`restore a backup`);let c=Math.max(50,(a=n.chunkSize)==null?M:a),u=(o=S.companies.find(e=>e.id===S.activeCompanyId))==null?S.companies[0]:o;if(!u||typeof u.id!=`string`)throw Error(`This backup has an invalid active company record.`);let f=S.counts.companies+S.counts.customers+S.counts.items+S.counts.estimates*2+S.counts.payments*2+S.counts.purchases*2+S.counts.journals*2+S.counts.staff+S.counts.deletedBills+((s=S.counts.stockAdjustments)==null?0:s),m=await ve(n.onProgress),h=0,g=0,_=async(e,t)=>{var r;h+=e,g++,(r=n.onProgress)==null||r.call(n,{stage:`restoring`,label:t,done:Math.min(h,Math.max(f,1)),total:Math.max(f,1)}),n.onAfterChunk&&await n.onAfterChunk(g)},v=async(t,n,r,i,a)=>{for(let o=0;o<n;o+=c){let n=await b.readChunk(t,o,c);if(n.length===0)break;if(await q(r,n),await _(n.length,i),a){let t=a(n);t.length&&(await q(e.txns,t),await _(t.length,`Rebuilding ledger entries…`))}await j()}await b.dropStore(t)};try{var y,C;if((y=n.onProgress)==null||y.call(n,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(f,1)}),await X(),await e.transaction(`rw`,[e.companies,e.meta],async()=>{await e.companies.clear(),await e.companies.bulkPut(S.companies),await e.meta.put({key:l,value:u.id})}),await _(S.companies.length,`Restoring company settings…`),await j(),await v(`customers`,S.counts.customers,e.customers,`Restoring customers…`),await v(`items`,S.counts.items,e.items,`Restoring items…`),await v(`estimates`,S.counts.estimates,e.estimates,`Restoring estimates…`,e=>{let t=[];for(let n=0;n<e.length;n++)e[n].deletedAt||t.push(x(e[n]));return t}),await v(`payments`,S.counts.payments,e.payments,`Restoring payments…`,e=>e.map(ee)),await v(`purchases`,S.counts.purchases,e.purchases,`Restoring purchases…`,e=>e.flatMap(ie)),await v(`journals`,S.counts.journals,e.journals,`Restoring journal entries…`,e=>e.flatMap(ne)),await v(`staff`,S.counts.staff,e.staff,`Restoring staff profiles…`),await v(`deletedBills`,S.counts.deletedBills,e.deletedBills,`Restoring audit logs…`),((C=S.counts.stockAdjustments)==null?0:C)>0){var w;await v(`stockAdjustments`,(w=S.counts.stockAdjustments)==null?0:w,e.stockAdjustments,`Restoring stock adjustments…`)}await T({forceRestart:!0,customerChunkSize:120,txnChunkSize:200,onProgress:e=>{var t;(t=n.onProgress)==null||t.call(n,{stage:`ledger`,label:`Rebuilding customer balances…`,done:e.done,total:e.total})}}),await t({forceRestart:!0,chunkSize:500,onProgress:e=>{var t;(t=n.onProgress)==null||t.call(n,{stage:`ledger`,label:`Rebuilding item search index…`,done:e.done,total:e.total})}}),await p()&&await r({forceRestart:!0,chunkSize:500,onProgress:e=>{var t;(t=n.onProgress)==null||t.call(n,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:e.processed,total:e.total})}}),await d(),await i(S.companies.map(e=>e.id))}catch(e){throw await Z(m,c,n.onProgress),e}finally{b.close()}}}}async function be(n,a={}){var o,s;await P(`restore a backup`);let{companies:c,customers:u,items:f,estimates:m,payments:h,purchases:g=[],journals:_=[],staff:v=[],deletedBills:y=[],stockAdjustments:b=[],activeCompanyId:S}=n.data;if(!Array.isArray(c)||c.length===0)throw Error(`This backup has no valid company in it.`);let C=(o=c.find(e=>e.id===S))==null?c[0]:o;if(!C||typeof C.id!=`string`)throw Error(`This backup has an invalid active company record.`);let w=Math.max(50,(s=a.chunkSize)==null?M:s),te=m.filter(e=>!e.deletedAt).length,E=c.length+u.length+f.length+m.length+h.length+g.length+_.length+v.length+y.length+b.length+te+h.length+g.length+_.length,re=await ve(a.onProgress),D=0,O=0,k=async(e,t)=>{var n;D+=e,O++,(n=a.onProgress)==null||n.call(a,{stage:`restoring`,label:t,done:Math.min(D,Math.max(E,1)),total:Math.max(E,1)}),a.onAfterChunk&&await a.onAfterChunk(O)};try{var A;(A=a.onProgress)==null||A.call(a,{stage:`clearing`,label:`Preparing device storage…`,done:0,total:Math.max(E,1)}),await X(),await e.transaction(`rw`,[e.companies,e.meta],async()=>{await e.companies.clear(),await e.companies.bulkPut(c),await e.meta.put({key:l,value:C.id})}),await k(c.length,`Restoring company settings…`),await j(),await Y(e.customers,u,w,e=>k(e,`Restoring customers…`)),await Y(e.items,f,w,e=>k(e,`Restoring items…`)),await Y(e.estimates,m,w,e=>k(e,`Restoring estimates…`)),await Y(e.payments,h,w,e=>k(e,`Restoring payments…`)),g.length&&await Y(e.purchases,g,w,e=>k(e,`Restoring purchases…`)),_.length&&await Y(e.journals,_,w,e=>k(e,`Restoring journal entries…`)),v.length&&await Y(e.staff,v,w,e=>k(e,`Restoring staff profiles…`)),y.length&&await Y(e.deletedBills,y,w,e=>k(e,`Restoring audit logs…`)),b.length&&await Y(e.stockAdjustments,b,w,e=>k(e,`Restoring stock adjustments…`));for(let t=0;t<m.length;t+=w){let n=m.slice(t,t+w),r=[];for(let e=0;e<n.length;e++)n[e].deletedAt||r.push(x(n[e]));r.length&&(await e.transaction(`rw`,[e.txns],async()=>{await e.txns.bulkPut(r)}),await k(r.length,`Rebuilding ledger entries…`)),await j()}for(let t=0;t<h.length;t+=w){let n=h.slice(t,t+w).map(ee);n.length&&(await e.transaction(`rw`,[e.txns],async()=>{await e.txns.bulkPut(n)}),await k(n.length,`Rebuilding payment entries…`)),await j()}for(let t=0;t<g.length;t+=w){let n=g.slice(t,t+w).flatMap(ie);n.length&&(await e.transaction(`rw`,[e.txns],async()=>{await e.txns.bulkPut(n)}),await k(n.length,`Rebuilding purchase entries…`)),await j()}for(let t=0;t<_.length;t+=w){let n=_.slice(t,t+w).flatMap(ne);n.length&&(await e.transaction(`rw`,[e.txns],async()=>{await e.txns.bulkPut(n)}),await k(n.length,`Rebuilding journal entries…`)),await j()}await T({forceRestart:!0,customerChunkSize:150,txnChunkSize:200,onProgress:e=>{var t;(t=a.onProgress)==null||t.call(a,{stage:`ledger`,label:`Rebuilding customer balances…`,done:e.done,total:e.total})}}),await t({forceRestart:!0,chunkSize:500,onProgress:e=>{var t;(t=a.onProgress)==null||t.call(a,{stage:`ledger`,label:`Rebuilding item search index…`,done:e.done,total:e.total})}}),(f.some(e=>{var t;return((t=e.openingQty)==null?0:t)>0})||await p())&&await r({forceRestart:!0,chunkSize:500,onProgress:e=>{var t;(t=a.onProgress)==null||t.call(a,{stage:`ledger`,label:`Rebuilding inventory stock…`,done:e.processed,total:e.total})}}),await d(),await i(c.map(e=>e.id))}catch(e){throw await Z(re,w,a.onProgress),e}}var Q={A6:{x:0,y:-73},A5:{x:0,y:0}},$={A6:7.6,A5:9.6},xe={A6:{min:5.5,max:12},A5:{min:7,max:14}};function Se(e,t){let n=$[e];if(typeof t!=`number`||!Number.isFinite(t))return n;let{min:r,max:i}=xe[e];return Math.round(Math.max(r,Math.min(i,t))*10)/10}var Ce={printSize:`A6`,estPrefix:`EST-`,startNo:1,nextNo:1,currency:`₹`,countryCode:`91`,docLanguage:`en`,printOffsets:{A6:{...Q.A6},A5:{...Q.A5}},printFontSizes:{...$},printMarginY:3,printMarginX:6,drawCutBorder:!0,autoRoundOff:!0};function we(e,t){var n,r,i;let a=Q[t],o=e==null||(n=e.printOffsets)==null?void 0:n[t];return{xOffset:typeof(o==null?void 0:o.x)==`number`&&Number.isFinite(o.x)?o.x:a.x,yOffset:typeof(o==null?void 0:o.y)==`number`&&Number.isFinite(o.y)?o.y:a.y,marginY:typeof(e==null?void 0:e.printMarginY)==`number`&&Number.isFinite(e.printMarginY)?Math.max(0,Math.min(25,e.printMarginY)):3,marginX:typeof(e==null?void 0:e.printMarginX)==`number`&&Number.isFinite(e.printMarginX)?Math.max(0,Math.min(25,e.printMarginX)):6,drawCutBorder:(r=e==null?void 0:e.drawCutBorder)==null||r,fontSizePt:Se(t,e==null||(i=e.printFontSizes)==null?void 0:i[t])}}async function Te(t,n){if(await e.companies.count()>0){var r;if(((r=(await m()).activation)==null?void 0:r.sessionRole)===`staff`)throw Error(`Staff members cannot create a new company. Ask the shop Owner to add companies.`);let t=await s(l),n=t?await e.companies.get(t):(await e.companies.toArray())[0];if(n!=null&&n.settings.activeStaffId){let t=await e.staff.get(n.settings.activeStaffId);if(t&&t.active&&t.companyId===n.id)throw Error(`Staff members cannot create a new company. Switch to Owner mode first.`)}}let i=Date.now(),a={...Ce,...n},o={id:v(),name:t.name.trim(),address:t.address.trim(),mobile:t.mobile.trim(),logo:t.logo||void 0,settings:{...a,nextNo:Math.max(a.nextNo,a.startNo)},createdAt:i,updatedAt:i};return await e.transaction(`rw`,e.companies,e.meta,async()=>{await e.companies.add(o),await D(l,o.id)}),u(),await b({records:[{entityType:`company`,entityId:o.id,data:o,updatedAt:o.updatedAt}]}),o}async function Ee(t,n){let r=Date.now();await e.companies.update(t,{name:n.name.trim(),address:n.address.trim(),mobile:n.mobile.trim(),logo:n.logo||void 0,updatedAt:r});let i=await e.companies.get(t);i&&await b({records:[{entityType:`company`,entityId:i.id,data:i,updatedAt:i.updatedAt}]})}async function De(t){var n;let r=await e.estimates.where(`[companyId+number]`).between([t,-1/0],[t,1/0]).last();return(n=r==null?void 0:r.number)==null?0:n}async function Oe(t,n){let r=await e.transaction(`rw`,e.companies,e.estimates,async()=>{let r=await e.companies.get(t);if(!r)return;let i={...r.settings,...n,printOffsets:n.printOffsets?{...r.settings.printOffsets,...n.printOffsets}:r.settings.printOffsets,printFontSizes:n.printFontSizes?{...r.settings.printFontSizes,...n.printFontSizes}:r.settings.printFontSizes};if(n.startNo!==void 0&&n.nextNo===void 0){let e=Math.max(1,Math.floor(n.startNo)||1);i.startNo=e,i.nextNo=Math.max(e,await De(t)+1)}let a={...r,settings:i,updatedAt:Date.now()};return await e.companies.put(a),a}),i=Object.keys(n).some(e=>e!==`activeStaffId`&&e!==`ownerPin`);r&&i&&await b({records:[{entityType:`company`,entityId:r.id,data:r,updatedAt:r.updatedAt}]})}async function ke(e){await D(l,e)}async function Ae(t){var n;await P(`delete a company`);let[r,i]=await Promise.all([e.companies.get(t),m().then(o)]);i.isActivated&&await te();let s=Math.max(Date.now(),((n=r==null?void 0:r.updatedAt)==null?0:n)+1);await e.transaction(`rw`,a,async()=>{await g(t,s),i.isActivated&&await E([],[{entityType:`company`,entityId:t,deleted:!0,updatedAt:s}])}),i.isActivated&&y()}export{Te as a,ke as c,P as d,le as f,ye as g,de as h,Se as i,Ee as l,ce as m,Q as n,Ae as o,fe as p,xe as r,we as s,$ as t,Oe as u};