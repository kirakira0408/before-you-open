/*
 * Before You Open — Android binary XML (AndroidManifest.xml) parser + tiny encoder.
 * parse(u8) -> { package, permissions: [{ name, element }], elements: count }
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Axml = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const RES_XML = 0x0003, STRING_POOL = 0x0001, START_ELEMENT = 0x0102;

  function readStringPool(dv, u8, p) {
    const count = dv.getUint32(p + 8, true);
    const flags = dv.getUint32(p + 16, true);
    const stringsStart = dv.getUint32(p + 20, true);
    const utf8 = !!(flags & 0x100);
    const strings = [];
    const base = p + stringsStart;
    const td = typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8') : null;
    for (let i = 0; i < count; i++) {
      let o = base + dv.getUint32(p + dv.getUint16(p + 2, true) + i * 4, true);
      try {
        if (utf8) {
          let n = u8[o++]; if (n & 0x80) o++;            // utf16 length (skip)
          let len = u8[o++]; if (len & 0x80) len = ((len & 0x7F) << 8) | u8[o++];
          strings.push(td ? td.decode(u8.subarray(o, o + len)) : String.fromCharCode(...u8.subarray(o, o + len)));
        } else {
          let len = dv.getUint16(o, true); o += 2;
          if (len & 0x8000) { len = ((len & 0x7FFF) << 16) | dv.getUint16(o, true); o += 2; }
          let s = '';
          for (let k = 0; k < len; k++) s += String.fromCharCode(dv.getUint16(o + k * 2, true));
          strings.push(s);
        }
      } catch (e) { strings.push(''); }
    }
    return strings;
  }

  function parse(u8) {
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const out = { package: null, permissions: [], elements: 0, ok: false };
    if (u8.length < 8 || dv.getUint16(0, true) !== RES_XML) return out;
    let strings = [];
    let p = dv.getUint16(2, true);
    const seen = new Set();
    const addPerm = (name, element) => {
      const key = name + '|' + element;
      if (!seen.has(key)) { seen.add(key); out.permissions.push({ name, element }); }
    };
    while (p + 8 <= u8.length) {
      const type = dv.getUint16(p, true);
      const size = dv.getUint32(p + 4, true);
      if (size < 8 || p + size > u8.length) break;
      if (type === STRING_POOL) strings = readStringPool(dv, u8, p);
      else if (type === START_ELEMENT) {
        out.elements++;
        const hs = dv.getUint16(p + 2, true);           // 16
        const ext = p + hs;
        const elName = strings[dv.getUint32(ext + 4, true)] || '';
        const attrStart = dv.getUint16(ext + 8, true);
        const attrSize = dv.getUint16(ext + 10, true);
        const attrCount = dv.getUint16(ext + 12, true);
        for (let i = 0; i < attrCount; i++) {
          const a = ext + attrStart + i * attrSize;
          if (a + 20 > p + size) break;
          const attrName = strings[dv.getUint32(a + 4, true)] || '';
          const raw = dv.getUint32(a + 8, true);
          const dataType = u8[a + 15];
          const data = dv.getUint32(a + 16, true);
          const val = raw !== 0xFFFFFFFF ? strings[raw] : dataType === 0x03 ? strings[data] : null;
          if (typeof val !== 'string') continue;
          if (elName === 'manifest' && attrName === 'package') out.package = val;
          if (/^android\.permission\.|\.permission\.[A-Z_]+$/.test(val)) addPerm(val, elName);
        }
      }
      p += size;
    }
    // Fallback (obfuscated manifests): any permission-looking string in the pool.
    if (!out.permissions.length) strings.filter((s) => /^android\.permission\.[A-Z_]+$/.test(s)).forEach((s) => addPerm(s, '?'));
    out.ok = out.elements > 0 || out.permissions.length > 0;
    return out;
  }

  // ---------- encoder (demo samples / tests) ----------
  // spec: { package, permissions: [names], services: [{ name, permission }] }
  function encode(spec) {
    const strings = [];
    const idx = (s) => { let i = strings.indexOf(s); if (i < 0) { strings.push(s); i = strings.length - 1; } return i; };
    const els = [];
    const el = (name, attrs) => els.push({ name: idx(name), attrs: attrs.map(([k, v]) => [idx(k), idx(v)]) });
    el('manifest', [['package', spec.package || 'com.example.app']]);
    (spec.permissions || []).forEach((perm) => el('uses-permission', [['name', perm]]));
    el('application', [['label', spec.label || 'App']]);
    (spec.services || []).forEach((s) => el('service', [['name', s.name], ['permission', s.permission]]));

    // string pool (UTF-16)
    const strBytes = strings.map((s) => { const b = new Uint8Array(2 + s.length * 2 + 2); const d = new DataView(b.buffer); d.setUint16(0, s.length, true); for (let i = 0; i < s.length; i++) d.setUint16(2 + i * 2, s.charCodeAt(i), true); return b; });
    const offsets = []; let acc = 0; strBytes.forEach((b) => { offsets.push(acc); acc += b.length; });
    const pad = (4 - (acc % 4)) % 4;
    const poolSize = 28 + strings.length * 4 + acc + pad;
    const pool = new Uint8Array(poolSize);
    const pd = new DataView(pool.buffer);
    pd.setUint16(0, STRING_POOL, true); pd.setUint16(2, 28, true); pd.setUint32(4, poolSize, true);
    pd.setUint32(8, strings.length, true); pd.setUint32(12, 0, true); pd.setUint32(16, 0, true);
    pd.setUint32(20, 28 + strings.length * 4, true); pd.setUint32(24, 0, true);
    offsets.forEach((o, i) => pd.setUint32(28 + i * 4, o, true));
    let q = 28 + strings.length * 4; strBytes.forEach((b) => { pool.set(b, q); q += b.length; });

    const chunks = els.map((e) => {
      const size = 16 + 20 + e.attrs.length * 20;
      const b = new Uint8Array(size); const d = new DataView(b.buffer);
      d.setUint16(0, START_ELEMENT, true); d.setUint16(2, 16, true); d.setUint32(4, size, true);
      d.setUint32(8, 1, true); d.setUint32(12, 0xFFFFFFFF, true);
      d.setUint32(16, 0xFFFFFFFF, true); d.setUint32(20, e.name, true);
      d.setUint16(24, 20, true); d.setUint16(26, 20, true); d.setUint16(28, e.attrs.length, true);
      e.attrs.forEach(([k, v], i) => {
        const a = 36 + i * 20;
        d.setUint32(a, 0xFFFFFFFF, true); d.setUint32(a + 4, k, true); d.setUint32(a + 8, v, true);
        d.setUint16(a + 12, 8, true); b[a + 15] = 0x03; d.setUint32(a + 16, v, true);
      });
      return b;
    });
    const total = 8 + pool.length + chunks.reduce((n, c) => n + c.length, 0);
    const out = new Uint8Array(total); const od = new DataView(out.buffer);
    od.setUint16(0, RES_XML, true); od.setUint16(2, 8, true); od.setUint32(4, total, true);
    out.set(pool, 8); let p = 8 + pool.length; chunks.forEach((c) => { out.set(c, p); p += c.length; });
    return out;
  }

  return { parse, encode };
});
