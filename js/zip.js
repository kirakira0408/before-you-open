/*
 * Before You Open — tiny ZIP reader/writer. No dependencies.
 * Reader: central directory + stored/deflate entries (DecompressionStream). Writer: stored only (for demo files/tests).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Zip = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const dec = (u8) => {
    try { return new TextDecoder('utf-8', { fatal: false }).decode(u8); } catch (e) { return String.fromCharCode(...u8); }
  };

  function isZip(u8) { return u8.length >= 4 && u8[0] === 0x50 && u8[1] === 0x4B && u8[2] === 0x03 && u8[3] === 0x04; }

  // List entries: [{ name, method, encrypted, compSize, size, offset }]
  function list(u8) {
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    let eocd = -1;
    for (let i = u8.length - 22; i >= Math.max(0, u8.length - 65557); i--) {
      if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) return null;
    const count = dv.getUint16(eocd + 10, true);
    let p = dv.getUint32(eocd + 16, true);
    const out = [];
    for (let i = 0; i < count && p + 46 <= u8.length; i++) {
      if (dv.getUint32(p, true) !== 0x02014b50) break;
      const flags = dv.getUint16(p + 8, true);
      const method = dv.getUint16(p + 10, true);
      const compSize = dv.getUint32(p + 20, true);
      const size = dv.getUint32(p + 24, true);
      const nLen = dv.getUint16(p + 28, true), xLen = dv.getUint16(p + 30, true), cLen = dv.getUint16(p + 32, true);
      const offset = dv.getUint32(p + 42, true);
      const name = dec(u8.subarray(p + 46, p + 46 + nLen));
      out.push({ name, method, encrypted: !!(flags & 1), compSize, size, offset });
      p += 46 + nLen + xLen + cLen;
    }
    return out;
  }

  async function inflateRaw(data) {
    const ds = new DecompressionStream('deflate-raw');
    const stream = new Blob([data]).stream().pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }

  // Read one entry's bytes (null if encrypted / unsupported / too big).
  async function read(u8, entry, maxSize) {
    if (entry.encrypted || entry.compSize === 0xFFFFFFFF) return null;
    if (maxSize && entry.size > maxSize) return null;
    const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    const p = entry.offset;
    if (p + 30 > u8.length || dv.getUint32(p, true) !== 0x04034b50) return null;
    const start = p + 30 + dv.getUint16(p + 26, true) + dv.getUint16(p + 28, true);
    const data = u8.subarray(start, start + entry.compSize);
    if (entry.method === 0) return data.slice();
    if (entry.method === 8) { try { return await inflateRaw(data); } catch (e) { return null; } }
    return null;
  }

  // ---------- writer (stored) ----------
  const CRC_TABLE = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
    return t;
  })();
  function crc32(u8) { let c = 0xFFFFFFFF; for (let i = 0; i < u8.length; i++) c = CRC_TABLE[(c ^ u8[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }

  // files: [{ name, data: Uint8Array|string, encrypted? }]  (encrypted only sets the flag — demo use)
  function build(files) {
    const enc = new TextEncoder();
    const parts = [], central = [];
    let offset = 0;
    for (const f of files) {
      const name = enc.encode(f.name);
      const data = typeof f.data === 'string' ? enc.encode(f.data) : f.data;
      const crc = crc32(data);
      const flags = (f.encrypted ? 1 : 0) | 0x800;
      const lh = new Uint8Array(30 + name.length);
      const l = new DataView(lh.buffer);
      l.setUint32(0, 0x04034b50, true); l.setUint16(4, 20, true); l.setUint16(6, flags, true); l.setUint16(8, 0, true);
      l.setUint32(14, crc, true); l.setUint32(18, data.length, true); l.setUint32(22, data.length, true);
      l.setUint16(26, name.length, true); lh.set(name, 30);
      const ch = new Uint8Array(46 + name.length);
      const c = new DataView(ch.buffer);
      c.setUint32(0, 0x02014b50, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint16(8, flags, true);
      c.setUint32(16, crc, true); c.setUint32(20, data.length, true); c.setUint32(24, data.length, true);
      c.setUint16(28, name.length, true); c.setUint32(42, offset, true); ch.set(name, 46);
      parts.push(lh, data); central.push(ch);
      offset += lh.length + data.length;
    }
    const cdSize = central.reduce((n, x) => n + x.length, 0);
    const eocd = new Uint8Array(22);
    const e = new DataView(eocd.buffer);
    e.setUint32(0, 0x06054b50, true); e.setUint16(8, files.length, true); e.setUint16(10, files.length, true);
    e.setUint32(12, cdSize, true); e.setUint32(16, offset, true);
    const all = [...parts, ...central, eocd];
    const out = new Uint8Array(all.reduce((n, x) => n + x.length, 0));
    let p = 0; for (const x of all) { out.set(x, p); p += x.length; }
    return out;
  }

  return { isZip, list, read, build, crc32 };
});
