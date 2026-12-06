// Run: node tools/make-icons.js  — draws the app icon (document + magnifier) as PNG with Node's zlib only.
const fs = require('fs'), path = require('path'), zlib = require('zlib');

function crc32(buf) { let c, crc = 0xFFFFFFFF; for (let n = 0; n < buf.length; n++) { c = (crc ^ buf[n]) & 0xFF; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; crc = (crc >>> 8) ^ c; } return (crc ^ 0xFFFFFFFF) >>> 0; }
function chunk(type, data) { const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const td = Buffer.concat([Buffer.from(type), data]); const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td)); return Buffer.concat([len, td, crc]); }

function draw(S) {
  const px = Buffer.alloc(S * S * 4);
  const BG = [15, 92, 76], DOC = [255, 255, 255], FOLD = [200, 220, 214], LINE = [170, 190, 184], RING = [255, 196, 61], RED = [214, 64, 52];
  const set = (x, y, c) => { const i = (y * S + x) * 4; px[i] = c[0]; px[i + 1] = c[1]; px[i + 2] = c[2]; px[i + 3] = 255; };
  for (let y = 0; y < S; y++) for (let x = 0; x < S; x++) {
    const u = x / S, v = y / S;
    let c = BG;
    // document (safe zone ~ 20%..80%)
    const dl = 0.27, dr = 0.63, dt = 0.2, db = 0.78, fold = 0.11;
    const inDoc = u >= dl && u <= dr && v >= dt && v <= db && !(u > dr - fold && v < dt + fold && (u - (dr - fold)) > (v - dt));
    if (inDoc) {
      c = DOC;
      if (u > dr - fold && v < dt + fold) c = FOLD;
      for (const ly of [0.36, 0.45, 0.54]) if (Math.abs(v - ly) < 0.016 && u > dl + 0.06 && u < dr - 0.08) c = LINE;
      if (Math.abs(v - 0.63) < 0.016 && u > dl + 0.06 && u < dl + 0.17) c = RED;
    }
    // magnifier
    const cx = 0.6, cy = 0.6, r = Math.hypot(u - cx, v - cy);
    if (r < 0.12) c = r > 0.088 ? RING : inDoc ? [235, 245, 241] : [40, 120, 102];
    const hx = u - cx, hy = v - cy, along = (hx + hy) / Math.SQRT2, across = Math.abs(hx - hy) / Math.SQRT2;
    if (along > 0.11 && along < 0.27 && across < 0.035) c = RING;
    set(x, y, c);
  }
  const raw = Buffer.alloc(S * (S * 4 + 1));
  for (let y = 0; y < S; y++) { raw[y * (S * 4 + 1)] = 0; px.copy(raw, y * (S * 4 + 1) + 1, y * S * 4, (y + 1) * S * 4); }
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(S, 0); ihdr.writeUInt32BE(S, 4); ihdr[8] = 8; ihdr[9] = 6;
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}

const out = path.join(__dirname, '..', 'icons');
fs.mkdirSync(out, { recursive: true });
for (const s of [192, 512]) fs.writeFileSync(path.join(out, `icon-${s}.png`), draw(s));
console.log('icons written');
