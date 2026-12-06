// Run: node tools/make-test-files.js [outDir]
// Writes harmless test files for Before You Open: a "virus test" set (looks dangerous, does nothing)
// and a "clean" set. Nothing here contains working malicious code.
const fs = require('fs'), path = require('path'), zlib = require('zlib');
const Zip = require('../js/zip.js');
const S = require('../js/samples.js');

const out = path.resolve(process.argv[2] || path.join(__dirname, '..', '..', 'test-files'));
const enc = (s) => new TextEncoder().encode(s);

// ---- a real little PNG picture (so it opens in any gallery) ----
function png(W, H) {
  const crcT = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
  const crc = (b) => { let c = 0xFFFFFFFF; for (const x of b) c = crcT[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; };
  const chunk = (t, d) => { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t), d]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([l, td, c]); };
  const raw = Buffer.alloc(H * (W * 3 + 1));
  for (let y = 0; y < H; y++) {
    raw[y * (W * 3 + 1)] = 0;
    for (let x = 0; x < W; x++) {
      const v = y / H; let r = 246 - v * 40, g = 194 - v * 90, b = 122 - v * 30;            // sunset sky
      if (Math.hypot(x - W * 0.3, y - H * 0.38) < H * 0.16) { r = 255; g = 244; b = 214; }  // sun
      if (y > H * 0.7 + Math.sin(x / 18) * 6) { r = 59; g = 110; b = 79; }                  // hills
      const i = y * (W * 3 + 1) + 1 + x * 3; raw[i] = r; raw[i + 1] = g; raw[i + 2] = b;
    }
  }
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(W, 0); ihdr.writeUInt32BE(H, 4); ihdr[8] = 8; ihdr[9] = 2;
  return new Uint8Array(Buffer.concat([Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]));
}

// ---- a minimal real Word document ----
function docx(text) {
  return Zip.build([
    { name: '[Content_Types].xml', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>' },
    { name: '_rels/.rels', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>' },
    { name: 'word/document.xml', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' + text.split('\n').map((l) => `<w:p><w:r><w:t xml:space="preserve">${l}</w:t></w:r></w:p>`).join('') + '</w:body></w:document>' },
  ]);
}

const README_VIRUS = 'VIRUS TEST FILES - made by Before You Open (hackathon demo)\r\n\r\nThese files only LOOK dangerous so the checker turns RED.\r\nThey contain no working code:\r\n- the .apk files hold only a manifest + a text placeholder (Android will refuse to install them)\r\n- the PDF script only shows an alert; its link goes to a reserved test address (192.0.2.10) that reaches nothing\r\n- the .exe inside the zip is just text\r\n- the HTML form posts to a reserved test address (198.51.100.7)\r\n- Surat_PDRM.pdf hides its alert-only script with #-codes (/J#61vaScript)\r\n- Arkib_Dokumen.zip has a zip inside a zip and a "photo" that is an empty demo APK\r\n- Gambar_Raya.rar is only a RAR signature + text; it cannot be extracted\r\n';
const README_CLEAN = 'CLEAN TEST FILES - made by Before You Open (hackathon demo)\r\n\r\nOrdinary files. The checker should show GREEN for all of them.\r\n';

async function main() {
  const virus = [
    ['Jemputan_Kahwin.pdf.apk', S.weddingApk()],
    ['Gambar_Parcel.jpg', S.parcelApk()],
    ['Resit_Bayaran.pdf', S.receiptPdf()],
    ['Fail_Penting.zip', S.lockedZip()],
    ['Semak_Akaun.html', S.loginHtml()],
    ['Surat_PDRM.pdf', S.hiddenJsPdf()],
    ['Arkib_Dokumen.zip', S.nestedZip()],
    ['Gambar_Raya.rar', S.fakeRar()],
    ['Invoice_‮fdp.apk', S.fakeApk('com.invoice.viewer', ['android.permission.READ_SMS', 'android.permission.RECEIVE_SMS', 'android.permission.INTERNET'], [{ name: '.A', permission: 'android.permission.BIND_ACCESSIBILITY_SERVICE' }], 'Invoice')],
  ];
  const clean = [
    ['Menu_Kenduri.pdf', S.cleanPdf()],
    ['Foto_Raya.png', png(480, 320)],
    ['Senarai_Tetamu.docx', docx('Senarai Tetamu (demo)\nAli\nSiti\nMei Ling\nRaju')],
    ['Nota.txt', enc('Jumpa di dewan pukul 8 malam. (demo)\r\n')],
  ];

  const files = {
    'VIRUS_TEST_Folder': virus,
    'CLEAN_TEST_Folder': clean,
  };
  fs.rmSync(out, { recursive: true, force: true });
  for (const [dir, list] of Object.entries(files)) {
    fs.mkdirSync(path.join(out, dir), { recursive: true });
    for (const [n, b] of list) fs.writeFileSync(path.join(out, dir, n), b);
  }
  fs.writeFileSync(path.join(out, 'VIRUS_TEST_Folder', 'README_VIRUS_TEST.txt'), README_VIRUS);
  fs.writeFileSync(path.join(out, 'CLEAN_TEST_Folder', 'README_CLEAN_TEST.txt'), README_CLEAN);

  // single files
  fs.writeFileSync(path.join(out, 'VIRUS_TEST_Pdf.pdf'), S.receiptPdf());
  fs.writeFileSync(path.join(out, 'CLEAN_TEST_Pdf.pdf'), S.cleanPdf(['CLEAN TEST PDF (Before You Open demo)', '', 'This is an ordinary PDF.', 'No scripts, no links, no attachments.', 'The checker should show GREEN.']));
  // zips: virus zip carries a password-locked "pdf.exe" and an APK; clean zip carries ordinary files
  fs.writeFileSync(path.join(out, 'VIRUS_TEST_Zip.zip'), Zip.build([
    { name: 'Gambar_Majlis.pdf.exe', data: 'MZ DEMO ONLY - this is text, not a program', encrypted: true },
    { name: 'Jemputan_Kahwin.apk', data: S.weddingApk() },
    { name: 'README_VIRUS_TEST.txt', data: README_VIRUS },
  ]));
  fs.writeFileSync(path.join(out, 'CLEAN_TEST_Zip.zip'), Zip.build(clean.map(([name, data]) => ({ name, data })).concat([{ name: 'README_CLEAN_TEST.txt', data: README_CLEAN }])));
  console.log('written to ' + out);
}
main();
