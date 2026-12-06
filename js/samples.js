/*
 * Before You Open — harmless, fictional demo files, built in memory.
 * None of these contain working code: the "APKs" hold only a manifest and a text placeholder.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory(require('./zip.js'), require('./axml.js'));
  else root.Samples = factory(root.Zip, root.Axml);
})(typeof self !== 'undefined' ? self : this, function (Zip, Axml) {
  'use strict';

  const enc = (s) => new TextEncoder().encode(s);
  const DEX_PLACEHOLDER = 'dex\n035\0 DEMO ONLY - this is not real code. Made by Before You Open for training.';

  function fakeApk(pkg, perms, services, label) {
    return Zip.build([
      { name: 'AndroidManifest.xml', data: Axml.encode({ package: pkg, permissions: perms, services: services || [], label }) },
      { name: 'classes.dex', data: DEX_PLACEHOLDER },
      { name: 'res/README.txt', data: 'Demo sample. Harmless.' },
    ]);
  }

  const P = (s) => 'android.permission.' + s;

  function weddingApk() {
    return fakeApk('com.jemputan.kahwin.viewer',
      [P('READ_SMS'), P('RECEIVE_SMS'), P('SEND_SMS'), P('READ_CONTACTS'), P('SYSTEM_ALERT_WINDOW'), P('REQUEST_INSTALL_PACKAGES'), P('RECEIVE_BOOT_COMPLETED'), P('INTERNET'), P('QUERY_ALL_PACKAGES')],
      [{ name: '.CardService', permission: P('BIND_ACCESSIBILITY_SERVICE') }, { name: '.NotiService', permission: P('BIND_NOTIFICATION_LISTENER_SERVICE') }],
      'Kad Jemputan');
  }

  function parcelApk() {
    return fakeApk('my.parcel.tracking.photo',
      [P('READ_SMS'), P('RECEIVE_SMS'), P('READ_CALL_LOG'), P('CALL_PHONE'), P('INTERNET')],
      [{ name: '.Helper', permission: P('BIND_ACCESSIBILITY_SERVICE') }],
      'Gambar');
  }

  // Builds a small, well-formed PDF (with xref) so normal viewers open it.
  // objs: array of object bodies; obj 1 must be the catalog.
  function pdf(objs, comment) {
    let out = '%PDF-1.7\n%\xE2\xE3\xCF\xD3\n' + (comment ? '% ' + comment + '\n' : '');
    const offs = [];
    objs.forEach((body, i) => { offs.push(out.length); out += `${i + 1} 0 obj\n${body}\nendobj\n`; });
    const xref = out.length;
    out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + offs.map((o) => String(o).padStart(10, '0') + ' 00000 n \n').join('');
    out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
    const b = new Uint8Array(out.length); for (let i = 0; i < out.length; i++) b[i] = out.charCodeAt(i) & 255; return b;
  }
  const textStream = (lines) => { const s = 'BT /F1 13 Tf 30 250 Td 18 TL ' + lines.map((l) => `(${l.replace(/[()\\]/g, '\\$&')}) '`).join(' ') + ' ET'; return `<< /Length ${s.length} >>\nstream\n${s}\nendstream`; };
  const FONT = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>';

  // Reserved test addresses (RFC 5737): they can never reach a real server.
  const FAKE_LOGIN = 'http://192.0.2.10/bank-login';
  const FAKE_SUBMIT = 'http://198.51.100.7/submit';

  function receiptPdf() {
    return pdf([
      '<< /Type /Catalog /Pages 2 0 R /OpenAction 6 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 420 300] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [7 0 R] >>',
      FONT,
      textStream(['RESIT BAYARAN (DEMO - Before You Open)', 'This is a harmless training sample.', 'It contains a tiny script (shows an alert only)', 'and a link to a reserved test address', '(192.0.2.10) that can never reach a real site.', '', '[ Tap here to "verify your account" ]']),
      '<< /Type /Action /S /JavaScript /JS (app.alert\\("Demo only - Before You Open"\\);) >>',
      `<< /Type /Annot /Subtype /Link /Rect [30 120 330 145] /Border [0 0 0] /A << /S /URI /URI (${FAKE_LOGIN}) >> >>`,
    ], 'Demo sample made by Before You Open. Harmless.');
  }

  // Same idea as receiptPdf, but the dangerous names are written in #xx code (/J#61vaScript) to dodge simple scanners.
  // Still a valid PDF; the script only shows an alert.
  function hiddenJsPdf() {
    const js = 'app.alert("Demo only - Before You Open");';
    return pdf([
      '<< /Type /Catalog /Pages 2 0 R /Open#41ction 6 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 420 300] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
      FONT,
      textStream(['SURAT PDRM (DEMO - Before You Open)', 'Harmless training sample.', 'Its auto-run script is disguised with #-codes', '(/J#61vaScript) so simple scanners miss it.', 'The script only shows an alert.']),
      '<< /Type /Action /S /J#61vaScript /J#53 7 0 R >>',
      `<< /Length ${js.length} >>\nstream\n${js}\nendstream`,
    ], 'Demo sample made by Before You Open. Harmless.');
  }

  // Only a RAR signature + text: not a real archive, cannot be extracted.
  function fakeRar() {
    const head = new Uint8Array([0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00]);
    const body = enc(' DEMO ONLY - Before You Open. Not a real RAR archive.');
    const out = new Uint8Array(head.length + body.length); out.set(head); out.set(body, head.length); return out;
  }

  // zip inside a zip, plus a "photo" that is really an APK.
  function nestedZip() {
    const inner = Zip.build([
      { name: 'Surat_Saman.pdf.exe', data: 'MZ DEMO ONLY - this is text, not a program' },
      { name: 'Baca.txt', data: 'Demo.' },
    ]);
    return Zip.build([
      { name: 'Dokumen/Lampiran.zip', data: inner },
      { name: 'Dokumen/Foto_Kemalangan.jpg', data: parcelApk() },
      { name: 'Dokumen/Nota.txt', data: 'Sila semak lampiran. (demo)' },
    ]);
  }

  function lockedZip() {
    return Zip.build([
      { name: 'Fail_Penting.pdf.exe', data: 'MZ DEMO ONLY - not a program', encrypted: true },
      { name: 'Baca_Saya.txt', data: 'Password: 1234 (demo)' },
    ]);
  }

  function loginHtml() {
    return enc('<!doctype html><html><head><title>Semak Akaun</title></head><body>' +
      '<!-- Demo sample made by Before You Open. The form goes nowhere real. -->' +
      '<h1>Akaun anda disekat</h1><p>Sila log masuk untuk sahkan.</p>' +
      '<form action="' + FAKE_SUBMIT + '" method="post"><input name="u" placeholder="ID"><input type="password" name="p"><button>Log masuk</button></form>' +
      '<script>var x = atob("ZGVtbw==");</script></body></html>');
  }

  function cleanPdf(lines) {
    return pdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 420 300] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
      FONT,
      textStream(lines || ['MENU KENDURI (DEMO - Before You Open)', '', '- Nasi minyak', '- Ayam masak merah', '- Dalca sayur', '- Air sirap', '', 'A plain, clean PDF: no scripts, no links.']),
    ], 'Demo: a plain one-page document. Nothing active inside.');
  }

  // A tiny real JPEG drawn on a canvas when possible; a minimal JPEG otherwise (Node tests).
  async function cleanJpeg() {
    try {
      if (typeof OffscreenCanvas !== 'undefined' || typeof document !== 'undefined') {
        const c = typeof OffscreenCanvas !== 'undefined' ? new OffscreenCanvas(240, 160) : Object.assign(document.createElement('canvas'), { width: 240, height: 160 });
        const g = c.getContext('2d');
        const grad = g.createLinearGradient(0, 0, 240, 160); grad.addColorStop(0, '#f6c27a'); grad.addColorStop(1, '#e46f5b');
        g.fillStyle = grad; g.fillRect(0, 0, 240, 160);
        g.fillStyle = '#fff'; g.beginPath(); g.arc(70, 60, 26, 0, 7); g.fill();
        g.fillStyle = '#3b6e4f'; g.fillRect(0, 115, 240, 45);
        const blob = c.convertToBlob ? await c.convertToBlob({ type: 'image/jpeg', quality: 0.8 }) : await new Promise((r) => c.toBlob(r, 'image/jpeg', 0.8));
        return new Uint8Array(await blob.arrayBuffer());
      }
    } catch (e) { /* fall through */ }
    return new Uint8Array([0xFF, 0xD8, 0xFF, 0xE0, 0, 16, 0x4A, 0x46, 0x49, 0x46, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0xFF, 0xD9]);
  }

  // expect = what the scanner must say (tests use this too)
  const LIST = [
    { name: 'Jemputan_Kahwin.pdf.apk', expect: 'red', make: async () => weddingApk() },
    { name: 'Gambar_Parcel.jpg', expect: 'red', make: async () => parcelApk() },
    { name: 'Resit_Bayaran.pdf', expect: 'red', make: async () => receiptPdf() },
    { name: 'Fail_Penting.zip', expect: 'red', make: async () => lockedZip() },
    { name: 'Semak_Akaun.html', expect: 'red', make: async () => loginHtml() },
    { name: 'Surat_PDRM.pdf', expect: 'red', make: async () => hiddenJsPdf() },
    { name: 'Arkib_Dokumen.zip', expect: 'red', make: async () => nestedZip() },
    { name: 'Gambar_Raya.rar', expect: 'yellow', make: async () => fakeRar() },
    { name: 'Menu_Kenduri.pdf', expect: 'green', make: async () => cleanPdf() },
    { name: 'Foto_Raya.jpg', expect: 'green', make: cleanJpeg },
  ];

  async function all() { return Promise.all(LIST.map(async (s) => ({ name: s.name, expect: s.expect, bytes: await s.make() }))); }

  return { LIST, all, fakeApk, weddingApk, parcelApk, receiptPdf, hiddenJsPdf, fakeRar, nestedZip, lockedZip, loginHtml, cleanPdf, pdf };
});
