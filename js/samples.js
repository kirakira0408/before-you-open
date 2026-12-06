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

  function receiptPdf() {
    return enc([
      '%PDF-1.7',
      '% Demo sample made by Before You Open. Harmless: the script below only shows an alert.',
      '1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >> endobj',
      '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
      '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Annots [5 0 R] >> endobj',
      '4 0 obj << /Type /Action /S /JavaScript /JS (app.alert\\("Demo only"\\);) >> endobj',
      '5 0 obj << /Type /Annot /Subtype /Link /Rect [20 20 280 60] /A << /S /URI /URI (http://bank-verify-demo.xyz/login) >> >> endobj',
      'trailer << /Root 1 0 R >>',
      '%%EOF',
    ].join('\n'));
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
      '<form action="http://akaun-semak-demo.top/submit" method="post"><input name="u" placeholder="ID"><input type="password" name="p"><button>Log masuk</button></form>' +
      '<script>var x = atob("ZGVtbw==");</script></body></html>');
  }

  function cleanPdf() {
    return enc(['%PDF-1.4', '% Demo: a plain one-page menu. Nothing active inside.',
      '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
      '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
      '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] >> endobj',
      'trailer << /Root 1 0 R >>', '%%EOF'].join('\n'));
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
    { name: 'Menu_Kenduri.pdf', expect: 'green', make: async () => cleanPdf() },
    { name: 'Foto_Raya.jpg', expect: 'green', make: cleanJpeg },
  ];

  async function all() { return Promise.all(LIST.map(async (s) => ({ name: s.name, expect: s.expect, bytes: await s.make() }))); }

  return { LIST, all, fakeApk };
});
