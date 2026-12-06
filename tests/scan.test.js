// Run: node tests/scan.test.js   (Node 18+)
const assert = require('assert');
const Zip = require('../js/zip.js');
const Axml = require('../js/axml.js');
const Scan = require('../js/scan.js');
const Samples = require('../js/samples.js');
const I18N = require('../js/i18n.js');

let pass = 0, fail = 0;
const queue = [];
const test = (name, fn) => queue.push([name, fn]);
const enc = (s) => new TextEncoder().encode(s);
const ids = (r) => r.findings.map((f) => f.id);

console.log('ZIP + APK manifest');
test('zip round-trip (stored)', async () => {
  const z = Zip.build([{ name: 'a.txt', data: 'hello' }, { name: '文件.pdf', data: '%PDF-1.4' }]);
  const l = Zip.list(z);
  assert.deepStrictEqual(l.map((e) => e.name), ['a.txt', '文件.pdf']);
  assert.strictEqual(new TextDecoder().decode(await Zip.read(z, l[0])), 'hello');
});
test('encrypted entries are flagged and not read', async () => {
  const z = Zip.build([{ name: 'x.exe', data: 'MZ', encrypted: true }]);
  const [e] = Zip.list(z);
  assert.strictEqual(e.encrypted, true);
  assert.strictEqual(await Zip.read(z, e), null);
});
test('binary manifest round-trip finds package + service permission', () => {
  const p = Axml.parse(Axml.encode({ package: 'com.demo', permissions: ['android.permission.READ_SMS'], services: [{ name: '.S', permission: 'android.permission.BIND_ACCESSIBILITY_SERVICE' }] }));
  assert.strictEqual(p.package, 'com.demo');
  assert.deepStrictEqual(p.permissions.map((x) => x.name), ['android.permission.READ_SMS', 'android.permission.BIND_ACCESSIBILITY_SERVICE']);
});
test('garbage does not throw', async () => {
  const junk = new Uint8Array(500).map((_, i) => (i * 31) & 255);
  Axml.parse(junk);
  junk.set([0x50, 0x4B, 0x03, 0x04]);
  await Scan.analyze('junk.zip', junk);
});

console.log('Demo samples');
for (const s of Samples.LIST) {
  test(`${s.name} -> ${s.expect}`, async () => {
    const r = await Scan.analyze(s.name, await s.make());
    assert.strictEqual(r.level, s.expect, ids(r).join(','));
    assert.match(r.sha256 || '', /^[0-9a-f]{64}$/);
  });
}
test('fake JPG is caught as a disguised APK with SMS + accessibility', async () => {
  const r = await Scan.analyze('Gambar_Parcel.jpg', await Samples.LIST[1].make());
  assert.strictEqual(r.realType, 'apk');
  assert.ok(ids(r).includes('disguised'));
  const groups = r.apk.groups.map((g) => g.group);
  assert.ok(groups.includes('sms') && groups.includes('accessibility'), groups.join(','));
});
test('locked zip lists the hidden .pdf.exe', async () => {
  const r = await Scan.analyze('Fail_Penting.zip', await Samples.LIST[3].make());
  assert.ok(ids(r).includes('zipEncrypted') && ids(r).includes('zipDanger'));
  assert.ok(r.entries.some((e) => e.name === 'Fail_Penting.pdf.exe' && e.encrypted));
});
test('PDF link to a raw http IP is flagged', async () => {
  const r = await Scan.analyze('Resit_Bayaran.pdf', await Samples.LIST[2].make());
  assert.ok(r.links[0].reasons.includes('http') && r.links[0].reasons.includes('ip'), JSON.stringify(r.links));
});
test('suspicious domains are flagged', () => {
  assert.ok(Scan.linkRisk('https://bank-verify.xyz/x').reasons.includes('tld'));
  assert.ok(Scan.linkRisk('https://bit.ly/abc').reasons.includes('short'));
  assert.deepStrictEqual(Scan.linkRisk('https://www.maybank2u.com.my/').reasons, []);
});
test('demo PDFs are well-formed (xref offsets point at objects)', async () => {
  for (const b of [Samples.receiptPdf(), Samples.cleanPdf()]) {
    const s = Buffer.from(b).toString('latin1');
    const start = Number(/startxref\n(\d+)/.exec(s)[1]);
    assert.ok(s.startsWith('xref', start));
    const offs = [...s.slice(start).matchAll(/(\d{10}) 00000 n/g)].map((m) => Number(m[1]));
    offs.forEach((o, i) => assert.ok(s.startsWith(`${i + 1} 0 obj`, o), 'obj ' + (i + 1)));
  }
});

console.log('Name tricks');
test('right-to-left override is caught and shows the real name', async () => {
  const r = await Scan.analyze('Invoice_‮fdp.apk', Samples.fakeApk('x.y', [], []));
  assert.strictEqual(r.level, 'red');
  assert.ok(ids(r).includes('bidi'));
});
test('double extension .pdf.exe', async () => {
  const r = await Scan.analyze('Surat.pdf.exe', enc('MZ not really'));
  assert.ok(ids(r).includes('doubleExt') && ids(r).includes('exeFile'));
});
test('script file by extension alone is red', async () => {
  assert.strictEqual((await Scan.analyze('update.vbs', enc('WScript.Echo 1'))).level, 'red');
});
test('real PDF named .pdf with no active content is green', async () => {
  assert.strictEqual((await Scan.analyze('menu.pdf', enc('%PDF-1.4\n%%EOF'))).level, 'green');
});
test('Office file with macros is red', async () => {
  const z = Zip.build([{ name: '[Content_Types].xml', data: '<Types/>' }, { name: 'word/vbaProject.bin', data: 'x' }]);
  const r = await Scan.analyze('Senarai_Gaji.docm', z);
  assert.strictEqual(r.level, 'red');
  assert.ok(ids(r).includes('macro'));
});
test('plain docx is green', async () => {
  const z = Zip.build([{ name: '[Content_Types].xml', data: '<Types/>' }, { name: 'word/document.xml', data: '<w:document/>' }]);
  assert.strictEqual((await Scan.analyze('Notes.docx', z)).level, 'green');
});
test('SVG with script is red', async () => {
  assert.strictEqual((await Scan.analyze('card.svg', enc('<svg xmlns="http://www.w3.org/2000/svg"><script>location="http://x.top"</script></svg>'))).level, 'red');
});

console.log('Hidden tricks (real-malware style)');
const zlib = require('zlib');
const pdfWith = (...parts) => { const bufs = parts.map((p) => (typeof p === 'string' ? Buffer.from(p, 'latin1') : Buffer.from(p))); return new Uint8Array(Buffer.concat(bufs)); };
test('RAR and 7z are yellow: cannot see inside', async () => {
  for (const [n, b] of [['x.rar', Samples.fakeRar()], ['y.7z', new Uint8Array([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4])]]) {
    const r = await Scan.analyze(n, b);
    assert.strictEqual(r.level, 'yellow', n);
    assert.ok(ids(r).includes('archiveOpaque'), n);
  }
});
test('PDF with #-encoded names (/J#61vaScript) is red and marked hidden', async () => {
  const r = await Scan.analyze('Surat_PDRM.pdf', Samples.hiddenJsPdf());
  assert.strictEqual(r.level, 'red');
  for (const id of ['pdfJs', 'pdfAuto', 'pdfObfuscated']) assert.ok(ids(r).includes(id), id + ' in ' + ids(r));
});
test('PDF hiding JavaScript inside a compressed object stream is red', async () => {
  const objs = zlib.deflateSync(Buffer.from('6 0 << /Type /Action /S /JavaScript /JS (app.alert(1)) /URI (http://192.0.2.10/x) >>', 'latin1'));
  const b = pdfWith('%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n9 0 obj << /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length ' + objs.length + ' >>\nstream\n', objs, '\nendstream\nendobj\n%%EOF');
  const r = await Scan.analyze('Notis.pdf', b);
  assert.strictEqual(r.level, 'red');
  assert.ok(ids(r).includes('pdfJs') && ids(r).includes('pdfObfuscated'), ids(r).join(','));
});
test('clean PDF full of random compressed image data stays green (no false alarms)', async () => {
  const rnd = new Uint8Array(3e6); for (let i = 0; i < rnd.length; i++) rnd[i] = (Math.imul(i, 2654435761) >>> 13) & 255;
  rnd.set([0x2F, 0x4A, 0x53, 0x20, 0x2F, 0x41, 0x41, 0x20], 5000); // "/JS /AA " inside binary data
  const b = pdfWith('%PDF-1.7\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n5 0 obj << /Type /XObject /Subtype /Image /Filter /FlateDecode /Length ' + rnd.length + ' >>\nstream\n', rnd, '\nendstream\nendobj\n%%EOF');
  const r = await Scan.analyze('Brosur.pdf', b);
  assert.strictEqual(r.level, 'green', ids(r).join(','));
});
test('zip inside a zip: hidden .exe is found, with its path', async () => {
  const r = await Scan.analyze('Arkib_Dokumen.zip', Samples.nestedZip());
  assert.strictEqual(r.level, 'red');
  const f = r.findings.find((x) => x.id === 'zipDanger');
  assert.match(f.values.names, /Lampiran\.zip › Surat_Saman\.pdf\.exe/);
});
test('“photo” inside a zip that is really an APK is found', async () => {
  const r = await Scan.analyze('Arkib_Dokumen.zip', Samples.nestedZip());
  assert.match(r.findings.find((x) => x.id === 'zipDanger').values.names, /Foto_Kemalangan\.jpg \(APK\)/);
});
test('zip of ordinary files (incl. a docx and nested clean zip) stays green', async () => {
  const docx = Zip.build([{ name: '[Content_Types].xml', data: '<Types/>' }, { name: 'word/document.xml', data: '<w:document/>' }]);
  const inner = Zip.build([{ name: 'a.txt', data: 'hello' }]);
  const z = Zip.build([{ name: 'Menu.pdf', data: Samples.cleanPdf() }, { name: 'Senarai.docx', data: docx }, { name: 'lama.zip', data: inner }, { name: 'Nota.txt', data: 'hi' }]);
  assert.strictEqual((await Scan.analyze('Fail.zip', z)).level, 'green');
});

console.log('Name only (before downloading)');
test('name check: dangerous names are red', () => {
  for (const n of ['Jemputan_Kahwin.pdf.apk', 'Gambar_Parcel.apk', 'Invoice_‮fdp.apk', 'Resit.pdf.exe', 'update.vbs', 'Gaji.xlsm']) assert.strictEqual(Scan.analyzeName(n).level, 'red', n);
});
test('name check: archives and web pages are yellow', () => {
  for (const n of ['Fail_Penting.zip', 'Gambar.rar', 'Semak_Akaun.html']) assert.strictEqual(Scan.analyzeName(n).level, 'yellow', n);
});
test('name check: ordinary names are green', () => {
  for (const n of ['Menu_Kenduri.pdf', 'IMG-20261206-WA0001.jpg', 'Senarai.docx', 'VID-20261206.mp4']) assert.strictEqual(Scan.analyzeName(n).level, 'green', n);
});
test('name check: double extension says what it pretends to be', () => {
  const f = Scan.analyzeName('Jemputan_Kahwin.pdf.apk').findings.find((x) => x.id === 'doubleExt');
  assert.deepStrictEqual(f.values, { fake: 'pdf', real: 'apk' });
});

console.log('Translations');
const findingIds = ['archiveOpaque', 'pdfObfuscated', 'archiveName', 'unknownExt', 'bidi', 'doubleExt', 'spaces', 'disguised', 'mismatch', 'apkFile', 'exeFile', 'scriptFile', 'lnkFile', 'diskFile', 'lure', 'apkPerms', 'apkUnreadable', 'zipDanger', 'zipEncrypted', 'macro', 'embedded', 'remoteTemplate', 'pdfJs', 'pdfLaunch', 'pdfEmbedded', 'pdfAuto', 'pdfSubmit', 'badLinks', 'links', 'pdfCompressed', 'htmlFile', 'htmlPassword', 'htmlForm', 'svgScript', 'obfuscated', 'redirect'];
test('scan.js only emits translated finding ids', () => {
  const src = require('fs').readFileSync(require('path').join(__dirname, '../js/scan.js'), 'utf8');
  const used = [...src.matchAll(/add\('(\w+)'/g)].map((m) => m[1]);
  for (const id of used) assert.ok(findingIds.includes(id), id);
});
for (const lang of ['zh', 'en', 'ms']) {
  test(`${lang} complete`, () => {
    for (const k of Object.keys(I18N.ui.en)) assert.ok(I18N.ui[lang][k], 'ui.' + k);
    for (const id of findingIds) assert.ok(I18N.findings[lang][id] && I18N.findings[lang][id].title && I18N.findings[lang][id].why, 'findings.' + id);
    for (const k of Object.keys(I18N.perms.en)) assert.ok(I18N.perms[lang][k], 'perms.' + k);
    for (const k of Object.keys(I18N.types.en)) assert.ok(I18N.types[lang][k], 'types.' + k);
  });
}

(async () => {
  for (const [name, fn] of queue) {
    try { await fn(); pass++; console.log('  ok   ' + name); }
    catch (e) { fail++; console.log('  FAIL ' + name + '\n       ' + (e.stack || e.message).split('\n').slice(0, 3).join('\n       ')); }
  }
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
