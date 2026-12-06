/*
 * Before You Open — static file checks. Nothing is uploaded; nothing is executed.
 * analyze(name, bytes) -> Promise<{ level, realType, claimed, findings, apk, entries, links, sha256 }>
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory(require('./zip.js'), require('./axml.js'));
  else root.Scan = factory(root.Zip, root.Axml);
})(typeof self !== 'undefined' ? self : this, function (Zip, Axml) {
  'use strict';

  const latin1 = (u8, max) => { let s = ''; const n = Math.min(u8.length, max || u8.length); for (let i = 0; i < n; i += 8192) s += String.fromCharCode.apply(null, u8.subarray(i, Math.min(n, i + 8192))); return s; };
  const at = (u8, off, sig) => sig.every((b, i) => u8[off + i] === b);
  const str = (u8, off, s) => [...s].every((c, i) => u8[off + i] === c.charCodeAt(0));

  // ---------- file families ----------
  const EXT_FAMILY = {
    jpg: 'image', jpeg: 'image', png: 'image', gif: 'image', webp: 'image', heic: 'image', heif: 'image', bmp: 'image',
    mp4: 'video', mov: 'video', '3gp': 'video', mkv: 'video', avi: 'video', webm: 'video',
    mp3: 'audio', m4a: 'audio', ogg: 'audio', opus: 'audio', aac: 'audio', wav: 'audio',
    pdf: 'pdf', txt: 'text', csv: 'text', vcf: 'text',
    doc: 'office', docx: 'office', docm: 'office', xls: 'office', xlsx: 'office', xlsm: 'office', ppt: 'office', pptx: 'office', pptm: 'office',
    zip: 'archive', rar: 'archive', '7z': 'archive',
    apk: 'apk', xapk: 'apk', apks: 'apk', apkm: 'apk',
    exe: 'exe', scr: 'exe', com: 'exe', msi: 'exe', dll: 'exe', pif: 'exe', cpl: 'exe',
    bat: 'script', cmd: 'script', ps1: 'script', vbs: 'script', vbe: 'script', js: 'script', jse: 'script', wsf: 'script', hta: 'script', sh: 'script', jar: 'script',
    lnk: 'shortcut', iso: 'disk', img: 'disk', vhd: 'disk',
    html: 'html', htm: 'html', shtml: 'html', svg: 'html', xhtml: 'html',
  };
  const DANGEROUS = new Set(['apk', 'exe', 'script', 'shortcut']);
  const HARMLESS_LOOKING = new Set(['image', 'video', 'audio', 'pdf', 'text', 'office']);

  // Returns { id, family }
  async function detectType(u8, entries) {
    if (Zip.isZip(u8)) {
      const names = (entries || []).map((e) => e.name);
      if (names.includes('AndroidManifest.xml')) return { id: 'apk', family: 'apk' };
      if (names.some((n) => /\.apk$/i.test(n)) && (names.includes('manifest.json') || names.includes('toc.pb') || names.every((n) => /\.(apk|json|png|pb|obb)$/i.test(n) || n.endsWith('/')))) return { id: 'xapk', family: 'apk' };
      if (names.includes('[Content_Types].xml')) return { id: 'office', family: 'office' };
      return { id: 'zip', family: 'archive' };
    }
    if (str(u8, 0, '%PDF')) return { id: 'pdf', family: 'pdf' };
    if (str(u8, 0, 'MZ')) return { id: 'exe', family: 'exe' };
    if (at(u8, 0, [0x7F, 0x45, 0x4C, 0x46])) return { id: 'elf', family: 'exe' };
    if (at(u8, 0, [0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0])) return { id: 'lnk', family: 'shortcut' };
    if (at(u8, 0, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])) return { id: 'ole', family: 'office' };
    if (at(u8, 0, [0xFF, 0xD8, 0xFF])) return { id: 'jpeg', family: 'image' };
    if (at(u8, 0, [0x89, 0x50, 0x4E, 0x47])) return { id: 'png', family: 'image' };
    if (str(u8, 0, 'GIF8')) return { id: 'gif', family: 'image' };
    if (str(u8, 0, 'RIFF') && str(u8, 8, 'WEBP')) return { id: 'webp', family: 'image' };
    if (str(u8, 0, 'RIFF') && str(u8, 8, 'WAVE')) return { id: 'audio', family: 'audio' };
    if (str(u8, 4, 'ftyp')) {
      const brand = latin1(u8.subarray(8, 24));
      return /heic|heix|mif1|msf1|avif/.test(brand) ? { id: 'heic', family: 'image' } : /M4A/.test(brand) ? { id: 'audio', family: 'audio' } : { id: 'video', family: 'video' };
    }
    if (str(u8, 0, 'ID3') || (u8[0] === 0xFF && (u8[1] & 0xE0) === 0xE0) || str(u8, 0, 'OggS')) return { id: 'audio', family: 'audio' };
    if (str(u8, 0, 'Rar!') || at(u8, 0, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])) return { id: 'archive', family: 'archive' };
    if (u8.length > 0x8006 && str(u8, 0x8001, 'CD001')) return { id: 'iso', family: 'disk' };
    // text-ish?
    const head = latin1(u8, 4096);
    const printable = head.length ? [...head].filter((c) => { const k = c.charCodeAt(0); return k === 9 || k === 10 || k === 13 || (k >= 32 && k < 127) || k >= 160; }).length / head.length : 0;
    if (printable > 0.9) {
      if (/<svg[\s>]/i.test(head)) return { id: 'svg', family: 'html' };
      if (/<!doctype html|<html[\s>]|<script[\s>]|<form[\s>]|<iframe[\s>]/i.test(head)) return { id: 'html', family: 'html' };
      return { id: 'text', family: 'text' };
    }
    return { id: 'unknown', family: 'unknown' };
  }

  // ---------- name tricks ----------
  const BIDI = /[‪-‮⁦-⁩‎‏]/g;
  const LURES = /jemputan|kahwin|undangan|invitation|invite|wedding|kenduri|parcel|poslaju|pos laju|j&t|delivery|tracking|saman|polis|pdrm|lhdn|cukai|bantuan|resit|receipt|invoice|payment|bayaran|gambar|photo|foto|video|lagu|bank|maybank|cimb|kwsp|epf|cv|resume|tawaran|offer|请柬|喜帖|婚礼|包裹|快递|罚单|收据|发票|照片|视频|银行/i;

  function extOf(name) { const m = /\.([a-z0-9]{1,5})\s*$/i.exec(name.replace(BIDI, '')); return m ? m[1].toLowerCase() : ''; }

  // ---------- APK permission meaning ----------
  const PERM_GROUP = {
    READ_SMS: 'sms', RECEIVE_SMS: 'sms', RECEIVE_MMS: 'sms', RECEIVE_WAP_PUSH: 'sms', SEND_SMS: 'smsSend',
    BIND_ACCESSIBILITY_SERVICE: 'accessibility', SYSTEM_ALERT_WINDOW: 'overlay',
    BIND_NOTIFICATION_LISTENER_SERVICE: 'notif', REQUEST_INSTALL_PACKAGES: 'install',
    READ_CONTACTS: 'contacts', WRITE_CONTACTS: 'contacts', GET_ACCOUNTS: 'contacts',
    CALL_PHONE: 'calls', READ_CALL_LOG: 'calls', WRITE_CALL_LOG: 'calls', ANSWER_PHONE_CALLS: 'calls', PROCESS_OUTGOING_CALLS: 'calls',
    BIND_DEVICE_ADMIN: 'admin', QUERY_ALL_PACKAGES: 'apps', RECEIVE_BOOT_COMPLETED: 'boot',
    CAMERA: 'camera', RECORD_AUDIO: 'mic', ACCESS_FINE_LOCATION: 'location', ACCESS_COARSE_LOCATION: 'location', ACCESS_BACKGROUND_LOCATION: 'location',
    READ_PHONE_STATE: 'phone', READ_PHONE_NUMBERS: 'phone', REQUEST_IGNORE_BATTERY_OPTIMIZATIONS: 'background', FOREGROUND_SERVICE: 'background', WAKE_LOCK: 'background',
    READ_EXTERNAL_STORAGE: 'files', WRITE_EXTERNAL_STORAGE: 'files', MANAGE_EXTERNAL_STORAGE: 'files', READ_MEDIA_IMAGES: 'files',
    INTERNET: 'internet',
  };
  const GROUP_SEV = {
    sms: 'high', smsSend: 'high', accessibility: 'high', overlay: 'high', notif: 'high', calls: 'high', admin: 'high',
    install: 'medium', contacts: 'medium', apps: 'medium', camera: 'medium', mic: 'medium', location: 'medium', files: 'medium',
    boot: 'low', background: 'low', phone: 'low', internet: 'low',
  };
  const SEV_RANK = { high: 3, medium: 2, low: 1 };

  function permGroups(perms) {
    const groups = new Map();
    for (const p of perms) {
      const short = p.name.replace(/^.*\.permission\./, '');
      const g = PERM_GROUP[short];
      if (!g) continue;
      if (!groups.has(g)) groups.set(g, { group: g, severity: GROUP_SEV[g], perms: [] });
      if (!groups.get(g).perms.includes(short)) groups.get(g).perms.push(short);
    }
    return [...groups.values()].sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]);
  }

  // ---------- links ----------
  const SHORT = /^(bit\.ly|tinyurl\.com|t\.co|s\.id|cutt\.ly|rb\.gy|is\.gd|shorturl\.at|tiny\.cc|ow\.ly|goo\.gl|t\.ly|wa\.link)$/i;
  const BAD_TLD = /\.(xyz|top|site|online|click|vip|live|icu|buzz|club|tk|ml|ga|cf|gq|pw|shop|link|cc|ws)$/i;
  function linkRisk(url) {
    const host = (url.replace(/^[a-z]+:\/\//i, '').split(/[\/?#:]/)[0] || '').toLowerCase().replace(/^www\./, '');
    const reasons = [];
    if (/^http:/i.test(url)) reasons.push('http');
    if (SHORT.test(host)) reasons.push('short');
    if (BAD_TLD.test(host)) reasons.push('tld');
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) reasons.push('ip');
    if (/\.apk(\?|#|$)/i.test(url)) reasons.push('apk');
    return { url, host, reasons };
  }

  // ---------- main ----------
  async function analyze(name, input) {
    const u8 = input instanceof Uint8Array ? input : new Uint8Array(input);
    const findings = [];
    const add = (id, severity, values) => { if (!findings.some((f) => f.id === id)) findings.push({ id, severity, values: values || {} }); };
    const res = { name, size: u8.length, findings, apk: null, entries: null, links: [], sha256: null };

    const zipEntries = Zip.isZip(u8) ? Zip.list(u8) || [] : null;
    const real = await detectType(u8, zipEntries);
    const ext = extOf(name);
    const claimed = EXT_FAMILY[ext] || (ext ? 'other' : 'none');
    res.realType = real.id; res.realFamily = real.family; res.claimed = claimed; res.ext = ext;

    // --- name tricks
    if (BIDI.test(name)) { BIDI.lastIndex = 0; add('bidi', 'high', { real: name.replace(BIDI, '⟲') }); }
    BIDI.lastIndex = 0;
    const clean = name.replace(BIDI, '');
    const dbl = /\.(pdf|jpe?g|png|gif|heic|docx?|xlsx?|pptx?|mp4|mp3|txt|zip)\s*\.([a-z0-9]{2,5})\s*$/i.exec(clean);
    if (dbl && DANGEROUS.has(EXT_FAMILY[dbl[2].toLowerCase()])) add('doubleExt', 'high', { fake: dbl[1], real: dbl[2] });
    if (/\s{5,}\S*\.[a-z0-9]{1,5}\s*$/i.test(clean)) add('spaces', 'medium', {});

    // --- disguise: name says harmless, content is dangerous
    if (HARMLESS_LOOKING.has(claimed) && DANGEROUS.has(real.family)) add('disguised', 'high', { claimed, real: real.id });
    else if (claimed !== 'none' && claimed !== 'other' && real.family !== 'unknown' && real.family !== 'text' && claimed !== real.family && !(claimed === 'archive' && real.family === 'office')) {
      add('mismatch', 'medium', { claimed, real: real.id });
    }

    // --- dangerous kinds of file
    const fam = DANGEROUS.has(real.family) ? real.family : DANGEROUS.has(claimed) ? claimed : null;
    if (fam === 'apk') add('apkFile', 'high', {});
    if (fam === 'exe') add('exeFile', 'high', {});
    if (fam === 'script') add('scriptFile', 'high', { ext });
    if (fam === 'shortcut') add('lnkFile', 'high', {});
    if (real.family === 'disk' || claimed === 'disk') add('diskFile', 'medium', {});
    const lure = LURES.exec(clean);
    if (lure && (fam || findings.some((f) => f.severity === 'high'))) add('lure', 'medium', { word: lure[0] });

    // --- APK / XAPK internals
    if (real.id === 'apk' || real.id === 'xapk') {
      const perms = [];
      let pkg = null, readable = false;
      const readManifest = async (zipBytes, list) => {
        const m = list.find((e) => e.name === 'AndroidManifest.xml');
        if (!m) return;
        const b = await Zip.read(zipBytes, m, 8 * 1024 * 1024);
        if (!b) return;
        const p = Axml.parse(b);
        if (p.ok) { readable = true; pkg = pkg || p.package; perms.push(...p.permissions); }
      };
      if (real.id === 'apk') await readManifest(u8, zipEntries);
      else {
        for (const e of zipEntries.filter((x) => /\.apk$/i.test(x.name)).slice(0, 6)) {
          const inner = await Zip.read(u8, e, 60 * 1024 * 1024);
          if (inner && Zip.isZip(inner)) await readManifest(inner, Zip.list(inner) || []);
        }
      }
      const groups = permGroups(perms);
      res.apk = { package: pkg, groups, count: perms.length, readable };
      const top = groups.length ? groups[0].severity : null;
      if (groups.length) add('apkPerms', top === 'high' ? 'high' : top === 'medium' ? 'medium' : 'low', { n: groups.filter((g) => g.severity !== 'low').length });
      if (!readable) add('apkUnreadable', 'medium', {});
    }

    // --- archives & office documents
    if (zipEntries && real.id !== 'apk' && real.id !== 'xapk') {
      res.entries = zipEntries.slice(0, 40).map((e) => ({ name: e.name, size: e.size, encrypted: e.encrypted }));
      const bad = zipEntries.filter((e) => DANGEROUS.has(EXT_FAMILY[extOf(e.name)]) || /\.(pdf|jpe?g|png|docx?)\s*\.(apk|exe|scr|bat|js|vbs|lnk|hta)$/i.test(e.name));
      const encrypted = zipEntries.some((e) => e.encrypted);
      if (bad.length) add('zipDanger', 'high', { names: bad.slice(0, 5).map((e) => e.name).join(', ') });
      if (encrypted) add('zipEncrypted', bad.length ? 'high' : 'medium', {});
      if (real.id === 'office') {
        if (zipEntries.some((e) => /vbaProject\.bin$/i.test(e.name)) || /^(docm|xlsm|pptm)$/.test(ext)) add('macro', 'high', {});
        if (zipEntries.some((e) => /oleObject|activeX/i.test(e.name))) add('embedded', 'medium', {});
        for (const e of zipEntries.filter((x) => /\.rels$/i.test(x.name)).slice(0, 30)) {
          const b = await Zip.read(u8, e, 512 * 1024);
          const txt = b ? latin1(b) : '';
          const m = /Target="(https?:\/\/[^"]+)"[^>]*TargetMode="External"|TargetMode="External"[^>]*Target="(https?:\/\/[^"]+)"/i.exec(txt);
          if (m && /attachedTemplate|oleObject|frame|externalLink/i.test(txt)) { add('remoteTemplate', 'high', { url: m[1] || m[2] }); break; }
        }
      }
    }
    if (real.id === 'ole') {
      const t = latin1(u8, 20 * 1024 * 1024);
      if (/_VBA_PROJECT|Attribute VB_|VBA\b.{0,40}Module/i.test(t) || /^(docm|xlsm)$/.test(ext)) add('macro', 'high', {});
      if (ext === 'msi') add('exeFile', 'high', {});
    }

    // --- PDF
    if (real.id === 'pdf') {
      const t = latin1(u8, 20 * 1024 * 1024);
      if (/\/(JavaScript|JS)\b/.test(t)) add('pdfJs', 'high', {});
      if (/\/Launch\b/.test(t)) add('pdfLaunch', 'high', {});
      if (/\/EmbeddedFile\b/.test(t)) add('pdfEmbedded', 'medium', {});
      if (/\/(OpenAction|AA)\b/.test(t)) add('pdfAuto', 'medium', {});
      if (/\/SubmitForm\b/.test(t)) add('pdfSubmit', 'medium', {});
      const re = /\/URI\s*\(([^)]{4,400})\)/g;
      let m;
      while ((m = re.exec(t)) && res.links.length < 20) res.links.push(linkRisk(m[1]));
      const risky = res.links.filter((l) => l.reasons.length);
      if (risky.length) add('badLinks', 'high', { n: risky.length });
      else if (res.links.length) add('links', 'low', { n: res.links.length });
      if (/\/ObjStm\b|\/FlateDecode\b/.test(t) && !findings.some((f) => f.id.startsWith('pdf'))) add('pdfCompressed', 'low', {});
    }

    // --- HTML / SVG files (fake login pages)
    if (real.family === 'html' || claimed === 'html') {
      const t = latin1(u8, 5 * 1024 * 1024);
      add('htmlFile', 'medium', {});
      if (/type\s*=\s*["']?password/i.test(t)) add('htmlPassword', 'high', {});
      const fa = /<form[^>]+action\s*=\s*["']?(https?:\/\/[^"'\s>]+)/i.exec(t);
      if (fa) add('htmlForm', 'high', { url: fa[1] });
      if (real.id === 'svg' && /<script|on(load|click|mouseover)\s*=/i.test(t)) add('svgScript', 'high', {});
      if (/atob\s*\(|eval\s*\(|unescape\s*\(|String\.fromCharCode|document\.write\s*\(/i.test(t)) add('obfuscated', 'medium', {});
      if (/http-equiv\s*=\s*["']?refresh|window\.location|location\.href\s*=|location\.replace/i.test(t)) add('redirect', 'medium', {});
    }

    // --- fingerprint (only this hash may ever leave the device, and only if the user clicks)
    try {
      const h = await crypto.subtle.digest('SHA-256', u8);
      res.sha256 = [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
    } catch (e) { res.sha256 = null; }

    findings.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]);
    const top = findings.length ? findings[0].severity : null;
    res.level = top === 'high' ? 'red' : top === 'medium' ? 'yellow' : 'green';
    return res;
  }

  // ---------- name only (before downloading: WhatsApp shows the name, not the content) ----------
  function analyzeName(rawName) {
    const name = String(rawName || '').trim();
    const findings = [];
    const add = (id, severity, values) => { if (!findings.some((f) => f.id === id)) findings.push({ id, severity, values: values || {} }); };
    BIDI.lastIndex = 0;
    if (BIDI.test(name)) add('bidi', 'high', { real: name.replace(BIDI, '⟲') });
    BIDI.lastIndex = 0;
    const clean = name.replace(BIDI, '');
    const dbl = /\.(pdf|jpe?g|png|gif|heic|docx?|xlsx?|pptx?|mp4|mp3|txt|zip)\s*\.([a-z0-9]{2,5})\s*$/i.exec(clean);
    if (dbl && DANGEROUS.has(EXT_FAMILY[dbl[2].toLowerCase()])) add('doubleExt', 'high', { fake: dbl[1], real: dbl[2] });
    if (/\s{5,}\S*\.[a-z0-9]{1,5}\s*$/i.test(clean)) add('spaces', 'medium', {});
    const ext = extOf(clean);
    const fam = EXT_FAMILY[ext] || (ext ? 'other' : 'none');
    if (fam === 'apk') add('apkFile', 'high', {});
    if (fam === 'exe') add('exeFile', 'high', {});
    if (fam === 'script') add('scriptFile', 'high', { ext });
    if (fam === 'shortcut') add('lnkFile', 'high', {});
    if (fam === 'disk') add('diskFile', 'medium', {});
    if (fam === 'html') add('htmlFile', 'medium', {});
    if (/^(docm|xlsm|pptm)$/.test(ext)) add('macro', 'high', {});
    if (fam === 'archive') add('archiveName', 'medium', { ext });
    if (fam === 'other' || fam === 'none') add('unknownExt', 'low', {});
    const lure = LURES.exec(clean);
    if (lure && findings.some((f) => f.severity === 'high')) add('lure', 'medium', { word: lure[0] });
    findings.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]);
    const top = findings.length ? findings[0].severity : null;
    return { name, nameOnly: true, ext, claimed: fam, findings, level: top === 'high' ? 'red' : top === 'medium' ? 'yellow' : 'green' };
  }

  return { analyze, analyzeName, detectType, extOf, permGroups, linkRisk };
});
