# Before You Open · 打开之前先检查

**Live:** https://kirakira0408.github.io/before-you-open/ (no login, works on a phone)

Got a file on WhatsApp — a wedding invitation, a parcel photo, a receipt? **Check it before you open it.**
Many recent WhatsApp hijacks and emptied bank accounts in Malaysia started with one tap on a file such as
`Jemputan_Kahwin.pdf.apk`. Before You Open reads the file **on your own device** and tells you, in 中文 / English /
Bahasa Melayu, whether it is dangerous, why, and what to do next.

> Hackathon theme: *Signal in the Noise* — a tool that helps someone **spot**, **understand** or **respond** to a security risk.

## Who it helps

People who get files from family groups, friends whose accounts may already be hijacked, “courier” or “police” numbers —
often older relatives who cannot tell an `.apk` from a `.pdf` and have never heard of “Accessibility permission”.

## Spot · Understand · Respond

| | What it does |
|---|---|
| **Spot** | Reads the file’s real type from its first bytes (not the name) and checks: disguised files (a “.jpg” that is really an APK), double extensions (`.pdf.apk`), hidden right-to-left characters in names, lure words (jemputan, parcel, saman, resit…), APK permissions read straight from the binary `AndroidManifest.xml` (including XAPK bundles), password-locked ZIPs with programs inside, PDF JavaScript / auto-actions / launch / risky links, Office macros and remote templates, HTML / SVG fake login pages. |
| **Understand** | Every finding has a plain-language “why it matters”. APK permissions are translated into what the app could do to you: *read your SMS → steal bank OTP*, *Accessibility → tap buttons for you*, *draw over apps → fake bank login*. |
| **Respond** | Step-by-step actions for “not opened yet” and “already installed” (airplane mode, turn off Accessibility, uninstall, call the bank from another phone, NSRC **997**, log out of WhatsApp Linked devices) plus WhatsApp hardening (two-step verification, never share the 6-digit code, turn off auto-download). |

Results: 🔴 dangerous · 🟡 suspicious · 🟢 no common danger signs found (clearly **not** a guarantee).
A SHA-256 fingerprint and an optional VirusTotal look-up link are shown — only the hash would leave the device, and only if the user taps it.

## Two steps: before downloading, before opening

**Downloading a file does not infect a phone — opening it does** (installing the APK, extracting the ZIP, opening the PDF).
And no app can see inside a WhatsApp file before it is downloaded: WhatsApp is end-to-end encrypted, so only the
receiver’s phone can unlock it. So Before You Open checks in two steps:

1. **Not downloaded yet → check the name.** WhatsApp shows the file name before download. Type it in; names like
   `Jemputan_Kahwin.pdf.apk`, hidden reverse-text names, `.apk`, `.exe`, `.xlsm`, `.zip` are flagged straight away.
2. **Downloaded, not opened → check the content.** Share the file from WhatsApp into the app (or pick it); the real
   type, APK permissions, ZIP contents and PDF scripts are checked without opening it.

## How people get files into it

- **Android:** open the site in Chrome → *Add to Home screen*. It installs as an app with a **share target**, so in WhatsApp you
  long-press a file → *Share* → *Before You Open*. The file goes straight into the checker without being opened.
- **Any phone:** *Choose files* → pick the WhatsApp file in the Files app.
- **Computer:** *Scan a whole folder* → pick the WhatsApp Desktop downloads folder to check everything at once.
- **Demo:** *Try demo files* generates 7 harmless fictional samples in the browser (5 dangerous, 2 clean).

## Honest limits

- A website **cannot silently watch the WhatsApp folder** — phones do not allow that. The user has to share or pick the file
  (one tap with the share target).
- Checks are **rule-based static analysis**, not an antivirus. It never runs the file. Hidden tricks it does handle:
  PDF names encoded as `#xx` (`/J#61vaScript`), JavaScript inside compressed PDF object streams, zips inside zips
  (two levels), and programs renamed `.jpg` inside a zip. What it can still miss: PDF tricks using exotic filters,
  an APK whose danger is in code rather than permissions, a brand-new `https` phishing domain, and zero-click
  exploits in images/videos (those need OS and WhatsApp updates).
- RAR / 7z and password-protected ZIP contents can’t be listed; they are reported as yellow / red warnings instead
  of being passed as green.
- Green means “none of the signs we check for”, not “safe”.

## Run locally

```powershell
node serve.js            # http://localhost:5175
node tests/scan.test.js  # 41 tests: ZIP/APK parsing, every demo sample, hidden PDF/zip tricks, false-alarm guard, name tricks, translations
node tools/make-icons.js # regenerates icons/ (pure Node, zlib)
node tools/make-test-files.js ..\test-files  # harmless VIRUS_TEST_* and CLEAN_TEST_* folder / zip / pdf for testing on a phone
```

No build step. Plain HTML/CSS/JS; open `index.html` through any static server.

## Files

| Path | Purpose |
|---|---|
| `js/zip.js` | Minimal ZIP reader (central directory, stored + deflate via `DecompressionStream`) and stored-ZIP writer for samples/tests |
| `js/axml.js` | Android binary XML (`AndroidManifest.xml`) parser + tiny encoder for samples/tests |
| `js/scan.js` | The rule engine: `analyze(name, bytes)` → level, real type, findings, APK permissions, links, SHA-256 |
| `js/samples.js` | Harmless fictional demo files generated in memory |
| `js/i18n.js` | 中文 / English / Bahasa Melayu text |
| `js/app.js`, `index.html`, `css/style.css` | UI |
| `sw.js`, `manifest.webmanifest` | PWA: offline + receive files shared from WhatsApp |

## Hackathon declarations

| Item | Declaration |
|---|---|
| Starter code / templates | **None.** Written from scratch during the hackathon. |
| Third-party libraries | **None.** No frameworks, no CDN, no npm packages. Only browser built-ins (`crypto.subtle`, `DecompressionStream`, Cache Storage) and Node built-ins for the dev server, tests and icon script. |
| AI tools | **Claude Code (Anthropic)** helped write the code, tests, translations and this README. The team chose the problem, reviewed and tested the result. Kiro was not used. |
| External services | None at runtime. The optional VirusTotal link opens virustotal.com with the file’s SHA-256 only when the user taps it. Hosted on GitHub Pages. |
| Data | All demo files are **fictional and harmless**, generated in the browser: the “APKs” contain only a manifest and a text placeholder (no code), the PDF script only shows an alert, and every link / form points to reserved test addresses (192.0.2.10, 198.51.100.7, RFC 5737) that can never reach a real server. No real malware, no real people, no real bank branding. |
| Privacy | Files never leave the device. No analytics, no cookies; only the language choice is saved in `localStorage`. |
