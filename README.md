# WhatsApp Web Threat Intelligence Scanner Extension

Manifest V3 Chrome/Edge extension for `https://web.whatsapp.com/*`.

It detects WhatsApp Web messages, extracts URLs, scans link/file indicators with threat intelligence APIs, and marks messages with one of these badges:

- `SAFE`
- `SUSPICIOUS`
- `DANGEROUS`
- `UNKNOWN`

## Current Build Scope

This build includes:

- WhatsApp Web content script + `MutationObserver`
- Flexible message detection selectors with fallback patterns
- URL extraction from message text
- Per-message badge injection (safe/suspicious/dangerous/unknown)
- Background service worker threat scan flow
- VirusTotal URL checks
- urlscan.io optional private URL sandbox submission
- Attachment scan button for accessible media (hash first)
- MD5, SHA-1, and SHA-256 hashing for file fingerprints
- VirusTotal file-hash lookup
- MetaDefender file hash/upload checks when configured
- Local static malware triage for risky extensions such as `.exe`, `.js`, `.bat`, `.ps1`, and double extensions like `.exe.db`
- Clickable per-message threat report showing threat intel, hashes, static analysis, and CIA triad mapping
- Popup InfoSec evidence panel for viva/demo explanation
- Optional upload of unknown files (when enabled)
- Popup dashboard with status, counters, quick toggles
- Options page for API keys and behavior settings
- Local cache + periodic cleanup alarm

## Project Structure

- `manifest.json`
- `content.js`
- `background.js`
- `popup.html`
- `popup.js`
- `options.html`
- `options.js`
- `styles.css`
- `README.md`

## Installation (Local / Unpacked)

1. Open Chrome/Edge and go to extensions page:
   - Chrome: `chrome://extensions`
   - Edge: `edge://extensions`
2. Enable **Developer Mode**.
3. Click **Load unpacked**.
4. Select this project folder.
5. Open `https://web.whatsapp.com/`.

## Configuration

Open extension **Options** and set:

- `VirusTotal API Key` (required for real scans)
- `urlscan.io API Key` (optional, used for sandbox report links)
- Auto scan links
- Auto scan files
- Auto upload unknown files
- Sandbox suspicious links
- Mark safe messages
- Cache retention window

Without API keys, URL/file reputation may remain `UNKNOWN`; local static extension triage still runs for visible file names.

## Viva / InfoSec Evidence

- **Cryptography:** files are fingerprinted with `MD5`, `SHA-1`, and `SHA-256`; SHA-256 is used as the main reputation lookup key.
- **Confidentiality:** message text and file bytes are not permanently stored; only verdict metadata, hashes, timestamps, and counters are cached.
- **Integrity:** hash values prove whether the scanned file bytes changed.
- **Availability:** background service worker, local cache, and timeout handling keep WhatsApp Web responsive.
- **Threat intelligence:** links and file hashes are checked with VirusTotal; URLs can be sandboxed with urlscan.io; files can be checked with MetaDefender.
- **Malware analysis:** risky file extensions and embedded double extensions are flagged immediately before cloud reputation is available.

## Security & Privacy Design

- API calls are performed in **background service worker**, not content script.
- Stored data is minimized:
  - Scan result
  - Risk level
  - Hash/URL cache keys
  - Timestamps
  - Aggregate counters
- No permanent storage of raw message text.
- No permanent storage of file bytes.
- Attachment scanning is hash-first; upload is optional and configurable.
- No `eval`, no remote code execution behavior.

## Known Limitations

1. **WhatsApp DOM changes:** selector updates may be required over time.
2. **Attachment access constraints:** some file/document bytes may not be accessible automatically due to browser/WhatsApp restrictions.
3. **VirusTotal upload size:** direct upload endpoint supports limited file sizes; large files may be rejected.
4. **API quotas/rate limits:** free API tiers can throttle scan frequency.
5. **Result latency:** fresh analysis may take extra polling time.

## Risk Classification Rules

- `malicious > 0` -> `DANGEROUS`
- `suspicious >= 2` -> `SUSPICIOUS`
- `malicious == 0` and `suspicious == 0` -> `SAFE`
- API failure / no data -> `UNKNOWN`

## Next Recommended Enhancements

1. Robust per-message ID strategy to avoid duplicate scans across virtualized chat rendering.
2. Dedicated badge popover UI with full engine breakdown and sandbox shortcut.
3. Better document/file extraction workflow for non-media WhatsApp attachments.
4. Optional exportable scan audit report (metadata only, no message content).
5. Unit tests for URL parsing, risk classification, cache expiry, and settings migrations.

## Enhanced Accuracy Update

This build adds a stronger local heuristic engine so the extension does not depend only on API reputation. The scanner now checks:

- URL shorteners and unresolved redirects
- raw IP links, non-HTTPS links, punycode/homograph indicators
- suspicious TLDs such as `.top`, `.xyz`, `.click`, `.download`, etc.
- brand impersonation patterns like fake Google/Microsoft/WhatsApp/PayPal style domains
- login, verify, account, OTP, password, wallet, bank, prize, claim and similar phishing keywords
- direct executable/script download links such as `.exe`, `.apk`, `.js`, `.ps1`, `.scr`, `.xll`, `.chm`, `.cpl`, `.reg`
- risky file names and double-extension tricks such as `report.pdf.exe` or `officeclicktorun.exe.db`
- image/media attachment fallback: if WhatsApp image bytes are not accessible automatically, the user can select the downloaded image/file and the extension will calculate hashes for reputation checking.

Important: this is still a risk-assistance tool. A `SAFE LOW RISK` result means no strong signal was found from the available sources. `UNKNOWN` means unverified, not safe.


## Final Enhancement Notes

### Built-in API Keys for Demo
The demo API keys from `helping api.txt` are already loaded as default settings, so the extension can start scanning without entering keys again. In a production system, API keys should be moved to a backend proxy instead of being stored inside extension files.

### Sandbox / Quarantine Download Workflow
The extension now uses a sandbox-assisted download workflow. WhatsApp downloads are redirected into a separate folder inside the browser Downloads directory:

`WhatsAppThreatScanner-Sandbox/`

This is a quarantine-style sandbox folder, not a full operating-system virtual machine. The extension does not execute files. It separates WhatsApp attachments first, warns the user, then the user can select the downloaded file for MD5, SHA-1, SHA-256 hashing, VirusTotal lookup/upload, and MetaDefender lookup/upload before opening it.

### Accuracy Improvements
The rule engine now checks more real-world phishing and malware indicators: shorteners, non-HTTPS links, raw IP URLs, punycode/homograph domains, suspicious TLDs, long domains, numeric domains, repeated hyphens, brand impersonation, credential keywords, direct executable download links, high-risk file extensions, and double-extension tricks.

### Viva Line
This project uses threat intelligence plus deterministic security heuristics. It is not a perfect truth machine; it is a risk-assistance system that reduces user risk before clicking links or opening WhatsApp attachments. Unknown means unverified, not safe.
