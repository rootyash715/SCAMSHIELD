# ScamShield – Phase 1 (Browser Extension)

**ScamShield** is a modular Chromium Manifest V3 security extension designed to protect users against phishing sites, scam websites, fake login pages, fraudulent payment links, and malicious redirect destinations using local dynamic Declarative Net Request (DNR) rules and deterministic URL risk heuristics.

Phase 1 operates **100% locally** with zero backend servers, databases, external APIs, or API keys.

---

## Folder Structure

```text
ScamShield/
├── manifest.json
├── background/
│   └── service-worker.js
├── blocking/
│   ├── rules-manager.js
│   └── block-controller.js
├── detection/
│   ├── url-normalizer.js
│   └── risk-scorer.js
├── popup/
│   ├── popup.html
│   ├── popup.css
│   └── popup.js
├── warning/
│   ├── blocked.html
│   ├── blocked.css
│   └── blocked.js
├── options/
│   ├── settings.html
│   ├── settings.css
│   └── settings.js
├── rules/
│   └── default-rules.json
├── assets/
│   └── icons/
│       ├── icon16.png
│       ├── icon48.png
│       └── icon128.png
├── README.md
└── .gitignore
```

---

## Security & Architecture Highlights

1. **Dynamic DNR Redirect Engine (`blocking/rules-manager.js`)**
   - Uses `chrome.declarativeNetRequest.updateDynamicRules()` with `requestDomains` for DNS hostnames (blocking the domain and its subdomains cleanly without matching unrelated domains) and anchored `urlFilter` for IPv4/IPv6 literals.
   - Always constructs warning page destinations with `chrome.runtime.getURL('warning/blocked.html')` and validates the resulting origin so no arbitrary URL can ever be injected as a redirect target.
   - Maintains deterministic, collision-free positive integer rule IDs (`>= 1000`) and respects browser DNR limits (`MAX_NUMBER_OF_DYNAMIC_RULES`).

2. **URL Normalization & Risk Scoring (`detection/url-normalizer.js`, `detection/risk-scorer.js`)**
   - Normalizes uppercase domains, trailing dots, Punycode/IDNs, IPv4/IPv6 literals, URL encoding, ports, and subdomains; rejects non-HTTP(S) schemes (`javascript:`, `data:`, `file:`, etc.).
   - Includes `getRegistrableDomain(hostname)` with an extensible Public Suffix provider hook for Phase 2/3.
   - Deterministic Phase 1 heuristic scorer (`phase1-heuristic-v1`) evaluates local blocklist matches, IP hosts, Punycode domains, `@` userinfo obfuscation, deep subdomain nesting, excessive hyphens, and suspicious keywords without claiming to be a trained AI model and without auto-blocking legitimate sites.

3. **Zero-Trust Warning Page (`warning/blocked.html`, `warning/blocked.js`)**
   - Never trusts URL query parameters directly for rendering or redirects.
   - Verifies any `domain`/`ruleId` hint against `chrome.storage.local` via `GET_BLOCK_DETAILS` in the background service worker.
   - Renders all dynamic text exclusively via `textContent` (never `innerHTML`), and disables bypass in Phase 1.

4. **Event-Driven Service Worker & Message Validation (`background/service-worker.js`)**
   - Serializes storage and DNR updates to eliminate race conditions.
   - Recovers dynamic DNR rules automatically on extension install/update, browser startup, service worker wakeups, and 15-minute `chrome.alarms` integrity checks.
   - Enforces `sender.id === chrome.runtime.id` and an explicit `ALLOWED_ACTIONS` allowlist; rejects raw DNR rule payloads from any sender.

5. **Permission & Browser Compatibility Notes**
   - **Permissions used**: `storage`, `tabs`, `declarativeNetRequest`, `alarms`.
   - **Host permissions (`http://*/*`, `https://*/*`)**: Required by Chromium Manifest V3 so `declarativeNetRequest` `redirect` rules can redirect blocked `main_frame` navigations to `warning/blocked.html`. Without host access for the matched URLs, Chromium silently skips `redirect` actions (while `block` actions do not require host access). ScamShield injects **no content scripts** and never inspects page DOM content.
   - **Browser-specific notes**: In Chrome, Edge, Brave, and Opera, `chrome://newtab/` may map to browser-specific new tab aliases (`edge://newtab`, etc.); the "Return to Safety" handler automatically falls back to `about:blank` if `chrome://newtab/` is rejected.

---

## Installation Instructions

### Option A: Google Chrome
1. Open Chrome and navigate to `chrome://extensions/`.
2. Enable **Developer mode** (toggle in the top-right corner).
3. Click **Load unpacked**.
4. Select the `ScamShield` folder (`.../ScamShield`).
5. Click the Extensions puzzle icon in the toolbar and pin **ScamShield**.
6. Test the reserved domain by opening a new tab and visiting:
   `http://scamshield-test.invalid/`
7. Confirm the browser redirects to `warning/blocked.html` displaying `scamshield-test.invalid`.
8. Check `chrome://extensions/` -> **Errors** (on the ScamShield card) to verify zero manifest or runtime errors.
9. After editing any source file, click the **Reload** circular arrow icon on the ScamShield card in `chrome://extensions/`.

### Option B: Microsoft Edge
1. Open Edge and navigate to `edge://extensions/`.
2. Enable **Developer mode** (left sidebar toggle).
3. Click **Load unpacked** and select the `ScamShield` folder.
4. Pin **ScamShield** from the Extensions toolbar button and test `http://scamshield-test.invalid/`.

### Option C: Brave
1. Open Brave and navigate to `brave://extensions/`.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `ScamShield` folder.
4. Pin **ScamShield** and test `http://scamshield-test.invalid/`.

---

## Phase 1 Testing Checklist

| # | Test Case | Steps & Expected Result |
|---|-----------|-------------------------|
| 1 | Extension installation | Load unpacked in `chrome://extensions/`; verify zero manifest/service-worker errors and `scamshield-test.invalid` initialized from `rules/default-rules.json`. |
| 2 | Popup loading | Click ScamShield icon; verify dark theme UI renders, status shows `PROTECTED`, Blocked Domains = `1`, DNR Rules = `1 DNR Rules`. |
| 3 | Protection toggle | Toggle Protection OFF; badge displays `OFF`, status shows `PAUSED`, DNR Rules = `0 DNR Rules`. Toggle back ON -> `1 DNR Rules`. |
| 4 | Add blocked domain | Enter `phishing-demo.invalid` in Local Blocklist and click **Add**; appears under Custom Blocked Domains and DNR count increments. |
| 5 | Remove blocked domain | Click **Remove** next to `phishing-demo.invalid` (and test removing `scamshield-test.invalid`); entry and DNR rule are removed immediately. |
| 6 | Block reserved test domain | With `scamshield-test.invalid` active, navigate to `http://scamshield-test.invalid/`. |
| 7 | Redirect to warning page | Confirm browser redirects to `chrome-extension://<id>/warning/blocked.html?...` instead of loading external DNS. |
| 8 | Display correct hostname | Confirm warning page shows `scamshield-test.invalid`, reason `Default ScamShield reserved test domain (RFC 2606 .invalid)`, and `Return to Safety` navigates safely away. |
| 9 | Restart browser & persistence | Add a custom `.invalid` domain, close browser completely, reopen browser; open popup and verify protection state and custom domain persisted. |
| 10 | Restart service worker & rule recovery | In `chrome://extensions/`, inspect service worker or click **Sync Rules** in Settings after worker idle termination; dynamic DNR rules match saved storage. |
| 11 | Invalid URL rejection | In URL Scanner, enter `javascript:alert(1)` or `not a url`; verify rejection (`INVALID`) without crashing. |
| 12 | Invalid domain rejection | In Add Domain, enter `http://bad domain/` or `example` or `..`; verify clean validation error message. |
| 13 | Duplicate domain handling | Try adding `scamshield-test.invalid` or `SCAMSHIELD-TEST.INVALID.` when already listed; verify duplicate rejection and no duplicate DNR rules. |
| 14 | Protection disabled behavior | Toggle Protection OFF, visit `http://scamshield-test.invalid/`; confirm ScamShield does not intercept/redirect while disabled and Settings shows the red unprotected warning banner. |
| 15 | DNR rule synchronization | In Settings, click **Sync Rules**; verify active DNR rule count equals enabled blocklist entries. |
| 16 | Extension update behavior | Reload extension in `chrome://extensions/`; confirm custom blocked domains and `protectionEnabled` setting are preserved without resetting user data. |

---

## Future Roadmap (Phases 2–5)

- **Phase 2 – Backend**: Python FastAPI service, PostgreSQL, Redis caching, authenticated API sync, centralized security event storage.
- **Phase 3 – Threat Intelligence**: Automated feed ingestion (Google Safe Browsing, PhishTank, OpenPhish, internal feeds) and full Public Suffix List provider via `setPublicSuffixProvider()`.
- **Phase 4 – AI/ML**: Random Forest / Gradient Boosting inference consuming `extractUrlFeatures()` from `detection/risk-scorer.js`.
- **Phase 5 – Enterprise**: Organization accounts, device fleet management, centralized policies, admin dashboard, and audit logs.
