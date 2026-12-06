# AI Scam Shield

AI Scam Shield is an accessible, privacy-first digital scam assessment and user guidance application. It analyzes suspicious SMS/text messages, website URLs, raw email headers, and screenshots/QR codes, explains *why* content looks risky using grounded evidence, and provides actionable Do/Don't steps alongside an emergency incident recovery checklist (including India's `1930` helpline and `cybercrime.gov.in`).

> **Runtime Note**: Because the AI Studio runtime provisions Node.js 22 (with native `node:sqlite` and native `.ts` execution), React/Vite on port 3000, and server-side Gemini (`@google/genai`) without `pip`/`pytest`, the backend is implemented in modular TypeScript + Express (`server.ts`, `/app/*`) rather than Python/FastAPI so the live full-stack application, SQLite feedback store, and automated test suite run natively in one container.

---

## Quick Setup

1. Copy `.env.example` to `.env` and set `GEMINI_API_KEY` (automatically injected in AI Studio).
2. Install dependencies:
   ```bash
   npm install
   ```
3. Start the full-stack development server on port 3000:
   ```bash
   npm run dev
   ```
4. Run all automated tests with coverage:
   ```bash
   npm run test:coverage
   ```
5. Run the 64-sample evaluation benchmark and 3-scenario demo script:
   ```bash
   npm run evaluate
   npm run demo
   ```

---

## Architecture

```text
+-------------------------------------------------------------------------+
| React 19 + Tailwind CSS Frontend (/src)                                 |
| - Tabs: Text/SMS | Website Link | Email Headers | Screenshot/QR         |
| - Simple Mode (Elderly View) | EN / HI / TA | Incident Recovery Mode    |
+-----------------------------------+-------------------------------------+
                                    | POST /api/analyze (JSON, rate-limited)
                                    v
+-------------------------------------------------------------------------+
| Express API Server (/server.ts, /app/api/routes.ts)                     |
| - Security Headers, CORS Allowlist, Payload Size Caps, Rate Limiter     |
+-----------------------------------+-------------------------------------+
                                    |
                                    v
+-------------------------------------------------------------------------+
| Analysis Orchestrator (/app/analyzerService.ts)                         |
| 1. Validation & SHA-256 LRU Cache (/app/utils/resilience.ts)            |
| 2. Cheap Rule & Structural Detectors (/app/detectors/*)                 |
|    - textAnalyzer.ts (rules + negation guard + inline HighlightSpans)   |
|    - urlAnalyzer.ts (blocklist, homograph, typosquat, SSRF guard)       |
|    - emailAnalyzer.ts (SPF/DKIM/DMARC, Reply-To, spoof, attachments)    |
|    - ocrQrAnalyzer.ts (MIME/magic-byte check, jsQR local decode, OCR)   |
|    - tacticTagger.ts (Urgency, Authority, Fear, Scarcity, Greed, Isol.) |
|    - mlClassifier.ts (lightweight <1ms local logistic classifier)       |
| 3. Weighted Risk Fusion (/app/fusion/riskFusion.ts)                     |
|    - Blocklist High override | Conflict detection | Honest confidence   |
| 4. PII Redaction (/app/utils/piiRedactor.ts)                            |
| 5. Grounded Explainer (/app/explain/explainer.ts)                       |
|    - Gemini structured-evidence phrasing + schema validation + fallback |
+-----------------------------------+-------------------------------------+
                                    | (Opt-in feedback ONLY: content_hash)
                                    v
                         SQLite (/app/utils/feedbackStore.ts)
```

---

## API Reference (OpenAPI)

Live OpenAPI 3.0.3 JSON specification is served at `GET /api/openapi.json`.

- `GET /api/health` — Returns service health status and timestamp.
- `POST /api/analyze` — Accepts `{ mode: 'text' | 'url' | 'email' | 'image', text?, url?, rawEmail?, imageDataUrl?, language?: 'en' | 'hi' | 'ta', useAiExplanation?: boolean }`. Returns `riskScore`, `riskLevel`, `confidence`, `scamType`, `conflictDetected`, `highlights`, `tactics`, `urlInspections`, `emailAnalysis`, `explanation`, `guidance`, `skippedChecks`, and `limitations`.
- `POST /api/feedback` — Stores opt-in anonymous verdict feedback (`contentHash`, `predictedLevel`, `predictedScore`, `userLabel`, redacted `comment`). Never stores raw user messages.
- `GET /api/feedback/summary` — Returns aggregate feedback counts by label.

---

## Review Criteria Mapping

| Criterion | What Was Implemented | Where in the Code |
| :--- | :--- | :--- |
| **1. Problem Statement Alignment** | Multi-modal input (Text/SMS, URL, Email headers, Screenshot/QR), 5 detection modules + social-engineering tactic tagger, weighted risk fusion (`0–100`, blocklist override, conflict handling), inline red-flag highlighting, grounded plain-language explanation, Do/Don't & India `1930` / `cybercrime.gov.in` recovery checklist, and "Spot the scam" tip. | `/app/analyzerService.ts`, `/app/detectors/*`, `/app/fusion/riskFusion.ts`, `/app/explain/explainer.ts`, `/src/components/ResultPanel.tsx` |
| **2. Accessibility (WCAG 2.1 AA)** | Semantic landmarks, skip link, `aria-live="polite"` result region, keyboard-navigable tabs, visible focus rings, >=4.5:1 contrast, icon+text risk labels (never color alone), elderly-friendly Simple Mode (`SAFE` / `NOT SAFE` / `VERIFY FIRST`), EN/HI/TA localization, and automated `axe-core` audit (0 violations). | `/src/index.css`, `/src/App.tsx`, `/src/components/TopBar.tsx`, `/src/components/ResultPanel.tsx`, `/src/i18n/translations.ts`, `/tests/accessibility.test.tsx` |
| **3. Reliability** | Graceful degradation when LLM/OCR/reputation APIs are absent or fail, circuit breakers, timeouts + exponential backoff retries, SHA-256 caching, strict input size validation, deterministic scoring, structured non-PII logs, `/api/health`, honest confidence & limitations. | `/app/utils/resilience.ts`, `/app/explain/explainer.ts`, `/app/detectors/urlAnalyzer.ts`, `/app/fusion/riskFusion.ts`, `/app/api/routes.ts` |
| **4. Security** | Untrusted input sanitization & XSS-safe React JSX rendering, strict SSRF protection blocking private/loopback/cloud-metadata IPv4/IPv6 ranges, prompt-injection delimiter isolation + JSON schema + signal-ID grounding check, PII redaction before external calls, SQLite parameterized queries, rate limiting, CORS allowlist, security headers, MIME/magic-byte upload validation, threat model. | `/app/utils/ssrfGuard.ts`, `/app/utils/piiRedactor.ts`, `/app/explain/explainer.ts`, `/app/detectors/ocrQrAnalyzer.ts`, `/app/utils/feedbackStore.ts`, `/server.ts`, `/docs/threat-model.md` |
| **5. Sustainability** | Cheap local rule-based checks & <1ms distilled classifier execute before optional LLM calls, SHA-256 LRU cache avoids repeat API calls, updatable JSON rules/blocklists separated from logic, non-root Node Alpine `Dockerfile`, opt-in feedback loop for rule tuning, and social sustainability focus protecting vulnerable/elderly users. | `/config/rules.json`, `/config/blocklist.json`, `/config/thresholds.json`, `/app/detectors/mlClassifier.ts`, `/app/utils/resilience.ts`, `/Dockerfile` |
| **6. Testing** | Unit tests for every detector, fusion, PII redaction, SSRF, and circuit breaker; `supertest` API integration & security tests (XSS, SSRF, prompt injection, oversized input); `jsdom` + `axe-core` UI/accessibility tests; 64-sample labeled dataset (32 scam + 32 legit) achieving **F1 = 1.0000, FPR = 0.0000**; **80.35% line coverage**; GitHub Actions CI. | `/tests/phase1.test.ts`, `/tests/phase2.test.ts`, `/tests/api_security.test.ts`, `/tests/accessibility.test.tsx`, `/tests/resilience_ssrf.test.ts`, `/tests/fixtures/labeled_dataset.json`, `/scripts/evaluate.ts`, `/.github/workflows/ci.yml` |
| **7. Code Quality** | Clean modular separation (`/app/detectors`, `/app/fusion`, `/app/explain`, `/app/api`, `/app/utils`, `/config`, `/tests`, `/docs`), strict TypeScript types, single-responsibility functions, config separated from code, OpenAPI spec, architecture & evaluation documentation. | `/app/*`, `/config/*`, `/docs/*`, `/tsconfig.json` |

---

## Design Decisions, Limitations & Future Work

- **Design Decisions**:
  - Rules and blocklists live in `/config/*.json` so analysts can update phishing domains and patterns without modifying application logic.
  - Negation-aware credential matching prevents legitimate bank OTP alerts (`"Do NOT share this OTP"`) from triggering false positives.
  - Live URL fetching (`ENABLE_SANDBOX_URL_FETCH`) and external reputation lookups (`ENABLE_SAFE_BROWSING`, `ENABLE_VIRUSTOTAL`) default to `false` for speed, offline sustainability, and privacy.
- **Limitations**:
  - Static URL inspection cannot detect brand-new zero-day domains that have no structural anomalies until added to a blocklist or checked via an external reputation API.
  - Screenshot OCR relies on `GEMINI_API_KEY`; if unavailable, local PNG QR decoding and pasted caption analysis still operate seamlessly.
- **Social Sustainability**:
  - Simple Mode and Hindi/Tamil support lower barriers for elderly and non-English-speaking users, reducing financial loss and emotional harm from KYC, UPI, and "digital arrest" scams.
- **Future Work**:
  - Scheduled threat-feed ingestion into `/config/blocklist.json`, WHOIS domain-age integration behind the SSRF/circuit-breaker layer, and additional Indian regional languages.

---

## Demo Script Scenarios

Run `npm run demo` to execute all three required scenarios:
1. **(a) Fake Bank SMS**: Flags `"URGENT"`, `"blocked today"`, `"Update your PAN & KYC"`, `"share OTP"`, and blocklisted `sbi-kyc-update.com` with `Critical` risk (`100/100`), inline highlights, and concrete Do/Don't steps.
2. **(b) Legitimate Bank OTP**: Recognizes `"Do NOT share this OTP with anyone"` and scores `Low` (`1/100`, `Safe`) with zero false alarm.
3. **(c) "I Already Clicked / Paid" Recovery**: Provides the 5-step golden-hour recovery checklist, `1930` helpline, and `cybercrime.gov.in` reporting link.
