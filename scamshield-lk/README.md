# ScamShield LK
Zero-backend, client-side scam checker (English / Sinhala). No server logic, no database, no cookies/storage/analytics, 0 bytes sent.

    npm start        # hosted mode with strict CSP headers -> http://localhost:8000
    npm test         # 28 automated assertions -> test-results.json
    npm run build    # single-file offline build -> dist/standalone.html

Structure: `public/index.html, styles.css, app.js` (presentation) · `public/engine.js` (detection, shared by browser + Node) · `test/tests.js` (verification).
Add a scam pattern by adding a row to `RULES` in engine.js; update `BRANDS` (official domains) periodically — verify the allowlist before real use.
