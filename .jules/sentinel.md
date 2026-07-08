## 2024-07-08 - [Prevent Webhook Secret Leakage]
**Vulnerability:** [The application was serving `dwebhook.js` directly to clients, which exposes the Discord webhook URL, allowing attackers to hijack or spam the webhook.]
**Learning:** [Client-side javascript was directly interacting with the webhook URL.]
**Prevention:** [Endpoints serving secret configuration should be blocked or return 403 Forbidden. Better yet, proxies should be used on the backend to avoid sending webhook urls to the frontend.]
