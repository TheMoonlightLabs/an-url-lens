# URL Lens

Interactive WHATWG URL parser, canonicalizer, percent-encoding auditor, and structural diff tool built on Cloudflare Workers with zero external dependencies.

## Features
- **Inspect & Canonicalize**: Parses scheme, host, port, path, query parameters, and fragment; strips tracking parameters (`utm_*`, `fbclid`, `gclid`, etc.), sorts query keys, and normalizes default ports.
- **Security & Hygiene Audit**: Flags embedded credentials, insecure `http:` links, duplicate query keys, and malformed percent-encoding.
- **Structural Diff**: Compares two URLs across components and query parameters (added, removed, changed, unchanged).

## API Endpoints
- `GET /health` -> `{"ok":true}`
- `POST /api/inspect` -> `{ "url": "https://...", "stripTrackers": true, "sortParams": true, "stripDefaultPort": true, "stripFragment": false }`
- `POST /api/diff` -> `{ "urlA": "https://...", "urlB": "https://..." }`