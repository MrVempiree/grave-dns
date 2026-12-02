# grave-dns

![grave-dns banner](assets/banner.svg)

**Paste your DNS records. Get a grade. Bury the weak spots.**

grave-dns is a client-side DNS security analyser. Paste the SPF, DMARC, DKIM, CAA and MX records you copied from any lookup tool, and it grades your email/DNS security posture locally — with an exact fix for every issue it finds.

> **Privacy by design:** grave-dns analyses pasted records only. It performs **no DNS lookups** and makes **no network calls** — everything runs in your browser. It is a companion to [takeover-check](https://github.com/MrVempiree/takeover-check): takeover-check hunts dangling CNAMEs, grave-dns grades the records themselves.

## What it checks

- **SPF** — `+all` flagged critical, `?all`/`~all` graded, missing `all` mechanism, deprecated `ptr`, and the RFC 7208 limit of 10 DNS lookups (counted for you).
- **DMARC** — policy strength (`none` → `quarantine` → `reject`), `pct` coverage, and missing aggregate reporting (`rua`).
- **DKIM** — RSA key-size estimate from the public key (1024-bit flagged, 2048-bit passes); Ed25519 keys (`k=ed25519`) are recognised by the `k=` tag and not length-graded as RSA, revoked/empty keys, and testing mode (`t=y`).
- **CAA** — whether certificate issuance is restricted to named CAs.
- **MX** — mail exchanger presence, with a null-MX hint for send-only domains.

Every finding comes with a severity (critical → info) and a concrete fix. The overall posture is scored out of 100 and given a letter grade (A–F).

## Run it

No build step, no dependencies. Serve the folder with any static server:

```bash
python3 -m http.server 8000
# then open http://localhost:8000
```

Or open `index.html` through a local server of your choice. Sample records are prefilled so you can see a graded report immediately — replace them with your own.

## Tests

The parsing and grading logic lives in `dns.js` as pure functions, covered by a `node:test` suite:

```bash
node --test
```

## License

MIT © Lavish Gangwar
