# WordPress Security Auditor

A lightweight passive deployment audit for WordPress administrators, using Node.js 20+ and no third-party packages. It checks the supplied HTTPS scheme, selected HTTP security headers, and availability of two standard WordPress endpoints.

## Run
```bash
node audit.mjs https://your-wordpress-site.example/
node --test
```

The output is structured JSON. Use only on systems you own or have permission to assess. There is no authentication, brute force, exploitation, content extraction, or crawling. Redirects are not followed, so report the canonical URL. Presence of a header does not validate its configuration. REST and XML-RPC availability is informational, not evidence of a vulnerability. This is not a replacement for a penetration test.

## Design
The audit accepts an injectable fetch client for repeatable offline tests, uses bounded request timeouts and retains uncertain endpoint results as unknown.

## URL handling
Supply a canonical HTTP(S) installation URL without query parameters or fragments. Subdirectory installations are normalized so endpoint checks remain below the installation path. Tests use a fake fetch implementation and do not contact external services.
