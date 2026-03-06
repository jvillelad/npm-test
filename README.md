# KNOX Vuln Lab (npm)

Intentionally vulnerable Node.js/npm repository for isolated scanner testing only.

## Included test surfaces
- npm lockfile and shrinkwrap
- hardcoded secrets in `.env`
- weak session settings
- permissive CORS
- reflected and stored XSS lab routes
- IDOR route
- weak admin gate
- path traversal style file access route
- intentionally outdated dependencies for SCA testing

## Run locally
```bash
npm install
npm start
```

## Important
Use only in an isolated local lab. Do not deploy publicly.
