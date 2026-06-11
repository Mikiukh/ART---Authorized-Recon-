# ART V7 - Authorized Recon Tool

**MOB Watermark Build**  
Author/maintainer: **Pedro Ricardo / mikiukh**  
Email: **pedwyz73@gmail.com**

ART V7 is a local-first white-hat security auditor for authorized websites, APIs, local projects, ports, web paths, DNS, TLS, CORS, frontend configuration decoding, route inventory and client-friendly reports.

## What V7 does

- Keeps everything from V6: URL scan, ports, port+paths, DNS, TLS, fingerprint, API docs, webhook checks, project folder scan, reports and fix suggestions.
- Tests CORS with controlled origins using safe `OPTIONS` and `GET` requests.
- Detects bad patterns like `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`.
- Sends safe unauthenticated route checks to sensitive paths such as `/api/admin`, `/api/user/details`, `/api/user/assets`, `/openapi.json`, `.env`, `.git/config`, backups and docs.
- Tests RPC-like frontend routes such as `user.details`, `user.assets`, `user.getHasFirstRechargeAd`, `bannerQuickEntryList`, `mainMedia.list`, `tenant.footerText`, `vip.list`, `activity.redPoint` and `registerReward.doubleResult`.
- Downloads HTML and decodes frontend `window.__APP_CONFIG__` blocks that use reversed-base64-url-encoded JSON.
- Reviews JS bundles for security keywords and public source maps.
- Generates JSON, HTML, TXT and Markdown reports.
- Gives fix suggestions from the latest report.
- Improved terminal design and improved HTML report design.

## Install on Linux

```bash
cd ART
chmod +x install.sh
./install.sh
source venv/bin/activate
art init
```

## Install on Windows PowerShell

```powershell
cd ART
.\install_windows.ps1
.\venv\Scripts\Activate.ps1
art init
```

If scripts are blocked:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\install_windows.ps1
```

## Install from GitHub after publishing

After you push this project to GitHub:

```bash
pipx install git+https://github.com/mikiukh/art-authorized-recon-tool.git
art init
art version
```

Or with pip:

```bash
python3 -m pip install --user git+https://github.com/mikiukh/art-authorized-recon-tool.git
art init
```

## Main commands

```bash
art menu
art scan audit https://26a8k.com --api https://api.ycyd123.com
art scan business 26a8k.com
art scan cors https://api.ycyd123.com
art scan frontend https://26a8k.com --download-js
art scan deep https://api.ycyd123.com
art scan url https://site.com --verify-paths-deep
art scan ports site.com --ports 80,443,8080
art scan portpaths site.com --ports 80,443,8080 --paths /admin,/login,/api,/docs,/swagger,/redoc,/openapi.json,/.env
art scan dns site.com
art scan tls https://site.com
art scan fingerprint https://site.com
art scan path ./project
art scan api https://site.com
art scan webhook https://site.com/webhook
art report
art report summary
art report client
art report open
art report last-text
art fix suggest
```

## Example: the workflow we built together

```bash
art scan audit https://26a8k.com --api https://api.ycyd123.com --yes
art report open
art report client
art fix suggest
```

This performs the same defensive workflow we manually tested: CORS checks, route checks, frontend decoding, JS/source map review, docs/API checks, headers, TLS/DNS/fingerprint and report generation.

## Ethical use

Use ART only on systems you own or have explicit permission to test. ART V7 does not perform brute force, credential stuffing, destructive exploitation, denial-of-service, malware behavior or stealth scanning.

ART findings are indicators. Validate important issues manually before business, legal or production decisions.
