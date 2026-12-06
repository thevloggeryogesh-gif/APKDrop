# APKDrop

A mobile-first Android APK sharing service inspired by modern beta-distribution workflows.

## Features
- Guest APK upload without tester accounts
- Unique unlisted share page and direct APK download
- QR code for sharing
- Local upload history in the browser that uploaded the build
- Delete permission kept locally in that browser
- Guest builds automatically expire after 24 hours

## Free-tier limits
- APK size: 20 MB per upload
- Guest link lifetime: 24 hours
- Storage uses Cloudflare Workers KV; free-tier storage and request quotas apply.

## Architecture
- Cloudflare Worker serves the website and API.
- Cloudflare Workers KV stores APK binaries and metadata.
- No R2, paid database, login, or personal profile is required.

## Deploy
The Worker is deployed on Cloudflare as `apkdrop`, using a KV binding named `BUILDS`.
