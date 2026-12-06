# APKDrop

A mobile-first Android APK sharing MVP inspired by beta-distribution workflows.

## Current features
- Guest upload of Android `.apk` files without a tester account.
- Manual file selection from a phone or computer.
- Live upload percentage, transferred bytes, and estimated transfer speed.
- Unique unlisted share page, direct APK download, and QR code.
- Per-build retention choices: 24 hours, 7 days, 3 calendar months, 12 calendar years, or no automatic expiry.
- Local upload history in the browser that created the upload.
- Edit build display name, description, and retention; delete builds using the per-upload secret.
- Download counter and share-page file metadata.

## Important limits and caveats
- Maximum upload size: 20 MB per APK.
- Storage is Cloudflare Workers KV. Free-tier storage, write, and read quotas apply; this is not unlimited hosting.
- "Permanent" means no automatic TTL is set. It does not guarantee indefinite availability: Cloudflare quotas, account status, and platform limits still apply.
- Upload history and the edit/delete secret are stored only in that browser's local storage. Clearing browser data or switching devices can lose management access to an upload.
- APK validation currently checks the `.apk` extension and ZIP signature only. It does not verify the Android manifest, signature, malware safety, app label, version, or icon.
- QR images are requested from a third-party QR service; the share URL is sent to that service.
- Public guest upload has no CAPTCHA or strong abuse-prevention/rate-limiting layer. Do not treat this MVP as hardened public production infrastructure.
- No iOS/IPA or Android App Bundle/AAB support.

## Architecture
- One Cloudflare Worker serves the website and API.
- Cloudflare Workers KV stores APK binaries and metadata.
- No R2, paid database, login, or personal profile is configured.

## Deploy
Worker name: `apkdrop`  
KV binding: `BUILDS`  
KV namespace: `APKDrop_Builds`
