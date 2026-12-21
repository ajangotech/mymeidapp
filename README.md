# MEIDSystem

Laravel KYC and wallet prototype with an operations console, event auditing, IP rules, and mandatory two-factor sign-in.

## Local setup

1. Copy `.env.example` to `.env`, configure a database, and run `php artisan key:generate`.
2. Set `ADMIN_NAME`, `ADMIN_EMAIL`, and a strong `ADMIN_PASSWORD`, then run:

   ```sh
   composer install
   php artisan migrate
   php artisan db:seed
   npm install
   npm run build
   php artisan serve
   ```

3. Configure `ASPGET_API_TOKEN` to enable NIN lookups. The demo SMS code defaults to `123456`; it is shown only while `APP_DEBUG=true`.
4. Start the bundled open-source biometric verifier with Python 3.10+. From `biometrics/` in Windows PowerShell, run:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   $token = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
   $env:FACE_VERIFICATION_TOKEN = $token
   .\.venv\Scripts\python.exe -m uvicorn service:app --host 127.0.0.1 --port 8001
   ```

   Put the generated token in both services: Laravel sends it as `X-API-Key`, and the biometric service checks `FACE_VERIFICATION_TOKEN`. Keep `FACE_VERIFICATION_URL=http://127.0.0.1:8001/verify` locally; for a reverse-proxied deployment, set it to the externally routed endpoint (for example `https://your-domain/biometrics/verify`). Set `FACE_MATCH_THRESHOLD` to your chosen minimum. The service uses DeepFace/ArcFace with ONNX Runtime's CPU backend to avoid loading TensorFlow/PyTorch, limits inference image dimensions and CPU threads, and serializes model inference to control peak memory; configure Uvicorn with one worker on memory-constrained servers. PyAV derives clip duration and sample times from decoded frame timestamps rather than unreliable WebM container FPS/frame-count metadata. The guided head-turn challenge must also show detectable face-shape variation. The endpoint accepts multipart `selfie`, `nin_photo`, and `liveness_video` plus `session_id`/`challenge`, and returns liveness, face-match, and similarity results. It fails closed if unavailable. Run it behind a private network boundary in production and protect the service token.
5. Configure `DOCUMENT_VERIFICATION_URL` and `DOCUMENT_VERIFICATION_TOKEN` for a document authenticity service that accepts the PDF and expected identity and returns `{ "ai_generated": false, "confidence": 98, "extracted_name": "...", "extracted_nin": "..." }`. The app locally extracts PDF text and checks the full NIN and legal name. Without an authenticity provider, matched slips wait for manual review; mismatches and AI-flagged files cannot activate a wallet. File size and PDF metadata are logged as risk signals only, not treated as proof of AI generation.
6. Configure `IPINFO_TOKEN` to enable IP risk checks. `IPINFO_API_MODE=auto` tries IPinfo's Plus anonymous endpoint, then falls back to the Core endpoint when that plan is unavailable; set `plus`, `core`, or `enterprise` to select an endpoint explicitly. Plus and Enterprise expose VPN/proxy/Tor/relay signals. Core does not provide dedicated VPN fields; the app blocks its general `is_anonymous` signal and records hosting information. Without a provider token, automated IP risk detection is unavailable and manual IP rules remain active. `IP_RISK_FAIL_CLOSED=true` blocks public requests if the provider is unconfigured or unavailable. If the app is behind a reverse proxy, set `TRUSTED_PROXIES` to its exact IP address(es) or CIDRs so Laravel checks the visitor's real IP; do not use `*` unless the origin can only be reached through trusted proxies. Set and preserve `NIN_HASH_KEY` in production so duplicate-NIN fingerprints survive app-key rotation.
7. Open `/admin/login` to access the admin console. The configured admin must enroll an authenticator app on first sign-in. The dashboard lists both KYC verification sessions and active account sessions; NIN slips are served to admins through an authenticated private route.

The admin console includes KYC/risk status, security attempts, event history, wallet overview, and IP rules. User and admin authenticator QR codes are generated locally in the browser; provisioning secrets are not sent to a QR service. User sign-in requires the demo SMS factor and authenticator TOTP. Only one active session is allowed per account.

Face/liveness verification allows three failed biometric analyses for a NIN-bound profile. Camera errors and biometric-provider outages do not consume an attempt; after the third failed result the session is blocked. The applicant can resume an in-progress verification after reloading the page.

Applicants who have saved their account credentials can complete login and two-factor authentication before KYC is complete. Their limited session returns them to KYC; wallet/account access remains unavailable until approval. Login does not clear or increase the face-attempt limit.

Administrators can end individual user/admin login sessions and reset a KYC session. Resetting rotates the verification-session ID, removes uploaded selfie/document files and NIN identity data, clears verification results and failed-attempt counts, revokes the account login, and suspends the linked wallet without deleting its balance or audit events.

This is a development prototype. Replace the fixed SMS code with a real SMS delivery provider and validate the biometric pipeline against representative devices and spoof attacks before relying on results for high-assurance identity decisions. DeepFace models are downloaded on first use; warm the service before enabling applicant traffic.

<p align="center">
<a href="https://github.com/laravel/framework/actions"><img src="https://github.com/laravel/framework/workflows/tests/badge.svg" alt="Build Status"></a>
<a href="https://packagist.org/packages/laravel/framework"><img src="https://img.shields.io/packagist/dt/laravel/framework" alt="Total Downloads"></a>
<a href="https://packagist.org/packages/laravel/framework"><img src="https://img.shields.io/packagist/v/laravel/framework" alt="Latest Stable Version"></a>
<a href="https://packagist.org/packages/laravel/framework"><img src="https://img.shields.io/packagist/l/laravel/framework" alt="License"></a>
</p>

## About Laravel

Laravel is a web application framework with expressive, elegant syntax. We believe development must be an enjoyable and creative experience to be truly fulfilling. Laravel takes the pain out of development by easing common tasks used in many web projects, such as:

- [Simple, fast routing engine](https://laravel.com/docs/routing).
- [Powerful dependency injection container](https://laravel.com/docs/container).
- Multiple back-ends for [session](https://laravel.com/docs/session) and [cache](https://laravel.com/docs/cache) storage.
- Expressive, intuitive [database ORM](https://laravel.com/docs/eloquent).
- Database agnostic [schema migrations](https://laravel.com/docs/migrations).
- [Robust background job processing](https://laravel.com/docs/queues).
- [Real-time event broadcasting](https://laravel.com/docs/broadcasting).

Laravel is accessible, powerful, and provides tools required for large, robust applications.

## Learning Laravel

Laravel has the most extensive and thorough [documentation](https://laravel.com/docs) and video tutorial library of all modern web application frameworks, making it a breeze to get started with the framework.

In addition, [Laracasts](https://laracasts.com) contains thousands of video tutorials on a range of topics including Laravel, modern PHP, unit testing, and JavaScript. Boost your skills by digging into our comprehensive video library.

You can also watch bite-sized lessons with real-world projects on [Laravel Learn](https://laravel.com/learn), where you will be guided through building a Laravel application from scratch while learning PHP fundamentals.

## Agentic Development

Laravel's predictable structure and conventions make it ideal for AI coding agents like Claude Code, Cursor, and GitHub Copilot. Install [Laravel Boost](https://laravel.com/docs/ai) to supercharge your AI workflow:

```bash
composer require laravel/boost --dev

php artisan boost:install
```

Boost provides your agent 15+ tools and skills that help agents build Laravel applications while following best practices.

## Contributing

Thank you for considering contributing to the Laravel framework! The contribution guide can be found in the [Laravel documentation](https://laravel.com/docs/contributions).

## Code of Conduct

In order to ensure that the Laravel community is welcoming to all, please review and abide by the [Code of Conduct](https://laravel.com/docs/contributions#code-of-conduct).

## Security Vulnerabilities

If you discover a security vulnerability within Laravel, please send an e-mail to Taylor Otwell via [taylor@laravel.com](mailto:taylor@laravel.com). All security vulnerabilities will be promptly addressed.

## License

The Laravel framework is open-sourced software licensed under the [MIT license](https://opensource.org/licenses/MIT).
# mymeidapp
