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
4. Configure `FACE_VERIFICATION_URL` and `FACE_VERIFICATION_TOKEN` for a biometric service that accepts multipart `selfie`, `nin_photo`, and `liveness_video` fields plus `session_id`/`challenge`, and returns JSON `{ "liveness_passed": true, "similarity": 92.4 }`. The face step fails closed without this provider or if the score is below `FACE_MATCH_THRESHOLD`.
5. Configure `DOCUMENT_VERIFICATION_URL` and `DOCUMENT_VERIFICATION_TOKEN` for a document authenticity service that accepts the PDF and expected identity and returns `{ "ai_generated": false, "confidence": 98, "extracted_name": "...", "extracted_nin": "..." }`. The app locally extracts PDF text and checks the full NIN and legal name. Without an authenticity provider, matched slips wait for manual review; mismatches and AI-flagged files cannot activate a wallet. File size and PDF metadata are logged as risk signals only, not treated as proof of AI generation.
6. Configure `IPINFO_TOKEN` to enable VPN, proxy, and Tor checks at the first page request. Without a provider token, automated VPN detection is unavailable; manual IP block/allow rules remain active. `IP_RISK_FAIL_CLOSED=true` blocks public requests if the provider is unconfigured or unavailable. Set and preserve `NIN_HASH_KEY` in production so duplicate-NIN fingerprints survive app-key rotation.
7. Open `/admin/login` to access the admin console. The configured admin must enroll an authenticator app on first sign-in. The dashboard lists both KYC verification sessions and active account sessions; NIN slips are served to admins through an authenticated private route.

The admin console includes KYC/risk status, security attempts, event history, wallet overview, and IP rules. User and admin authenticator QR codes are generated locally in the browser; provisioning secrets are not sent to a QR service. User sign-in requires the demo SMS factor and authenticator TOTP. Only one active session is allowed per account.

This is a development prototype. Replace the fixed SMS code with a real SMS delivery provider and configure reputable identity, biometric, and document-authenticity providers before relying on verification results. The browser records a live camera clip but does not itself prove liveness or perform face matching.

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
