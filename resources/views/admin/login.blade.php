<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Admin access — MEIDSystem</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
    @vite(['resources/css/app.css', 'resources/js/app.js'])
</head>
<body class="kyc-body">
<main class="auth-wrap"><section class="auth-card">
    <div class="panel-icon"><i class="bi bi-shield-lock"></i></div>
    <span class="auth-kicker">Restricted console</span>
    @if($stage === 'credentials')
        <h1>Administrator sign in</h1><p>Authorized personnel only. Authenticator verification is compulsory.</p>
        <form method="post" action="{{ route('admin.login.submit') }}">
            @csrf
            <label class="form-label">Admin email</label><input class="form-control mb-3" type="email" name="email" required autocomplete="username">
            <label class="form-label">Password</label><input class="form-control mb-3" type="password" name="password" required autocomplete="current-password">
            @error('login')<div class="alert alert-danger">{{ $message }}</div>@enderror
            <button class="btn btn-next w-100">Continue <i class="bi bi-arrow-right"></i></button>
        </form>
    @else
        <span class="auth-kicker">Admin two-factor authentication</span>
        @if($stage === 'setup')
            <h1>Enroll authenticator</h1><p>Add this admin account to your authenticator app with the setup key below.</p>
            <div class="totp-qr-wrap">
                <canvas class="totp-qr" data-totp-uri="{{ app(\App\Services\Totp::class)->provisioningUri($admin->email, $secret) }}" aria-label="Admin authenticator setup QR code"></canvas>
                <small>Scan this code in your authenticator app</small>
            </div>
            <div class="secret-box"><small>One-time setup key</small><strong>{{ $secret }}</strong></div>
        @else
            <h1>Authenticator code</h1><p>Enter the current 6-digit code from your authenticator app.</p>
        @endif
        <form method="post" action="{{ route('admin.login.totp') }}">
            @csrf
            <label class="form-label">6-digit code</label><input class="form-control otp-field" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus>
            @error('code')<div class="alert alert-danger mt-3">{{ $message }}</div>@enderror
            <button class="btn btn-next w-100 mt-3">Verify and continue <i class="bi bi-arrow-right"></i></button>
        </form>
    @endif
    <div class="auth-foot"><i class="bi bi-shield-check"></i> Every admin action is audit logged</div>
</section></main>
</body>
</html>
