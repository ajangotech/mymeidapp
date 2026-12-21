<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <title>Sign in — MEIDSystem</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
    @vite(['resources/css/app.css', 'resources/js/app.js'])
</head>
<body class="kyc-body">
<header class="kyc-header"><div class="container-xl d-flex align-items-center justify-content-between h-100">
    <a class="navbar-brand brand-mark" href="/"><span class="brand-icon"><i class="bi bi-shield-check"></i></span><span>MEID<span>System</span></span></a>
    <a class="secure-link" href="/kyc">New to MEIDSystem? Start KYC</a>
</div></header>
<main class="auth-wrap">
    <section class="auth-card">
        <div class="panel-icon"><i class="bi bi-shield-lock"></i></div>
        @if($stage === 'credentials')
            <span class="auth-kicker">Secure access</span><h1>Welcome back</h1>
            <p>Sign in with your account. SMS and authenticator verification are required. If KYC is incomplete, you will be directed to continue it.</p>
            <form method="post" action="{{ route('login.submit') }}">
                @csrf
                <label class="form-label">Email address</label><input class="form-control mb-3" type="email" name="email" required autocomplete="username">
                <label class="form-label">Password</label><input class="form-control mb-3" type="password" name="password" required autocomplete="current-password">
                @error('login')<div class="alert alert-danger">{{ $message }}</div>@enderror
                <button class="btn btn-next w-100" type="submit">Continue <i class="bi bi-arrow-right"></i></button>
            </form>
        @elseif($stage === 'sms')
            <span class="auth-kicker">Two-factor authentication · 1 of 2</span><h1>Verify your phone</h1>
            <p>Enter the six-digit SMS code for {{ $profile?->phone ?: 'your verified phone' }}.</p>
            @if(config('app.debug'))<div class="demo-code"><i class="bi bi-info-circle"></i> Demo SMS code: <strong>{{ $otpCode }}</strong></div>@endif
            <form method="post" action="{{ route('login.sms') }}">
                @csrf
                <label class="form-label">SMS verification code</label><input class="form-control otp-field" type="text" name="otp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus>
                @error('otp')<div class="alert alert-danger mt-3">{{ $message }}</div>@enderror
                <button class="btn btn-next w-100 mt-3" type="submit">Verify code <i class="bi bi-arrow-right"></i></button>
            </form>
        @else
            <span class="auth-kicker">Two-factor authentication · 2 of 2</span>
            @if($stage === 'setup')
                <h1>Set up your authenticator</h1>
                <p>Add this account to an authenticator app such as Google Authenticator, Microsoft Authenticator, or 1Password.</p>
                <div class="totp-qr-wrap">
                    <canvas class="totp-qr" data-totp-uri="{{ app(\App\Services\Totp::class)->provisioningUri($profile->email, $secret) }}" aria-label="Authenticator setup QR code"></canvas>
                    <small>Scan this code in your authenticator app</small>
                </div>
                <div class="secret-box"><small>One-time setup key</small><strong>{{ $secret }}</strong></div>
                <p class="small text-muted mt-3">Enter the current 6-digit code from the app to confirm setup. Store the key securely.</p>
            @else
                <h1>Enter authenticator code</h1>
                <p>Open your authenticator app and enter the current six-digit code.</p>
            @endif
            <form method="post" action="{{ route('login.totp') }}">
                @csrf
                <label class="form-label">Authenticator code</label><input class="form-control otp-field" type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus>
                @error('code')<div class="alert alert-danger mt-3">{{ $message }}</div>@enderror
                <button class="btn btn-next w-100 mt-3" type="submit">{{ $stage === 'setup' ? 'Confirm and sign in' : 'Verify and sign in' }} <i class="bi bi-arrow-right"></i></button>
            </form>
        @endif
        <div class="auth-foot"><i class="bi bi-lock-fill"></i> Protected session · One device at a time</div>
    </section>
</main>
</body>
</html>
