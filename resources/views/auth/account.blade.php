<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Your account — MEIDSystem</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
    @vite(['resources/css/app.css', 'resources/js/app.js'])
</head>
<body class="kyc-body">
<header class="kyc-header"><div class="container-xl d-flex align-items-center justify-content-between h-100">
    <a class="navbar-brand brand-mark" href="/"><span class="brand-icon"><i class="bi bi-shield-check"></i></span><span>MEID<span>System</span></span></a>
    <form method="post" action="{{ route('logout') }}">@csrf<button class="btn btn-outline-secondary btn-sm">Sign out</button></form>
</div></header>
<main class="container-xl py-5">
    <div class="d-flex justify-content-between align-items-start flex-wrap gap-3 mb-4">
        <div><span class="auth-kicker">Verified wallet account</span><h1 class="h2 mt-2">Welcome, {{ $profile->first_name ?: $profile->name }}</h1><p class="text-muted">Your MEIDSystem identity is protected with two-factor authentication.</p></div>
        <span class="badge text-bg-success p-2"><i class="bi bi-shield-check"></i> {{ ucfirst($profile->status) }}</span>
    </div>
    <div class="row g-4">
        <div class="col-lg-7"><section class="admin-card">
            <h2 class="h5 mb-4">Wallet overview</h2>
            @if($profile->wallet)
                <div class="wallet-amount">{{ number_format((float) $profile->wallet->balance, 2) }} <small>{{ $profile->wallet->currency }}</small></div>
                <p class="text-muted small">Wallet ID · {{ $profile->wallet->wallet_id }}</p>
                <span class="badge text-bg-success">Active</span>
            @else
                <p class="text-muted">No wallet is linked to this account yet.</p>
            @endif
        </section></div>
        <div class="col-lg-5"><section class="admin-card">
            <h2 class="h5 mb-3">Account details</h2>
            <p class="mb-2"><strong>Email</strong><br><span class="text-muted">{{ $profile->email }}</span></p>
            <p class="mb-2"><strong>Phone</strong><br><span class="text-muted">{{ $profile->phone }}</span></p>
            <p class="mb-0"><strong>Last sign in</strong><br><span class="text-muted">{{ $profile->last_login_at?->diffForHumans() ?: 'Just now' }}</span></p>
        </section></div>
        <div class="col-12"><section class="admin-card">
            <h2 class="h5 mb-3">Recent security activity</h2>
            @forelse($events as $event)
                <div class="security-event-row"><span class="event-dot"></span><strong>{{ str($event->event_type)->replace('_', ' ')->title() }}</strong><span class="text-muted ms-auto">{{ $event->created_at->diffForHumans() }}</span></div>
            @empty
                <p class="text-muted mb-0">No security events yet.</p>
            @endforelse
        </section></div>
    </div>
</main>
</body>
</html>
