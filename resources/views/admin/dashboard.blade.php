<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Security Console — MEIDSystem</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css">
    @vite(['resources/css/app.css', 'resources/js/app.js'])
</head>
<body class="admin-body">
<nav class="admin-nav"><div class="container-fluid px-4 d-flex align-items-center justify-content-between">
    <a class="navbar-brand brand-mark" href="/admin"><span class="brand-icon"><i class="bi bi-shield-check"></i></span><span>MEID<span>Security</span></span></a>
    <div class="d-flex align-items-center gap-3"><span class="admin-live"><i></i> Live monitoring</span><form method="post" action="{{ route('admin.logout') }}">@csrf<button class="btn btn-sm btn-outline-secondary">Sign out</button></form></div>
</div></nav>
<main class="container-fluid px-4 py-4">
    <div class="d-flex justify-content-between align-items-end flex-wrap gap-3 mb-4">
        <div><span class="auth-kicker">Operations center</span><h1 class="admin-title">Security overview</h1><p class="text-muted mb-0">Identity attempts, fraud signals, access policies, and wallet status.</p></div>
        <span class="console-time"><i class="bi bi-clock-history"></i> Updated {{ now()->format('H:i') }}</span>
    </div>
    @if(session('status'))<div class="alert alert-success">{{ session('status') }}</div>@endif
    @if($errors->any())<div class="alert alert-danger">{{ $errors->first() }}</div>@endif
    <div class="row g-3 mb-4">
        <div class="col-6 col-xl-2"><div class="stat-card"><span>Accounts</span><strong>{{ number_format($stats['accounts']) }}</strong><small>All KYC records</small></div></div>
        <div class="col-6 col-xl-2"><div class="stat-card"><span>Active</span><strong>{{ number_format($stats['active']) }}</strong><small>Wallet enabled</small></div></div>
        <div class="col-6 col-xl-2"><div class="stat-card warning"><span>Suspicious</span><strong>{{ number_format($stats['suspicious']) }}</strong><small>Risk score ≥ 50</small></div></div>
        <div class="col-6 col-xl-2"><div class="stat-card danger"><span>Attempts</span><strong>{{ number_format($stats['attempts']) }}</strong><small>Failed / duplicate</small></div></div>
        <div class="col-6 col-xl-2"><div class="stat-card"><span>Blocked IPs</span><strong>{{ number_format($stats['blocked_ips']) }}</strong><small>Manual policies</small></div></div>
        <div class="col-6 col-xl-2"><div class="stat-card"><span>Wallets</span><strong>{{ number_format($stats['wallets']) }}</strong><small>Linked wallets</small></div></div>
    </div>
    @if(!filled(config('services.biometric.url')) || !filled(config('services.biometric.token')) || !filled(config('services.document_analysis.url')) || !filled(config('services.document_analysis.token')))
        <div class="alert alert-warning">Some verification services are not configured. Face checks fail closed; documents without an authenticity verdict stay in manual review.</div>
    @endif

    <div class="row g-4 mb-4">
        <div class="col-xl-7"><section class="admin-card h-100" id="login-sessions">
            <div class="admin-section-heading"><div><span class="auth-kicker">Account access</span><h2>Active login sessions</h2></div><span class="small text-muted">Users and admins</span></div>
            <div class="table-responsive"><table class="table admin-table align-middle">
                <thead><tr><th>Type / account</th><th>Session</th><th>IP address</th><th>Last activity</th><th>State</th><th>Actions</th></tr></thead>
                <tbody>
                @forelse($sessions as $session)
                    @php($sessionLive = $session->last_activity && $session->last_activity >= now()->subMinutes((int) config('session.lifetime', 120))->timestamp)
                    <tr>
                        <td><span class="event-label">{{ $session->type }}</span><small class="d-block mt-1">{{ $session->account }}</small></td>
                        <td><code>{{ substr($session->session_id, 0, 10) }}…</code></td>
                        <td><code>{{ $session->ip_address ?: '—' }}</code><small class="d-block text-muted">{{ $session->user_agent ? \Illuminate\Support\Str::limit($session->user_agent, 42) : 'Browser unavailable' }}</small></td>
                        <td>{{ $session->last_activity ? date('M j, H:i:s', $session->last_activity) : 'No activity record' }}</td>
                        <td><span class="admin-session-state {{ $sessionLive ? '' : 'offline' }}">{{ $sessionLive ? 'Online' : 'Expired / stale' }}</span></td>
                        <td>
                            @if($session->is_current)
                                <span class="small text-muted">Current session</span>
                            @elseif($session->type === 'user')
                                <form method="post" action="{{ route('admin.sessions.user.revoke', $session->record_id) }}" onsubmit="return confirm('End this account login session?')">
                                    @csrf<button class="btn btn-sm btn-outline-danger">End session</button>
                                </form>
                            @else
                                <form method="post" action="{{ route('admin.sessions.admin.revoke', $session->record_id) }}" onsubmit="return confirm('End this administrator login session?')">
                                    @csrf<button class="btn btn-sm btn-outline-danger">End session</button>
                                </form>
                            @endif
                        </td>
                    </tr>
                @empty<tr><td colspan="6" class="text-center text-muted py-4">No active account sessions.</td></tr>@endforelse
                </tbody>
            </table></div>
        </section></div>
        <div class="col-xl-5"><section class="admin-card h-100" id="verification-sessions">
            <div class="admin-section-heading"><div><span class="auth-kicker">KYC activity</span><h2>Verification sessions</h2></div><span class="small text-muted">Latest 50</span></div>
            <div class="table-responsive"><table class="table admin-table align-middle">
                <thead><tr><th>Session ID</th><th>Status</th><th>IP / device</th><th>Risk</th></tr></thead>
                <tbody>
                @forelse($verificationSessions as $verificationSession)
                    <tr>
                        <td><code>{{ substr($verificationSession->verification_session, 0, 8) }}…</code><small class="d-block text-muted">{{ $verificationSession->created_at->format('M j, H:i') }}</small></td>
                        <td><span class="event-label">{{ $verificationSession->status }}</span></td>
                        <td><code>{{ $verificationSession->ip_address ?: '—' }}</code><small class="d-block text-muted">{{ $verificationSession->device_hash ? substr($verificationSession->device_hash, 0, 10) . '…' : 'No device ID' }}</small></td>
                        <td><span class="risk-score {{ $verificationSession->risk_score >= 50 ? 'high' : '' }}">{{ $verificationSession->risk_score }}</span></td>
                    </tr>
                @empty<tr><td colspan="4" class="text-center text-muted">No verification sessions.</td></tr>@endforelse
                </tbody>
            </table></div>
        </section></div>
    </div>

    <section class="admin-card mb-4" id="events">
        <div class="admin-section-heading"><div><span class="auth-kicker">Audit trail</span><h2>Security events</h2></div><span class="small text-muted">Latest 100 events</span></div>
        <div class="table-responsive"><table class="table admin-table align-middle">
            <thead><tr><th>Time</th><th>Event</th><th>Account</th><th>IP address</th><th>Risk</th><th>Details</th></tr></thead>
            <tbody>
            @forelse($events as $event)
                <tr>
                    <td class="text-nowrap">{{ $event->created_at->format('M j, H:i:s') }}</td>
                    <td><span class="event-label {{ $event->risk_score >= 50 ? 'event-alert' : '' }}">{{ str($event->event_type)->replace('_',' ') }}</span></td>
                    <td>{{ $event->profile?->email ?: ($event->details['email'] ?? '—') }}</td>
                    <td><code>{{ $event->ip_address }}</code></td>
                    <td><span class="risk-score {{ $event->risk_score >= 50 ? 'high' : '' }}">{{ $event->risk_score }}</span></td>
                    <td class="event-details">{{ json_encode($event->details, JSON_UNESCAPED_SLASHES) }}</td>
                </tr>
            @empty<tr><td colspan="6" class="text-center text-muted py-4">No security events yet.</td></tr>@endforelse
            </tbody>
        </table></div>
    </section>

    <section class="admin-card mb-4" id="kyc">
        <div class="admin-section-heading"><div><span class="auth-kicker">Identity operations</span><h2>KYC accounts</h2></div><span class="small text-muted">Latest 50 profiles</span></div>
        <div class="table-responsive"><table class="table admin-table align-middle">
            <thead><tr><th>Applicant</th><th>Email / NIN</th><th>Status</th><th>Face</th><th>NIN slip</th><th>Risk / signals</th><th>Decision</th></tr></thead>
            <tbody>
            @forelse($profiles as $profile)
                <tr>
                    <td>{{ $profile->name }}<small class="d-block text-muted">#{{ $profile->id }} · {{ $profile->created_at->format('M j, H:i') }}</small></td>
                    <td>{{ $profile->email ?: '—' }}<small class="d-block text-muted">{{ $profile->nin ? '•••••••' . substr($profile->nin, -4) : 'No NIN' }}</small></td>
                    <td><span class="event-label">{{ $profile->status }}</span></td>
                    <td><span class="event-label {{ $profile->face_match_passed && $profile->liveness_passed ? '' : 'event-alert' }}">{{ $profile->face_match_passed ? 'Match ' . $profile->face_similarity . '%' : 'Not passed' }}</span><small class="d-block text-muted">{{ $profile->liveness_passed ? 'Liveness passed' : 'Liveness pending' }}</small></td>
                    <td>
                        @if($profile->document_path)<a href="{{ route('admin.kyc.document', $profile) }}" target="_blank" rel="noopener">View PDF</a>@else<span class="text-muted">No slip</span>@endif
                        <small class="d-block">{{ $profile->document_ai_status }} · {{ $profile->document_text_matches ? 'text matched' : 'text pending' }}</small>
                        @if($profile->document_ai_score !== null)<small class="text-muted">AI confidence {{ $profile->document_ai_score }}%</small>@endif
                        @if($profile->document_metadata['flags'] ?? false)<small class="d-block text-warning">{{ implode(', ', $profile->document_metadata['flags']) }}</small>@endif
                        @if($profile->document_ai_status === 'review' && $profile->document_text_matches)
                            <form method="post" action="{{ route('admin.kyc.document-verdict', $profile) }}" class="mt-2">
                                @csrf<input type="hidden" name="document_ai_status" value="clear">
                                <input class="form-control form-control-sm mb-1" name="reason" placeholder="Review reason (required)" minlength="8" required>
                                <button class="btn btn-sm btn-outline-success">Clear after review</button>
                            </form>
                        @elseif($profile->document_ai_status === 'flagged')
                            <small class="d-block text-danger">AI/authenticity flag cannot be overridden.</small>
                        @endif
                    </td>
                    <td><span class="risk-score {{ $profile->risk_score >= 50 ? 'high' : '' }}">{{ $profile->risk_score }}</span>
                        <small class="d-block text-muted">{{ implode(', ', $profile->risk_flags ?: []) ?: 'No flags' }}</small></td>
                    <td><form method="post" action="{{ route('admin.kyc.update', $profile) }}" class="d-flex gap-2">
                        @csrf
                        <select name="status" class="form-select form-select-sm">
                            @foreach(['review'=>'Review','active'=>'Approve','blocked'=>'Block'] as $value=>$label)
                                <option value="{{ $value }}" @selected($profile->status===$value)>{{ $label }}</option>
                            @endforeach
                        </select>
                        <button class="btn btn-sm btn-dark">Save</button>
                    </form>
                        <form method="post" action="{{ route('admin.kyc.reset', $profile) }}" class="mt-2" onsubmit="return confirm('Reset this KYC session, erase uploaded biometric/document files, and suspend its wallet?')">
                            @csrf<button class="btn btn-sm btn-outline-danger">Reset KYC session</button>
                        </form>
                    </td>
                </tr>
            @empty<tr><td colspan="7" class="text-center text-muted py-4">No KYC profiles.</td></tr>@endforelse
            </tbody>
        </table></div>
    </section>

    <div class="row g-4">
        <div class="col-xl-7" id="wallets"><section class="admin-card h-100">
            <div class="admin-section-heading"><div><span class="auth-kicker">Wallet operations</span><h2>Wallets</h2></div><span class="small text-muted">{{ $stats['wallets'] }} total</span></div>
            <div class="table-responsive"><table class="table admin-table align-middle"><thead><tr><th>Wallet ID</th><th>Owner</th><th>Currency</th><th>Balance</th><th>Status</th></tr></thead><tbody>
            @forelse($wallets as $wallet)
                <tr><td><code>{{ $wallet->wallet_id }}</code></td><td>{{ $wallet->profile?->email ?: '—' }}</td><td>{{ $wallet->currency }}</td><td>{{ number_format((float) $wallet->balance, 2) }}</td><td>{{ $wallet->status }}</td></tr>
            @empty<tr><td colspan="5" class="text-center text-muted">No wallets yet.</td></tr>@endforelse
            </tbody></table></div>
        </section></div>
        <div class="col-xl-5" id="ip"><section class="admin-card">
            <div class="admin-section-heading"><div><span class="auth-kicker">Network policy</span><h2>IP management</h2></div></div>
            <form method="post" action="{{ route('admin.ip.store') }}" class="row g-2 mb-3">@csrf
                <div class="col-12"><label class="form-label">IP address</label><input class="form-control" name="ip_address" placeholder="203.0.113.10" required></div>
                <div class="col-5"><select class="form-select" name="action"><option value="block">Block</option><option value="allow">Allow override</option></select></div>
                <div class="col-7"><input class="form-control" name="reason" placeholder="Reason (optional)"></div>
                <div class="col-12"><button class="btn btn-dark btn-sm">Save rule</button></div>
            </form>
            <div class="table-responsive"><table class="table admin-table align-middle"><thead><tr><th>IP</th><th>Policy</th><th>Reason</th><th></th></tr></thead><tbody>
            @forelse($ipRules as $rule)
                <tr><td><code>{{ $rule->ip_address }}</code></td><td><span class="event-label {{ $rule->action==='block'?'event-alert':'' }}">{{ $rule->action }}</span></td><td>{{ $rule->reason ?: '—' }}</td><td><form method="post" action="{{ route('admin.ip.delete', $rule) }}">@csrf @method('DELETE')<button class="btn btn-sm btn-outline-danger">Remove</button></form></td></tr>
            @empty<tr><td colspan="4" class="text-center text-muted">No manual IP rules.</td></tr>@endforelse
            </tbody></table></div>
            <p class="small text-muted mb-0">VPN/proxy checks require IPINFO_TOKEN. An explicit allow rule bypasses automated checks for that address.</p>
        </section></div>
    </div>
</main>
</body>
</html>
