<?php

namespace App\Http\Controllers;

use App\Models\AdminUser;
use App\Models\IpRule;
use App\Models\KycProfile;
use App\Models\SecurityEvent;
use App\Models\Wallet;
use App\Services\SecurityLogger;
use App\Services\Totp;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Str;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

class AdminController extends Controller
{
    public function showLogin(Request $request)
    {
        $admin = AdminUser::find($request->session()->get('pending_admin_id'));
        if ($admin && ! $admin->is_active) {
            $request->session()->forget(['pending_admin_id', 'admin_login_stage']);
            $admin = null;
        }

        return view('admin.login', [
            'stage' => $request->session()->get('admin_login_stage', 'credentials'),
            'admin' => $admin,
            'secret' => $admin && ! $admin->totp_confirmed_at ? $admin->totp_secret : null,
        ]);
    }

    public function login(Request $request, SecurityLogger $logger)
    {
        $data = $request->validate([
            'email' => ['required', 'email'],
            'password' => ['required', 'string'],
        ]);
        $key = 'admin-login:'.Str::lower($data['email']).'|'.$request->ip();
        if (RateLimiter::tooManyAttempts($key, 5)) {
            $logger->record($request, 'admin_login_throttled', ['email' => $data['email']], null, 80);

            return back()->withErrors(['login' => 'Too many sign-in attempts. Try again later.']);
        }

        $admin = AdminUser::where('email', $data['email'])->first();
        if (! $admin || ! $admin->is_active || ! Hash::check($data['password'], $admin->password)) {
            RateLimiter::hit($key, 300);
            $logger->record($request, 'admin_login_failed', ['email' => $data['email']], null, 65);

            return back()->withErrors(['login' => 'The administrator credentials could not be verified.']);
        }

        RateLimiter::clear($key);
        $request->session()->regenerate();
        if (! $admin->totp_secret) {
            $admin->update(['totp_secret' => app(Totp::class)->generateSecret()]);
        }
        $request->session()->put([
            'pending_admin_id' => $admin->id,
            'admin_login_stage' => $admin->totp_confirmed_at ? 'totp' : 'setup',
        ]);
        $logger->record($request, 'admin_password_verified', ['email' => $admin->email], null, 10);

        return redirect()->route('admin.login');
    }

    public function verifyTotp(Request $request, Totp $totp, SecurityLogger $logger)
    {
        $data = $request->validate(['code' => ['required', 'regex:/^\d{6}$/']]);
        $admin = AdminUser::findOrFail($request->session()->get('pending_admin_id'));
        if (! $admin->is_active) {
            $request->session()->forget(['pending_admin_id', 'admin_login_stage']);

            return redirect()->route('admin.login')->withErrors(['login' => 'This administrator account is disabled.']);
        }
        $key = 'admin-totp:'.$admin->id.'|'.$request->ip();
        if (RateLimiter::tooManyAttempts($key, 5)) {
            $logger->record($request, 'admin_totp_throttled', [], null, 85);

            return redirect()->route('admin.login')->withErrors(['code' => 'Too many authenticator attempts. Try again later.']);
        }

        $counter = $admin->totp_secret ? $totp->matchingCounter($admin->totp_secret, $data['code']) : null;
        if ($counter === null || ($admin->last_totp_counter !== null && $counter <= $admin->last_totp_counter)) {
            RateLimiter::hit($key, 300);
            $logger->record($request, 'admin_totp_failed', [], null, 75);

            return redirect()->route('admin.login')->withErrors(['code' => 'The authenticator code is invalid or has already been used.']);
        }

        if ($admin->active_session_id && $admin->active_session_id !== $request->session()->getId()) {
            $active = DB::table('sessions')
                ->where('id', $admin->active_session_id)
                ->where('last_activity', '>', now()->subMinutes((int) config('session.lifetime', 120))->timestamp)
                ->exists();
            if ($active) {
                $logger->record($request, 'admin_concurrent_login_blocked', ['email' => $admin->email], null, 85);

                return redirect()->route('admin.login')->withErrors(['code' => 'This admin account is already signed in elsewhere.']);
            }
        }

        RateLimiter::clear($key);
        $wasSetup = $request->session()->get('admin_login_stage') === 'setup';
        $request->session()->regenerate();
        $request->session()->put('admin_user_id', $admin->id);
        $request->session()->forget(['pending_admin_id', 'admin_login_stage']);
        $admin->update([
            'last_totp_counter' => $counter,
            'totp_confirmed_at' => $admin->totp_confirmed_at ?: now(),
            'last_login_at' => now(),
            'active_session_id' => $request->session()->getId(),
        ]);
        $logger->record($request, $wasSetup ? 'admin_authenticator_enrolled' : 'admin_login_succeeded', [], null);

        return redirect()->route('admin.dashboard');
    }

    public function dashboard(Request $request)
    {
        $userSessions = DB::table('kyc_profiles as profiles')
            ->leftJoin('sessions', 'sessions.id', '=', 'profiles.active_session_id')
            ->whereNotNull('profiles.active_session_id')
            ->select([
                'profiles.email as account',
                'profiles.id as profile_id',
                'profiles.active_session_id as session_id',
                'sessions.ip_address',
                'sessions.user_agent',
                'sessions.last_activity',
            ])
            ->get()
            ->map(fn ($session) => (object) [
                'type' => 'user',
                'record_id' => $session->profile_id,
                'account' => $session->account,
                'session_id' => $session->session_id,
                'ip_address' => $session->ip_address,
                'user_agent' => $session->user_agent,
                'last_activity' => $session->last_activity,
                'is_current' => false,
            ]);

        $adminSessions = DB::table('admin_users as admins')
            ->leftJoin('sessions', 'sessions.id', '=', 'admins.active_session_id')
            ->whereNotNull('admins.active_session_id')
            ->select([
                'admins.email as account',
                'admins.id as admin_id',
                'admins.active_session_id as session_id',
                'sessions.ip_address',
                'sessions.user_agent',
                'sessions.last_activity',
            ])
            ->get()
            ->map(fn ($session) => (object) [
                'type' => 'admin',
                'record_id' => $session->admin_id,
                'account' => $session->account,
                'session_id' => $session->session_id,
                'ip_address' => $session->ip_address,
                'user_agent' => $session->user_agent,
                'last_activity' => $session->last_activity,
                'is_current' => $session->session_id === $request->session()->getId(),
            ]);

        return view('admin.dashboard', [
            'stats' => [
                'accounts' => KycProfile::count(),
                'active' => KycProfile::where('status', 'active')->count(),
                'suspicious' => KycProfile::where('risk_score', '>=', 50)->count(),
                'attempts' => SecurityEvent::whereIn('event_type', [
                    'registration_attempt', 'nin_verification_attempt', 'duplicate_nin_attempt',
                    'device_reuse_attempt', 'login_failed', 'sms_otp_failed', 'totp_failed',
                    'face_verification_failed', 'nin_slip_content_mismatch',
                ])->count(),
                'blocked_ips' => IpRule::where('action', 'block')->count(),
                'wallets' => Wallet::count(),
            ],
            'events' => SecurityEvent::with('profile')->latest()->limit(100)->get(),
            'profiles' => KycProfile::with('wallet')->latest()->limit(50)->get(),
            'wallets' => Wallet::with('profile')->latest()->limit(50)->get(),
            'ipRules' => IpRule::latest()->get(),
            'sessions' => $userSessions->concat($adminSessions)
                ->sortByDesc('last_activity')
                ->take(100)
                ->values(),
            'verificationSessions' => KycProfile::latest()
                ->limit(50)
                ->get(['id', 'verification_session', 'status', 'ip_address', 'device_hash', 'risk_score', 'created_at']),
        ]);
    }

    public function revokeUserSession(Request $request, KycProfile $profile, SecurityLogger $logger)
    {
        $sessionId = $profile->active_session_id;
        if (! $sessionId) {
            throw new NotFoundHttpException('This account has no active session.');
        }

        DB::transaction(function () use ($profile, $sessionId, $request, $logger) {
            DB::table('sessions')->where('id', $sessionId)->delete();
            $profile->update(['active_session_id' => null]);
            $logger->record($request, 'admin_user_session_revoked', [
                'session_id' => $sessionId,
                'email' => $profile->email,
            ], $profile, 20);
        });

        return back()->with('status', 'Account login session ended.');
    }

    public function revokeAdminSession(Request $request, AdminUser $admin, SecurityLogger $logger)
    {
        $sessionId = $admin->active_session_id;
        if (! $sessionId) {
            throw new NotFoundHttpException('This administrator has no active session.');
        }
        if ($sessionId === $request->session()->getId()) {
            return back()->withErrors(['session' => 'You cannot end your own current admin session here.']);
        }

        DB::transaction(function () use ($admin, $sessionId, $request, $logger) {
            DB::table('sessions')->where('id', $sessionId)->delete();
            $admin->update(['active_session_id' => null]);
            $logger->record($request, 'admin_admin_session_revoked', [
                'session_id' => $sessionId,
                'email' => $admin->email,
            ], null, 25);
        });

        return back()->with('status', 'Administrator login session ended.');
    }

    public function resetVerificationSession(Request $request, KycProfile $profile, SecurityLogger $logger)
    {
        $storedPaths = array_values(array_filter([
            $profile->selfie_path,
            $profile->document_path,
        ]));
        if ($storedPaths && ! Storage::disk('local')->delete($storedPaths)) {
            return back()->withErrors(['session' => 'Uploaded verification files could not be removed; the session was not reset.']);
        }

        DB::transaction(function () use ($profile, $request, $logger) {
            if ($profile->active_session_id) {
                DB::table('sessions')->where('id', $profile->active_session_id)->delete();
            }

            $previousSession = $profile->verification_session;
            $profile->update([
                'verification_session' => (string) Str::uuid(),
                'name' => 'New applicant',
                'email' => null,
                'password' => null,
                'phone' => null,
                'nin_hash' => null,
                'nin' => null,
                'first_name' => null,
                'middle_name' => null,
                'last_name' => null,
                'birthdate' => null,
                'gender' => null,
                'country' => null,
                'nationality' => null,
                'residence_state' => null,
                'city' => null,
                'address' => null,
                'nin_photo' => null,
                'selfie_path' => null,
                'document_path' => null,
                'status' => 'started',
                'risk_score' => 0,
                'risk_flags' => [],
                'totp_secret' => null,
                'totp_confirmed_at' => null,
                'active_session_id' => null,
                'last_login_at' => null,
                'locked_until' => null,
                'last_totp_counter' => null,
                'liveness_passed' => false,
                'face_match_passed' => false,
                'face_similarity' => null,
                'face_verification_attempts' => 0,
                'document_text_matches' => false,
                'document_ai_status' => 'pending',
                'document_ai_score' => null,
                'document_metadata' => null,
            ]);
            $profile->wallet()->update(['status' => 'suspended']);
            $logger->record($request, 'admin_kyc_session_reset', [
                'previous_verification_session' => $previousSession,
                'verification_session' => $profile->verification_session,
            ], $profile, 20);
        });

        return back()->with('status', 'KYC session reset. Uploaded biometric and document files were removed.');
    }

    public function addIpRule(Request $request, SecurityLogger $logger)
    {
        $data = $request->validate([
            'ip_address' => ['required', 'ip'],
            'action' => ['required', 'in:block,allow'],
            'reason' => ['nullable', 'string', 'max:255'],
        ]);
        $admin = AdminUser::findOrFail($request->session()->get('admin_user_id'));
        IpRule::updateOrCreate(
            ['ip_address' => $data['ip_address']],
            ['action' => $data['action'], 'reason' => $data['reason'] ?? null, 'created_by' => $admin->email],
        );
        $logger->record($request, 'admin_ip_rule_changed', $data, null, 30);

        return back()->with('status', 'IP access rule saved.');
    }

    public function deleteIpRule(Request $request, IpRule $ipRule, SecurityLogger $logger)
    {
        $ipAddress = $ipRule->ip_address;
        $ipRule->delete();
        $logger->record($request, 'admin_ip_rule_removed', ['ip_address' => $ipAddress], null, 20);

        return back()->with('status', 'IP rule removed.');
    }

    public function updateKyc(Request $request, KycProfile $profile, SecurityLogger $logger)
    {
        $data = $request->validate(['status' => ['required', 'in:active,blocked,review']]);
        if ($data['status'] === 'active' && (
            ! $profile->nin_hash
            || ! $profile->selfie_path
            || ! $profile->face_match_passed
            || ! $profile->liveness_passed
            || ! $profile->document_path
            || ! $profile->document_text_matches
            || $profile->document_ai_status !== 'clear'
            || $profile->risk_score >= 70
        )) {
            return back()->withErrors(['kyc' => 'This profile does not meet verification or risk requirements for approval.']);
        }
        $profile->update(['status' => $data['status']]);
        if ($data['status'] !== 'active') {
            $profile->update(['active_session_id' => null]);
        }
        if ($data['status'] === 'active') {
            $wallet = Wallet::firstOrCreate(
                ['kyc_profile_id' => $profile->id],
                ['wallet_id' => (string) Str::uuid(), 'currency' => 'USDT', 'status' => 'active'],
            );
            $wallet->update(['status' => 'active']);
        }
        $logger->record($request, 'admin_kyc_status_changed', ['status' => $data['status']], $profile, 20);

        return back()->with('status', 'KYC status updated.');
    }

    public function showDocument(Request $request, KycProfile $profile, SecurityLogger $logger)
    {
        abort_unless($profile->document_path && Storage::disk('local')->exists($profile->document_path), 404);
        $logger->record($request, 'admin_nin_slip_viewed', ['profile_id' => $profile->id], $profile);

        return response(Storage::disk('local')->get($profile->document_path), 200, [
            'Content-Type' => 'application/pdf',
            'Content-Disposition' => 'inline; filename="nin-slip-'.$profile->id.'.pdf"',
            'Cache-Control' => 'private, no-store, max-age=0',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }

    public function updateDocumentReview(Request $request, KycProfile $profile, SecurityLogger $logger)
    {
        $data = $request->validate([
            'document_ai_status' => ['required', 'in:clear,review,flagged'],
            'reason' => ['required', 'string', 'min:8', 'max:500'],
        ]);

        if ($profile->document_ai_status === 'flagged' && $data['document_ai_status'] !== 'flagged') {
            return back()->withErrors([
                'document' => 'An automated AI/authenticity flag cannot be downgraded by manual review.',
            ]);
        }

        if ($data['document_ai_status'] === 'clear'
            && (! $profile->document_text_matches || $profile->document_ai_status !== 'review')) {
            return back()->withErrors([
                'document' => 'Only text-matched documents awaiting manual review can be cleared. Documents flagged as AI-generated cannot be overridden.',
            ]);
        }

        $profile->update([
            'document_ai_status' => $data['document_ai_status'],
            'status' => $data['document_ai_status'] === 'clear'
                ? 'verified'
                : ($data['document_ai_status'] === 'flagged' ? 'blocked' : 'review'),
            'active_session_id' => $data['document_ai_status'] === 'flagged' ? null : $profile->active_session_id,
        ]);
        $logger->record($request, 'admin_document_verdict_changed', [
            'status' => $data['document_ai_status'],
            'reason' => $data['reason'],
        ], $profile, $data['document_ai_status'] === 'flagged' ? 95 : 10);

        return back()->with('status', 'Document verdict saved.');
    }

    public function logout(Request $request, SecurityLogger $logger)
    {
        $admin = AdminUser::find($request->session()->get('admin_user_id'));
        if ($admin && $admin->active_session_id === $request->session()->getId()) {
            $admin->update(['active_session_id' => null]);
            $logger->record($request, 'admin_logout', [], null);
        }
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()->route('admin.login');
    }
}
