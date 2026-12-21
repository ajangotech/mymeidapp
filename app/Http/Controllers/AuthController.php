<?php

namespace App\Http\Controllers;

use App\Models\KycProfile;
use App\Models\SecurityEvent;
use App\Services\SecurityLogger;
use App\Services\Totp;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;

class AuthController extends Controller
{
    private const AUTHENTICATABLE_STATUSES = [
        'active',
        'face',
        'document',
        'review',
        'verified',
        'blocked',
    ];

    public function showLogin(Request $request)
    {
        $profile = $request->session()->get('pending_profile_id')
            ? KycProfile::find($request->session()->get('pending_profile_id'))
            : null;
        if ($profile && ! $this->canAuthenticate($profile)) {
            $request->session()->forget(['pending_profile_id', 'login_stage']);
            $profile = null;
        }

        return view('auth.login', [
            'stage' => $request->session()->get('login_stage', 'credentials'),
            'profile' => $profile,
            'secret' => $profile && ! $profile->totp_confirmed_at ? $profile->totp_secret : null,
            'otpCode' => config('security.sms_otp_code'),
        ]);
    }

    public function login(Request $request, SecurityLogger $logger)
    {
        $request->merge(['email' => Str::lower(trim((string) $request->input('email')))]);
        $data = $request->validate([
            'email' => ['required', 'email'],
            'password' => ['required', 'string'],
        ]);
        $key = 'login:'.Str::lower($data['email']).'|'.$request->ip();
        if (RateLimiter::tooManyAttempts($key, 8)) {
            $logger->record($request, 'login_throttled', ['email' => $data['email']], null, 65);

            return back()->withErrors(['login' => 'Too many attempts. Try again in '.RateLimiter::availableIn($key).' seconds.']);
        }

        $profile = KycProfile::where('email', $data['email'])->first();
        if (! $profile
            || ! $this->canAuthenticate($profile)
            || ! Hash::check($data['password'], $profile->password)) {
            RateLimiter::hit($key, 300);
            $logger->record($request, 'login_failed', ['email' => $data['email']], $profile, 40);

            return back()->withErrors(['login' => 'These credentials could not be verified.']);
        }

        if ($profile->locked_until && $profile->locked_until->isFuture()) {
            return back()->withErrors(['login' => 'This account is temporarily locked. Contact support.']);
        }

        RateLimiter::clear($key);
        $request->session()->regenerate();
        $request->session()->put([
            'pending_profile_id' => $profile->id,
            'login_stage' => 'sms',
        ]);
        $logger->record($request, 'login_password_verified', [], $profile, 5);

        return redirect()->route('login.show');
    }

    public function verifySms(Request $request, SecurityLogger $logger)
    {
        $data = $request->validate(['otp' => ['required', 'regex:/^\d{6}$/']]);
        $profile = $this->pendingProfile($request);
        $key = 'sms-otp:'.$profile->id.'|'.$request->ip();

        if (RateLimiter::tooManyAttempts($key, 5)) {
            $logger->record($request, 'sms_otp_throttled', [], $profile, 65);

            return redirect()->route('login.show')->withErrors(['otp' => 'Too many code attempts. Try again later.']);
        }

        if (! hash_equals((string) config('security.sms_otp_code'), $data['otp'])) {
            RateLimiter::hit($key, 300);
            $logger->record($request, 'sms_otp_failed', [], $profile, 45);

            return redirect()->route('login.show')->withErrors(['otp' => 'The SMS verification code is incorrect.']);
        }

        RateLimiter::clear($key);
        if (! $profile->totp_secret) {
            $profile->update(['totp_secret' => app(Totp::class)->generateSecret()]);
        }
        $request->session()->put('login_stage', $profile->totp_confirmed_at ? 'totp' : 'setup');
        $logger->record($request, 'sms_otp_verified', [], $profile);

        return redirect()->route('login.show');
    }

    public function verifyTotp(Request $request, Totp $totp, SecurityLogger $logger)
    {
        $data = $request->validate(['code' => ['required', 'regex:/^\d{6}$/']]);
        $profile = $this->pendingProfile($request);
        $key = 'totp:'.$profile->id.'|'.$request->ip();

        if (RateLimiter::tooManyAttempts($key, 5)) {
            $logger->record($request, 'totp_throttled', [], $profile, 70);

            return redirect()->route('login.show')->withErrors(['code' => 'Too many authenticator attempts. Try again later.']);
        }

        $counter = $profile->totp_secret ? $totp->matchingCounter($profile->totp_secret, $data['code']) : null;
        if ($counter === null || ($profile->last_totp_counter !== null && $counter <= $profile->last_totp_counter)) {
            RateLimiter::hit($key, 300);
            $logger->record($request, 'totp_failed', [], $profile, 55);

            return redirect()->route('login.show')->withErrors(['code' => 'The authenticator code is invalid or has already been used.']);
        }

        RateLimiter::clear($key);
        $profile->update(['last_totp_counter' => $counter]);

        if ($request->session()->get('login_stage') === 'setup') {
            $profile->update(['totp_confirmed_at' => now()]);
            $logger->record($request, 'authenticator_enrolled', [], $profile);
        }

        return $this->completeLogin($request, $profile, $logger);
    }

    public function account(Request $request)
    {
        $profile = KycProfile::with('wallet')->findOrFail($request->session()->get('auth_profile_id'));

        return view('auth.account', [
            'profile' => $profile,
            'events' => SecurityEvent::where('kyc_profile_id', $profile->id)->latest()->limit(8)->get(),
        ]);
    }

    public function logout(Request $request, SecurityLogger $logger)
    {
        $profile = KycProfile::find($request->session()->get('auth_profile_id'));
        if ($profile && $profile->active_session_id === $request->session()->getId()) {
            $profile->update(['active_session_id' => null]);
            $logger->record($request, 'logout', [], $profile);
        }

        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()->route('login.show')->with('status', 'You have been securely logged out.');
    }

    private function pendingProfile(Request $request): KycProfile
    {
        abort_unless($request->session()->get('login_stage') && $request->session()->has('pending_profile_id'), 403);
        $profile = KycProfile::findOrFail($request->session()->get('pending_profile_id'));
        abort_unless($this->canAuthenticate($profile), 403, 'These credentials can no longer be used to sign in.');

        return $profile;
    }

    private function canAuthenticate(KycProfile $profile): bool
    {
        return filled($profile->password)
            && in_array($profile->status, self::AUTHENTICATABLE_STATUSES, true);
    }

    private function completeLogin(Request $request, KycProfile $profile, SecurityLogger $logger)
    {
        $oldSessionId = $profile->active_session_id;
        if ($oldSessionId && $oldSessionId !== $request->session()->getId()) {
            $sessionIsActive = DB::table('sessions')
                ->where('id', $oldSessionId)
                ->where('last_activity', '>', now()->subMinutes((int) config('session.lifetime', 120))->timestamp)
                ->exists();
            if ($sessionIsActive) {
                $logger->record($request, 'concurrent_login_blocked', [], $profile, 60);

                return redirect()->route('login.show')->withErrors(['code' => 'This account is already signed in on another device. Sign out there first.']);
            }
        }

        $request->session()->regenerate();
        $request->session()->put('auth_profile_id', $profile->id);
        $request->session()->forget(['pending_profile_id', 'login_stage']);
        $profileUpdates = [
            'active_session_id' => $request->session()->getId(),
            'last_login_at' => now(),
            'locked_until' => null,
        ];

        if ($profile->status !== 'active') {
            $request->session()->put('kyc_profile_id', $profile->id);
            if ($profile->ip_address !== $request->ip()) {
                $logger->record($request, 'kyc_session_resumed_from_new_ip', [
                    'previous_ip' => $profile->ip_address,
                ], $profile, 20);
                $profileUpdates['ip_address'] = $request->ip();
            }
        }

        $profile->update($profileUpdates);
        $logger->record($request, 'login_succeeded', [], $profile);
        RateLimiter::clear('login:'.Str::lower((string) $profile->email).'|'.$request->ip());

        return redirect()->route($profile->status === 'active' ? 'account' : 'kyc.index');
    }
}
