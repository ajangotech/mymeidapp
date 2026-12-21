<?php

namespace Tests\Feature;

use App\Http\Middleware\EnsureAdmin;
use App\Models\AdminUser;
use App\Models\IpRule;
use App\Models\KycProfile;
use App\Models\Wallet;
use App\Services\Totp;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Str;
use Tests\TestCase;

class SecurityAccessTest extends TestCase
{
    use RefreshDatabase;

    private const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/lFcAAAAASUVORK5CYII=';

    public function test_totp_matches_the_rfc_6238_sha1_vector(): void
    {
        $counter = app(Totp::class)->matchingCounter('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', '287082', 59);

        $this->assertSame(1, $counter);
    }

    public function test_account_login_requires_sms_then_authenticator_enrollment(): void
    {
        $profile = KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Verified User',
            'email' => 'verified@example.test',
            'password' => Hash::make('safe-password'),
            'status' => 'active',
        ]);

        $this->post('/login', ['email' => $profile->email, 'password' => 'safe-password'])
            ->assertRedirect('/login')
            ->assertSessionHas('login_stage', 'sms');

        $this->get('/account')->assertRedirect('/login');
        $this->post('/login/sms', ['otp' => '111111'])
            ->assertRedirect('/login');
        $this->post('/login/sms', ['otp' => '123456'])
            ->assertRedirect('/login')
            ->assertSessionHas('login_stage', 'setup');

        $this->get('/login')
            ->assertOk()
            ->assertSee('One-time setup key')
            ->assertSee('data-totp-uri=', false)
            ->assertSee('Authenticator setup QR code');
        $this->get('/account')->assertRedirect('/login');
    }

    public function test_incomplete_kyc_user_can_login_and_resume_without_resetting_face_attempts(): void
    {
        config(['session.driver' => 'database']);
        $profile = $this->createKycLoginProfile('face', 2, '203.0.113.20');
        $this->stubValidTotp();

        $this->post('/login', ['email' => $profile->email, 'password' => 'safe-password'])
            ->assertRedirect('/login')
            ->assertSessionHas('login_stage', 'sms');
        $this->post('/login/sms', ['otp' => '123456'])
            ->assertRedirect('/login')
            ->assertSessionHas('login_stage', 'totp');

        $loginResponse = $this->post('/login/authenticator', ['code' => '654321']);
        $loginResponse
            ->assertRedirect('/kyc')
            ->assertSessionHas('auth_profile_id', $profile->id)
            ->assertSessionHas('kyc_profile_id', $profile->id);
        $sessionCookie = $loginResponse->getCookie(config('session.cookie'));
        $this->assertNotNull($sessionCookie);
        $this->withCookie(config('session.cookie'), $sessionCookie->getValue());

        $profile->refresh();
        $this->assertSame('face', $profile->status);
        $this->assertSame(2, $profile->face_verification_attempts);
        $this->assertSame('127.0.0.1', $profile->ip_address);
        $this->assertNotNull($profile->active_session_id);
        $this->assertSame($profile->active_session_id, session()->getId());
        $this->assertDatabaseHas('security_events', [
            'event_type' => 'kyc_session_resumed_from_new_ip',
            'kyc_profile_id' => $profile->id,
        ]);

        $this->get('/kyc')
            ->assertOk()
            ->assertSee('data-resume-page="3"', false)
            ->assertSee('1 face/liveness attempt(s) remaining.');
        $this->assertSame($profile->active_session_id, session()->getId());
        $this->get('/account')->assertRedirect('/kyc')->assertSessionHas('auth_profile_id', $profile->id);

        $this->post('/logout')
            ->assertRedirect('/login')
            ->assertSessionMissing('auth_profile_id');
        $this->assertNull($profile->fresh()->active_session_id);
    }

    public function test_blocked_kyc_user_can_login_but_attempt_limit_and_account_restriction_remain(): void
    {
        config(['session.driver' => 'database']);
        $profile = $this->createKycLoginProfile('blocked', 3);
        $this->stubValidTotp();

        $this->post('/login', ['email' => $profile->email, 'password' => 'safe-password'])
            ->assertRedirect('/login');
        $this->post('/login/sms', ['otp' => '123456'])
            ->assertRedirect('/login');
        $loginResponse = $this->post('/login/authenticator', ['code' => '654321']);
        $loginResponse
            ->assertRedirect('/kyc')
            ->assertSessionHas('auth_profile_id', $profile->id);
        $sessionCookie = $loginResponse->getCookie(config('session.cookie'));
        $this->assertNotNull($sessionCookie);
        $this->withCookie(config('session.cookie'), $sessionCookie->getValue());

        $profile->refresh();
        $this->assertSame('blocked', $profile->status);
        $this->assertSame(3, $profile->face_verification_attempts);

        $this->get('/kyc')
            ->assertOk()
            ->assertSee('data-profile-status="blocked"', false)
            ->assertSee('0 face/liveness attempt(s) remaining.');
        $this->get('/account')->assertRedirect('/kyc');
        $this->assertSame(3, $profile->fresh()->face_verification_attempts);
    }

    public function test_kyc_profile_without_account_details_cannot_login(): void
    {
        $profile = KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Applicant',
            'email' => 'nin-stage@example.test',
            'password' => Hash::make('safe-password'),
            'status' => 'nin',
        ]);

        $this->from('/login')
            ->post('/login', ['email' => $profile->email, 'password' => 'safe-password'])
            ->assertRedirect('/login')
            ->assertSessionHasErrors('login')
            ->assertSessionMissing('login_stage');
    }

    public function test_admin_console_requires_admin_authentication(): void
    {
        $this->get('/admin')->assertRedirect('/admin/login');
    }

    public function test_admin_password_alone_does_not_grant_console_access(): void
    {
        AdminUser::create([
            'name' => 'Operations',
            'email' => 'admin@example.test',
            'password' => Hash::make('safe-admin-password'),
            'is_active' => true,
        ]);

        $this->post('/admin/login', [
            'email' => 'admin@example.test',
            'password' => 'safe-admin-password',
        ])->assertRedirect('/admin/login')->assertSessionHas('admin_login_stage', 'setup');

        $this->get('/admin/login')->assertOk()->assertSee('data-totp-uri=', false);
        $this->get('/admin')->assertRedirect('/admin/login');
    }

    public function test_admin_dashboard_lists_verification_and_login_sessions(): void
    {
        $sessionId = 'account-session-id';
        KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Applicant Session',
            'email' => 'sessions@example.test',
            'status' => 'active',
            'ip_address' => '203.0.113.12',
            'active_session_id' => $sessionId,
        ]);
        DB::table('sessions')->insert([
            'id' => $sessionId,
            'user_id' => null,
            'ip_address' => '203.0.113.12',
            'user_agent' => 'Test Browser',
            'payload' => '',
            'last_activity' => now()->timestamp,
        ]);

        $this->withoutMiddleware(EnsureAdmin::class)
            ->get('/admin')
            ->assertOk()
            ->assertSee('Active login sessions')
            ->assertSee('Verification sessions')
            ->assertSee('sessions@example.test')
            ->assertSee('Test Browser')
            ->assertSee('203.0.113.12');
    }

    public function test_admin_can_revoke_an_account_login_session(): void
    {
        $sessionId = 'account-session-to-revoke';
        $profile = KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Applicant Session',
            'email' => 'sessions@example.test',
            'status' => 'active',
            'active_session_id' => $sessionId,
        ]);
        DB::table('sessions')->insert([
            'id' => $sessionId,
            'user_id' => null,
            'ip_address' => '203.0.113.12',
            'user_agent' => 'Test Browser',
            'payload' => '',
            'last_activity' => now()->timestamp,
        ]);

        $this->withoutMiddleware(EnsureAdmin::class)
            ->withSession(['admin_user_id' => 1])
            ->post('/admin/sessions/users/'.$profile->id.'/revoke')
            ->assertRedirect();

        $this->assertNull($profile->fresh()->active_session_id);
        $this->assertDatabaseMissing('sessions', ['id' => $sessionId]);
        $this->assertDatabaseHas('security_events', [
            'event_type' => 'admin_user_session_revoked',
            'kyc_profile_id' => $profile->id,
        ]);
    }

    public function test_admin_can_revoke_another_administrators_login_session(): void
    {
        $sessionId = 'admin-session-to-revoke';
        $admin = AdminUser::create([
            'name' => 'Other administrator',
            'email' => 'other-admin@example.test',
            'password' => Hash::make('safe-admin-password'),
            'is_active' => true,
            'active_session_id' => $sessionId,
        ]);
        DB::table('sessions')->insert([
            'id' => $sessionId,
            'user_id' => null,
            'ip_address' => '203.0.113.12',
            'user_agent' => 'Test Browser',
            'payload' => '',
            'last_activity' => now()->timestamp,
        ]);

        $this->withoutMiddleware(EnsureAdmin::class)
            ->withSession(['admin_user_id' => 1])
            ->post('/admin/sessions/admins/'.$admin->id.'/revoke')
            ->assertRedirect();

        $this->assertNull($admin->fresh()->active_session_id);
        $this->assertDatabaseMissing('sessions', ['id' => $sessionId]);
        $this->assertDatabaseHas('security_events', [
            'event_type' => 'admin_admin_session_revoked',
        ]);
    }

    public function test_admin_can_reset_kyc_session_and_remove_biometric_uploads(): void
    {
        Storage::fake('local');
        $selfiePath = 'kyc/selfies/session.jpg';
        $documentPath = 'kyc/documents/session.pdf';
        Storage::disk('local')->put($selfiePath, 'selfie');
        Storage::disk('local')->put($documentPath, 'document');
        $sessionId = 'account-session-to-reset';
        $profile = KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Applicant',
            'email' => 'applicant@example.test',
            'nin_hash' => hash('sha256', 'nin'),
            'nin' => '12345678901',
            'nin_photo' => self::PNG,
            'selfie_path' => $selfiePath,
            'document_path' => $documentPath,
            'status' => 'active',
            'active_session_id' => $sessionId,
            'face_match_passed' => true,
            'liveness_passed' => true,
            'face_verification_attempts' => 3,
        ]);
        Wallet::create([
            'kyc_profile_id' => $profile->id,
            'wallet_id' => (string) Str::uuid(),
            'currency' => 'USDT',
            'balance' => 10,
            'status' => 'active',
        ]);
        DB::table('sessions')->insert([
            'id' => $sessionId,
            'user_id' => null,
            'ip_address' => '203.0.113.12',
            'user_agent' => 'Test Browser',
            'payload' => '',
            'last_activity' => now()->timestamp,
        ]);
        $oldVerificationSession = $profile->verification_session;

        $this->withoutMiddleware(EnsureAdmin::class)
            ->withSession(['admin_user_id' => 1])
            ->post('/admin/kyc/'.$profile->id.'/reset')
            ->assertRedirect();

        $profile->refresh();
        $this->assertNotSame($oldVerificationSession, $profile->verification_session);
        $this->assertSame('started', $profile->status);
        $this->assertNull($profile->email);
        $this->assertNull($profile->nin_hash);
        $this->assertNull($profile->nin);
        $this->assertNull($profile->nin_photo);
        $this->assertFalse($profile->face_match_passed);
        $this->assertFalse($profile->liveness_passed);
        $this->assertSame(0, $profile->face_verification_attempts);
        $this->assertNull($profile->active_session_id);
        Storage::disk('local')->assertMissing($selfiePath);
        Storage::disk('local')->assertMissing($documentPath);
        $this->assertDatabaseMissing('sessions', ['id' => $sessionId]);
        $this->assertSame('suspended', $profile->wallet->status);
        $this->assertSame(10.0, (float) $profile->wallet->balance);
        $this->assertDatabaseHas('security_events', [
            'event_type' => 'admin_kyc_session_reset',
            'kyc_profile_id' => $profile->id,
        ]);
    }

    public function test_account_session_is_rejected_if_its_session_id_is_not_current(): void
    {
        $profile = KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Verified User',
            'email' => 'verified@example.test',
            'password' => Hash::make('safe-password'),
            'status' => 'active',
            'active_session_id' => 'another-session-id',
        ]);

        $this->withSession(['auth_profile_id' => $profile->id])
            ->get('/account')
            ->assertRedirect('/login');
    }

    public function test_duplicate_nin_attempt_is_rejected_and_audited(): void
    {
        $nin = '12345678901';
        $ninHash = hash_hmac('sha256', $nin, config('security.nin_hash_key'));
        KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Existing',
            'email' => 'existing@example.test',
            'nin_hash' => $ninHash,
            'status' => 'active',
            'ip_address' => '127.0.0.1',
        ]);
        $applicant = KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Applicant',
            'ip_address' => '127.0.0.1',
        ]);

        $this->withSession(['kyc_profile_id' => $applicant->id])
            ->postJson('/kyc/nin', ['nin' => $nin, 'consent' => true])
            ->assertUnprocessable()
            ->assertJsonPath('ok', false);

        $this->assertDatabaseHas('security_events', [
            'event_type' => 'duplicate_nin_attempt',
            'kyc_profile_id' => $applicant->id,
        ]);
    }

    public function test_manual_ip_block_records_an_event_and_denies_the_request(): void
    {
        IpRule::create(['ip_address' => '203.0.113.9', 'action' => 'block', 'reason' => 'abuse']);

        $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.9'])
            ->get('/')
            ->assertForbidden();

        $this->assertDatabaseHas('security_events', [
            'event_type' => 'ip_blocked',
            'ip_address' => '203.0.113.9',
        ]);
    }

    public function test_trusted_reverse_proxy_forwarded_ip_is_used_for_ip_rules(): void
    {
        IpRule::create(['ip_address' => '8.8.8.8', 'action' => 'block', 'reason' => 'blocked visitor']);

        $this->withServerVariables([
            'REMOTE_ADDR' => '127.0.0.1',
            'HTTP_X_FORWARDED_FOR' => '8.8.8.8',
        ])->get('/')->assertForbidden();

        $this->assertDatabaseHas('security_events', [
            'event_type' => 'ip_blocked',
            'ip_address' => '8.8.8.8',
        ]);
    }

    public function test_configured_vpn_signal_is_blocked_on_first_page_visit(): void
    {
        config([
            'security.ipinfo_token' => 'test-token',
            'security.ipinfo_api_mode' => 'plus',
            'security.ip_risk_fail_closed' => false,
        ]);
        Cache::flush();
        Http::fake(['api.ipinfo.io/*' => Http::response([
            'is_vpn' => true,
            'is_proxy' => false,
            'is_tor' => false,
            'is_relay' => false,
        ], 200)]);

        $this->withServerVariables(['REMOTE_ADDR' => '8.8.8.8'])
            ->get('/')
            ->assertForbidden();

        $this->assertDatabaseHas('security_events', [
            'event_type' => 'vpn_or_proxy_blocked',
            'ip_address' => '8.8.8.8',
        ]);
        Http::assertSent(fn ($request) => str_contains($request->url(), 'api.ipinfo.io/lookup/8.8.8.8/anonymous')
            && str_contains($request->url(), 'token=test-token'));
    }

    public function test_ipinfo_auto_mode_falls_back_to_core_anonymous_response(): void
    {
        config(['security.ipinfo_token' => 'test-token', 'security.ipinfo_api_mode' => 'auto']);
        Cache::flush();
        Http::fake([
            'api.ipinfo.io/lookup/8.8.8.8/anonymous*' => Http::response([], 404),
            'api.ipinfo.io/lookup/8.8.8.8*' => Http::response([
                'is_anonymous' => true,
                'is_hosting' => false,
            ], 200),
        ]);

        $this->withServerVariables(['REMOTE_ADDR' => '8.8.8.8'])
            ->get('/')
            ->assertForbidden();

        $this->assertDatabaseHas('security_events', [
            'event_type' => 'vpn_or_proxy_blocked',
            'ip_address' => '8.8.8.8',
        ]);
        Http::assertSentCount(2);
    }

    public function test_explicit_ip_allow_rule_overrides_provider_vpn_signal(): void
    {
        config(['security.ipinfo_token' => 'test-token']);
        Cache::flush();
        Http::fake(['api.ipinfo.io/*' => Http::response([
            'is_vpn' => true,
            'is_proxy' => false,
            'is_tor' => false,
            'is_relay' => false,
        ], 200)]);
        IpRule::create(['ip_address' => '8.8.8.8', 'action' => 'allow', 'reason' => 'approved office']);

        $this->withServerVariables(['REMOTE_ADDR' => '8.8.8.8'])->get('/')->assertOk();
        Http::assertNothingSent();
    }

    private function createKycLoginProfile(string $status, int $attempts, ?string $ipAddress = '127.0.0.1'): KycProfile
    {
        return KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'KYC Applicant',
            'email' => 'kyc-applicant@example.test',
            'password' => Hash::make('safe-password'),
            'status' => $status,
            'face_verification_attempts' => $attempts,
            'totp_secret' => 'ABCDEFGHIJKLMNOP',
            'totp_confirmed_at' => now(),
            'ip_address' => $ipAddress,
        ]);
    }

    private function stubValidTotp(): void
    {
        $this->app->instance(Totp::class, new class extends Totp
        {
            public function matchingCounter(string $secret, string $code, ?int $timestamp = null): ?int
            {
                return 100;
            }
        });
    }
}
