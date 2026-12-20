<?php

namespace Tests\Feature;

use App\Models\IpRule;
use App\Models\AdminUser;
use App\Models\KycProfile;
use App\Models\SecurityEvent;
use App\Services\Totp;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Cache;
use Tests\TestCase;

class SecurityAccessTest extends TestCase
{
    use RefreshDatabase;

    public function test_totp_matches_the_rfc_6238_sha1_vector(): void
    {
        $counter = app(Totp::class)->matchingCounter('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', '287082', 59);

        $this->assertSame(1, $counter);
    }

    public function test_account_login_requires_sms_then_authenticator_enrollment(): void
    {
        $profile = KycProfile::create([
            'verification_session' => (string) \Illuminate\Support\Str::uuid(),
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
            'verification_session' => (string) \Illuminate\Support\Str::uuid(),
            'name' => 'Applicant Session',
            'email' => 'sessions@example.test',
            'status' => 'active',
            'ip_address' => '203.0.113.12',
            'active_session_id' => $sessionId,
        ]);
        \Illuminate\Support\Facades\DB::table('sessions')->insert([
            'id' => $sessionId,
            'user_id' => null,
            'ip_address' => '203.0.113.12',
            'user_agent' => 'Test Browser',
            'payload' => '',
            'last_activity' => now()->timestamp,
        ]);

        $this->withoutMiddleware(\App\Http\Middleware\EnsureAdmin::class)
            ->get('/admin')
            ->assertOk()
            ->assertSee('Active login sessions')
            ->assertSee('Verification sessions')
            ->assertSee('sessions@example.test')
            ->assertSee('Test Browser')
            ->assertSee('203.0.113.12');
    }

    public function test_account_session_is_rejected_if_its_session_id_is_not_current(): void
    {
        $profile = KycProfile::create([
            'verification_session' => (string) \Illuminate\Support\Str::uuid(),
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
            'verification_session' => (string) \Illuminate\Support\Str::uuid(),
            'name' => 'Existing',
            'email' => 'existing@example.test',
            'nin_hash' => $ninHash,
            'status' => 'active',
            'ip_address' => '127.0.0.1',
        ]);
        $applicant = KycProfile::create([
            'verification_session' => (string) \Illuminate\Support\Str::uuid(),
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

    public function test_configured_vpn_signal_is_blocked_on_first_page_visit(): void
    {
        config(['security.ipinfo_token' => 'test-token', 'security.ip_risk_fail_closed' => false]);
        Cache::flush();
        Http::fake(['ipinfo.io/*' => Http::response(['vpn' => true, 'proxy' => false, 'tor' => false], 200)]);

        $this->withServerVariables(['REMOTE_ADDR' => '8.8.8.8'])
            ->get('/')
            ->assertForbidden();

        $this->assertDatabaseHas('security_events', [
            'event_type' => 'vpn_or_proxy_blocked',
            'ip_address' => '8.8.8.8',
        ]);
        Http::assertSent(fn ($request) => str_contains($request->url(), 'ipinfo.io/8.8.8.8/privacy'));
    }

    public function test_explicit_ip_allow_rule_overrides_provider_vpn_signal(): void
    {
        config(['security.ipinfo_token' => 'test-token']);
        Cache::flush();
        Http::fake(['ipinfo.io/*' => Http::response(['vpn' => true], 200)]);
        IpRule::create(['ip_address' => '8.8.8.8', 'action' => 'allow', 'reason' => 'approved office']);

        $this->withServerVariables(['REMOTE_ADDR' => '8.8.8.8'])->get('/')->assertOk();
        Http::assertNothingSent();
    }
}
