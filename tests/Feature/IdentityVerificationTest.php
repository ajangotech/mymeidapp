<?php

namespace Tests\Feature;

use App\Models\KycProfile;
use App\Services\NinSlipVerificationService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Str;
use Tests\TestCase;

class IdentityVerificationTest extends TestCase
{
    use RefreshDatabase;

    private const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/lFcAAAAASUVORK5CYII=';

    public function test_nin_portrait_is_served_only_for_the_current_verification_session(): void
    {
        $profile = KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Applicant',
            'ip_address' => '127.0.0.1',
            'nin_photo' => self::PNG,
        ]);

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->get('/kyc/nin-photo')
            ->assertOk()
            ->assertHeader('Content-Type', 'image/png')
            ->assertHeader('Cache-Control', 'max-age=0, no-store, private');

        $this->withSession(['kyc_profile_id' => null])->get('/kyc/nin-photo')->assertNotFound();
    }

    public function test_face_match_fails_closed_when_biometric_provider_is_not_configured(): void
    {
        config([
            'services.biometric.url' => null,
            'services.biometric.token' => null,
        ]);
        $profile = $this->profileWithPortrait();
        $this->withSession(['kyc_profile_id' => $profile->id])
            ->post('/kyc/selfie', $this->liveCapture())
            ->assertServiceUnavailable()
            ->assertJsonPath('ok', false);

        $this->assertDatabaseHas('security_events', [
            'event_type' => 'biometric_provider_not_configured',
            'kyc_profile_id' => $profile->id,
        ]);
        $this->assertNull($profile->fresh()->selfie_path);
        $this->assertSame(0, $profile->fresh()->face_verification_attempts);
    }

    public function test_biometric_provider_error_does_not_consume_a_face_attempt(): void
    {
        config([
            'services.biometric.url' => 'https://biometric.example/verify',
            'services.biometric.token' => 'test-token',
        ]);
        Http::fake(['biometric.example/*' => Http::response(['detail' => 'temporarily unavailable'], 503)]);
        $profile = $this->profileWithPortrait();

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->post('/kyc/selfie', $this->liveCapture())
            ->assertStatus(502)
            ->assertJsonPath('ok', false);

        $this->assertSame(0, $profile->fresh()->face_verification_attempts);
    }

    public function test_two_face_failures_are_allowed_but_the_third_blocks_further_attempts(): void
    {
        config([
            'services.biometric.url' => 'https://biometric.example/verify',
            'services.biometric.token' => 'test-token',
            'services.biometric.match_threshold' => 85,
        ]);
        Http::preventStrayRequests();
        Http::fake([
            'biometric.example/*' => Http::sequence()
                ->push(['liveness_passed' => true, 'similarity' => 42.5], 200)
                ->push(['liveness_passed' => true, 'similarity' => 42.5], 200)
                ->push(['liveness_passed' => true, 'similarity' => 42.5], 200),
        ]);
        $profile = $this->profileWithPortrait();

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->post('/kyc/selfie', $this->liveCapture())
            ->assertUnprocessable()
            ->assertJsonPath('attempts_used', 1)
            ->assertJsonPath('attempts_remaining', 2);

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->post('/kyc/selfie', $this->liveCapture())
            ->assertUnprocessable()
            ->assertJsonPath('attempts_used', 2)
            ->assertJsonPath('attempts_remaining', 1);

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->post('/kyc/selfie', $this->liveCapture())
            ->assertStatus(423)
            ->assertJsonPath('blocked', true)
            ->assertJsonPath('attempts_used', 3)
            ->assertJsonPath('attempts_remaining', 0);

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->post('/kyc/selfie', $this->liveCapture())
            ->assertStatus(423);

        $this->assertSame(3, $profile->fresh()->face_verification_attempts);
        $this->assertSame('blocked', $profile->fresh()->status);
        Http::assertSentCount(3);
    }

    public function test_kyc_page_resumes_at_the_saved_face_step_with_attempts_remaining(): void
    {
        $profile = $this->profileWithPortrait();
        $profile->update([
            'face_verification_attempts' => 2,
            'status' => 'face',
        ]);

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->get('/kyc')
            ->assertOk()
            ->assertSee('data-resume-page="3"', false)
            ->assertSee('data-face-attempts="2"', false)
            ->assertSee('1 face/liveness attempt(s) remaining.');
    }

    public function test_low_face_similarity_blocks_the_next_kyc_step(): void
    {
        config([
            'services.biometric.url' => 'https://biometric.example/verify',
            'services.biometric.token' => 'test-token',
            'services.biometric.match_threshold' => 85,
        ]);
        Http::fake(['biometric.example/*' => Http::response(['liveness_passed' => true, 'similarity' => 42.5], 200)]);
        $profile = $this->profileWithPortrait();

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->post('/kyc/selfie', $this->liveCapture())
            ->assertUnprocessable()
            ->assertJsonPath('ok', false)
            ->assertJsonPath('similarity', 42.5);

        $this->assertFalse($profile->fresh()->face_match_passed);
        $this->assertNull($profile->fresh()->selfie_path);
        $this->assertDatabaseHas('security_events', [
            'event_type' => 'face_verification_failed',
            'kyc_profile_id' => $profile->id,
        ]);
    }

    public function test_successful_face_and_liveness_analysis_advances_to_document_upload(): void
    {
        config([
            'services.biometric.url' => 'https://biometric.example/biometrics/verify',
            'services.biometric.token' => 'test-token',
            'services.biometric.match_threshold' => 85,
        ]);
        Http::preventStrayRequests();
        Http::fake(['biometric.example/*' => Http::response([
            'liveness_passed' => true,
            'face_match_passed' => true,
            'similarity' => 92.4,
        ], 200)]);
        $profile = $this->profileWithPortrait();

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->post('/kyc/selfie', $this->liveCapture())
            ->assertOk()
            ->assertJsonPath('step', 'document')
            ->assertJsonPath('similarity', 92.4);

        $this->assertTrue($profile->fresh()->face_match_passed);
        $this->assertTrue($profile->fresh()->liveness_passed);
        $this->assertSame('document', $profile->fresh()->status);
        Storage::disk('local')->assertExists('kyc/selfies/'.$profile->verification_session.'.jpg');
        Http::assertSent(fn (Request $request) => $request->url() === 'https://biometric.example/biometrics/verify'
            && $request->hasHeader('X-API-Key', 'test-token')
            && $request->hasFile('selfie', filename: 'selfie.jpg')
            && $request->hasFile('nin_photo', filename: 'nin-photo.png')
            && $request->hasFile('liveness_video', filename: 'liveness.webm')
            && collect($request->data())->contains(fn (array $part) => ($part['name'] ?? null) === 'session_id'
                && ($part['contents'] ?? null) === $profile->verification_session)
            && collect($request->data())->contains(fn (array $part) => ($part['name'] ?? null) === 'challenge'
                && ($part['contents'] ?? null) === 'head_turn'));
    }

    public function test_explicit_biometric_mismatch_cannot_pass_even_with_a_high_score(): void
    {
        config([
            'services.biometric.url' => 'https://biometric.example/verify',
            'services.biometric.token' => 'test-token',
            'services.biometric.match_threshold' => 85,
        ]);
        Http::fake(['biometric.example/*' => Http::response([
            'liveness_passed' => true,
            'face_match_passed' => false,
            'similarity' => 99,
        ], 200)]);
        $profile = $this->profileWithPortrait();

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->post('/kyc/selfie', $this->liveCapture())
            ->assertUnprocessable()
            ->assertJsonPath('similarity', 99);

        $this->assertFalse($profile->fresh()->face_match_passed);
        $this->assertNull($profile->fresh()->selfie_path);
    }

    public function test_pdf_text_must_match_nin_identity_and_waits_for_authenticity_review_without_provider(): void
    {
        config(['services.document_analysis.url' => null, 'services.document_analysis.token' => null]);
        $profile = KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Abdurrahim Yahya',
            'first_name' => 'Abdurrahim',
            'last_name' => 'Yahya',
            'nin' => '32053500189',
        ]);
        $service = app(NinSlipVerificationService::class);

        $matched = $service->verify(
            UploadedFile::fake()->createWithContent('nin-slip.pdf', $this->pdf('ABDURRAHIM YAHYA 32053500189')),
            $profile,
        );
        $this->assertTrue($matched['text_matches']);
        $this->assertSame('review', $matched['ai_status']);

        $mismatched = $service->verify(
            UploadedFile::fake()->createWithContent('nin-slip.pdf', $this->pdf('ANOTHER PERSON 99999999999')),
            $profile,
        );
        $this->assertFalse($mismatched['text_matches']);
    }

    public function test_document_endpoint_uses_authenticity_provider_and_marks_clear_document_verified(): void
    {
        config([
            'services.document_analysis.url' => 'https://documents.example/analyze',
            'services.document_analysis.token' => 'document-token',
            'services.document_analysis.confidence_threshold' => 90,
        ]);
        Http::preventStrayRequests();
        Http::fake([
            'documents.example/*' => Http::response([
                'ai_generated' => false,
                'confidence' => 98,
                'extracted_name' => 'Abdurrahim Yahya',
                'extracted_nin' => '32053500189',
            ], 200),
        ]);
        Storage::fake('local');
        $profile = KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Abdurrahim Yahya',
            'first_name' => 'Abdurrahim',
            'last_name' => 'Yahya',
            'nin' => '32053500189',
            'status' => 'document',
            'face_match_passed' => true,
            'liveness_passed' => true,
            'ip_address' => '127.0.0.1',
        ]);

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->post('/kyc/document', [
                'document' => UploadedFile::fake()->createWithContent(
                    'nin-slip.pdf',
                    $this->pdf('ABDURRAHIM YAHYA 32053500189'),
                ),
                'consent' => '1',
            ])
            ->assertOk()
            ->assertJsonPath('ok', true)
            ->assertJsonPath('step', 'review')
            ->assertJsonPath('requires_review', false);

        $profile->refresh();
        $this->assertTrue($profile->document_text_matches);
        $this->assertSame('clear', $profile->document_ai_status);
        $this->assertSame('verified', $profile->status);
        Storage::disk('local')->assertExists($profile->document_path);
        Http::assertSent(fn (Request $request) => $request->url() === 'https://documents.example/analyze'
            && $request->hasHeader('Authorization', 'Bearer document-token')
            && $request->hasFile('document'));
    }

    public function test_document_endpoint_saves_matching_slip_for_manual_review_without_provider(): void
    {
        config(['services.document_analysis.url' => null, 'services.document_analysis.token' => null]);
        Storage::fake('local');
        $profile = KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Abdurrahim Yahya',
            'first_name' => 'Abdurrahim',
            'last_name' => 'Yahya',
            'nin' => '32053500189',
            'status' => 'document',
            'face_match_passed' => true,
            'liveness_passed' => true,
            'ip_address' => '127.0.0.1',
        ]);

        $this->withSession(['kyc_profile_id' => $profile->id])
            ->post('/kyc/document', [
                'document' => UploadedFile::fake()->createWithContent(
                    'nin-slip.pdf',
                    $this->pdf('ABDURRAHIM YAHYA 32053500189'),
                ),
                'consent' => '1',
            ])
            ->assertStatus(202)
            ->assertJsonPath('ok', true)
            ->assertJsonPath('requires_review', true);

        $this->assertSame('review', $profile->fresh()->status);
        $this->assertSame('review', $profile->fresh()->document_ai_status);
        $this->assertDatabaseHas('security_events', [
            'event_type' => 'nin_slip_manual_review_required',
            'kyc_profile_id' => $profile->id,
        ]);
    }

    private function profileWithPortrait(): KycProfile
    {
        return KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Applicant',
            'ip_address' => '127.0.0.1',
            'nin_photo' => self::PNG,
            'status' => 'face',
        ]);
    }

    private function liveCapture(): array
    {
        Storage::fake('local');

        return [
            'selfie' => UploadedFile::fake()->image('selfie.jpg', 10, 10),
            'liveness_video' => UploadedFile::fake()->createWithContent('liveness.webm', str_repeat('x', 2048))->mimeType('video/webm'),
            'challenge' => 'head_turn',
            'biometric_consent' => '1',
        ];
    }

    private function pdf(string $text): string
    {
        $text = str_replace(['\\', '(', ')'], ['\\\\', '\\(', '\\)'], $text);
        $stream = "BT /F1 12 Tf 10 100 Td ({$text}) Tj ET";
        $objects = [
            '<< /Type /Catalog /Pages 2 0 R >>',
            '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
            '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
            '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
            '<< /Length '.strlen($stream)." >>\nstream\n{$stream}\nendstream",
        ];
        $pdf = "%PDF-1.4\n";
        $offsets = [0];
        foreach ($objects as $index => $object) {
            $offsets[] = strlen($pdf);
            $pdf .= ($index + 1)." 0 obj\n{$object}\nendobj\n";
        }
        $xref = strlen($pdf);
        $pdf .= "xref\n0 6\n0000000000 65535 f \n";
        foreach (array_slice($offsets, 1) as $offset) {
            $pdf .= sprintf("%010d 00000 n \n", $offset);
        }
        $pdf .= "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{$xref}\n%%EOF";

        return $pdf;
    }
}
