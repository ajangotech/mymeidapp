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

    private function profileWithPortrait(): KycProfile
    {
        return KycProfile::create([
            'verification_session' => (string) Str::uuid(),
            'name' => 'Applicant',
            'ip_address' => '127.0.0.1',
            'nin_photo' => self::PNG,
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
