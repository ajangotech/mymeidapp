<?php

namespace App\Http\Controllers;

use App\Models\KycProfile;
use App\Models\Wallet;
use App\Services\BiometricVerificationService;
use App\Services\NinSlipVerificationService;
use App\Services\SecurityLogger;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\RequestException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Storage;
use Illuminate\Support\Str;

class KycController extends Controller
{
    public function index(Request $request)
    {
        $profile = null;
        if ($request->session()->has('kyc_profile_id')) {
            $profile = KycProfile::find($request->session()->get('kyc_profile_id'));
        }

        $resumePage = match ($profile?->status) {
            'nin' => 1,
            'details' => 2,
            'face' => 3,
            'document' => 4,
            'review', 'verified', 'active' => 5,
            'blocked' => $profile->face_verification_attempts >= 3 ? 3 : 5,
            default => 0,
        };

        return view('kyc', compact('profile', 'resumePage'));
    }

    public function start(Request $request)
    {
        $request->validate(['device_fingerprint' => ['required', 'string', 'max:128']]);

        $sessionId = (string) Str::uuid();
        $profile = KycProfile::create([
            'verification_session' => $sessionId,
            'name' => 'New applicant',
            'device_hash' => hash('sha256', $request->device_fingerprint),
            'ip_address' => $request->ip(),
            'user_agent' => substr((string) $request->userAgent(), 0, 255),
            'status' => 'nin',
        ]);

        $request->session()->put('kyc_profile_id', $profile->id);
        app(SecurityLogger::class)->record($request, 'registration_attempt', [
            'session' => $sessionId,
        ], $profile, 5);
        $this->calculateRisk($profile, $request);

        return response()->json([
            'ok' => true,
            'session_id' => $sessionId,
            'step' => 'nin',
        ]);
    }

    public function verifyNin(Request $request)
    {
        app(SecurityLogger::class)->record($request, 'nin_verification_attempt');
        $data = $request->validate([
            'nin' => ['required', 'regex:/^\d{11}$/'],
            'consent' => ['accepted'],
        ]);

        $profile = $this->profile($request);
        $ninHash = hash_hmac('sha256', $data['nin'], config('security.nin_hash_key'));

        if ($profile->status === 'blocked') {
            return response()->json([
                'ok' => false,
                'blocked' => true,
                'message' => 'This verification is blocked. Please contact support.',
            ], 423);
        }

        if ($profile->nin_hash && ! hash_equals($profile->nin_hash, $ninHash)) {
            return response()->json([
                'ok' => false,
                'message' => 'The NIN cannot be changed during this verification session.',
            ], 422);
        }

        $existing = KycProfile::where('nin_hash', $ninHash)
            ->where('id', '!=', $profile->id)
            ->first();
        if ($existing) {
            app(SecurityLogger::class)->record($request, 'duplicate_nin_attempt', [
                'existing_profile_id' => $existing->id,
            ], $profile, 95);

            return response()->json([
                'ok' => false,
                'message' => 'This NIN is already associated with another account. The attempt has been recorded for security review.',
            ], 422);
        }

        $token = config('services.aspget.token');
        if (! $token) {
            app(SecurityLogger::class)->record($request, 'nin_provider_not_configured', [], $profile, 20);

            return response()->json([
                'ok' => false,
                'message' => 'NIN provider is not configured. Set ASPGET_API_TOKEN before continuing.',
            ], 503);
        }

        try {
            $response = Http::acceptJson()
                ->withToken($token)
                ->timeout(30)
                ->post('https://api.aspget.com/nin/', [
                    'nin' => $data['nin'],
                    'consent' => true,
                ]);
        } catch (ConnectionException $exception) {
            report($exception);
            app(SecurityLogger::class)->record($request, 'nin_provider_unavailable', [], $profile, 35);

            return response()->json([
                'ok' => false,
                'message' => 'The identity provider could not be reached.',
            ], 502);
        }

        if (! $response->successful() || ! ($response->json('status') === true)) {
            app(SecurityLogger::class)->record($request, 'nin_verification_failed', [], $profile, 40);

            return response()->json([
                'ok' => false,
                'message' => $response->json('message') ?: 'NIN verification failed.',
            ], 422);
        }

        $identity = $response->json('data', []);
        $photo = $this->decodeNinPhoto((string) ($identity['photo'] ?? ''));
        if (! $photo) {
            app(SecurityLogger::class)->record($request, 'nin_photo_missing_or_invalid', [], $profile, 70);

            return response()->json([
                'ok' => false,
                'message' => 'The identity provider did not return a usable NIN photo. Verification cannot continue.',
            ], 422);
        }

        $profile->update([
            'nin_hash' => $ninHash,
            'nin' => $data['nin'],
            'first_name' => $identity['firstname'] ?? null,
            'middle_name' => $identity['middlename'] ?? null,
            'last_name' => $identity['surname'] ?? null,
            'birthdate' => $identity['birthdate'] ?? null,
            'gender' => $identity['gender'] ?? null,
            'phone' => $identity['telephoneno'] ?? null,
            'country' => $identity['country'] ?? 'Nigeria',
            'nationality' => 'Nigerian',
            'residence_state' => $identity['residence_state'] ?? null,
            'city' => $identity['residence_town'] ?? null,
            'address' => $identity['residence_address'] ?? null,
            'nin_photo' => base64_encode($photo['bytes']),
            'status' => 'details',
        ]);

        $this->calculateRisk($profile, $request);

        return response()->json([
            'ok' => true,
            'identity' => [
                'first_name' => $profile->first_name,
                'middle_name' => $profile->middle_name,
                'last_name' => $profile->last_name,
                'birthdate' => optional($profile->birthdate)->format('Y-m-d'),
                'gender' => $profile->gender,
                'phone' => $profile->phone,
                'country' => $profile->country,
                'nationality' => $profile->nationality,
                'residence_state' => $profile->residence_state,
                'city' => $profile->city,
                'address' => $profile->address,
                'photo_available' => true,
            ],
            'step' => 'details',
        ]);
    }

    public function details(Request $request)
    {
        $request->merge(['email' => Str::lower(trim((string) $request->input('email')))]);
        $data = $request->validate([
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'email', 'max:255', 'unique:kyc_profiles,email'],
            'phone' => ['required', 'regex:/^[0-9+\-\s]{7,20}$/'],
            'password' => ['required', 'string', 'min:8', 'confirmed'],
            'country' => ['required', 'string', 'max:100'],
            'nationality' => ['required', 'string', 'max:100'],
            'residence_state' => ['required', 'string', 'max:100'],
            'city' => ['required', 'string', 'max:100'],
            'address' => ['required', 'string', 'max:500'],
            'terms' => ['accepted'],
        ]);

        $profile = $this->profile($request);
        $profile->update([
            'name' => $data['name'],
            'email' => $data['email'],
            'phone' => $data['phone'],
            'password' => Hash::make($data['password']),
            'country' => $data['country'],
            'nationality' => $data['nationality'],
            'residence_state' => $data['residence_state'],
            'city' => $data['city'],
            'address' => $data['address'],
            'status' => 'face',
        ]);

        return response()->json(['ok' => true, 'step' => 'face']);
    }

    public function ninPhoto(Request $request)
    {
        $profile = $this->profile($request);
        $photo = $this->decodeNinPhoto((string) $profile->nin_photo);
        abort_unless($photo, 404);

        return response($photo['bytes'], 200, [
            'Content-Type' => $photo['mime'],
            'Cache-Control' => 'private, no-store, max-age=0',
            'X-Content-Type-Options' => 'nosniff',
            'Content-Disposition' => 'inline; filename="nin-photo"',
        ]);
    }

    public function selfie(Request $request, BiometricVerificationService $biometric)
    {
        $data = $request->validate([
            'selfie' => ['required', 'image', 'mimes:jpeg,jpg,png', 'max:5120'],
            'liveness_video' => ['required', 'file', 'mimes:webm,mp4', 'max:20000'],
            'challenge' => ['required', 'in:head_turn'],
            'biometric_consent' => ['accepted'],
        ]);

        $profile = $this->profile($request);
        $logger = app(SecurityLogger::class);
        if ($profile->status === 'blocked' || $profile->face_verification_attempts >= 3) {
            return response()->json([
                'ok' => false,
                'blocked' => true,
                'attempts_used' => (int) $profile->face_verification_attempts,
                'attempts_remaining' => 0,
                'message' => 'Three face and liveness attempts have been used. Please contact support.',
            ], 423);
        }
        if ($profile->status !== 'face') {
            return response()->json([
                'ok' => false,
                'message' => 'Complete NIN verification and personal details before the face check.',
            ], 409);
        }

        if (! $biometric->configured()) {
            $logger->record($request, 'biometric_provider_not_configured', [], $profile, 40);

            return response()->json([
                'ok' => false,
                'message' => 'Face and liveness verification is unavailable. Verification cannot continue until the biometric provider is configured.',
            ], 503);
        }

        $photo = $this->decodeNinPhoto((string) $profile->nin_photo);
        if (! $photo) {
            $logger->record($request, 'nin_photo_unavailable_for_match', [], $profile, 70);

            return response()->json(['ok' => false, 'message' => 'NIN portrait is unavailable; face verification cannot continue.'], 422);
        }

        $selfieBytes = file_get_contents($data['selfie']->getPathname());
        $videoBytes = file_get_contents($data['liveness_video']->getPathname());
        if ($selfieBytes === false || $videoBytes === false || strlen($videoBytes) < 1024) {
            return response()->json(['ok' => false, 'message' => 'The live camera recording is invalid or too short. Please record again.'], 422);
        }

        try {
            $result = $biometric->verify(
                $selfieBytes,
                $data['selfie']->getMimeType() ?: 'image/jpeg',
                $photo['bytes'],
                $photo['mime'],
                $videoBytes,
                $data['liveness_video']->getMimeType() ?: 'video/webm',
                $profile->verification_session,
            );
        } catch (ConnectionException|\RuntimeException|RequestException|\UnexpectedValueException $exception) {
            report($exception);
            $logger->record($request, 'biometric_provider_error', [], $profile, 55);

            return response()->json([
                'ok' => false,
                'message' => 'Face/liveness analysis could not be completed. Please try again later.',
            ], 502);
        }

        $threshold = (float) config('services.biometric.match_threshold');
        $passed = $result['liveness_passed']
            && ($result['face_match_passed'] ?? true)
            && $result['similarity'] >= $threshold;
        if (! $passed) {
            $attemptsUsed = DB::transaction(function () use ($profile, $result): int {
                $lockedProfile = KycProfile::query()
                    ->whereKey($profile->id)
                    ->lockForUpdate()
                    ->firstOrFail();

                if ($lockedProfile->status === 'blocked' || $lockedProfile->face_verification_attempts >= 3) {
                    return (int) $lockedProfile->face_verification_attempts;
                }

                $attempts = (int) $lockedProfile->face_verification_attempts + 1;
                $lockedProfile->update([
                    'liveness_passed' => $result['liveness_passed'],
                    'face_match_passed' => false,
                    'face_similarity' => $result['similarity'],
                    'face_verification_attempts' => $attempts,
                    'status' => $attempts >= 3 ? 'blocked' : 'face',
                ]);

                return $attempts;
            });
            $attemptsRemaining = max(0, 3 - $attemptsUsed);
            $blocked = $attemptsRemaining === 0;
            $logger->record($request, 'face_verification_failed', [
                'liveness_passed' => $result['liveness_passed'],
                'face_match_passed' => $result['face_match_passed'],
                'similarity' => $result['similarity'],
                'threshold' => $threshold,
                'attempts_used' => $attemptsUsed,
            ], $profile, 85);

            $failureMessage = ! $result['liveness_passed']
                ? 'Liveness could not be confirmed.'
                : 'Your live face did not match the NIN portrait closely enough.';
            $message = $blocked
                ? 'Three face and liveness attempts have been used. Please contact support.'
                : $failureMessage.' '.$attemptsRemaining.' attempt'.($attemptsRemaining === 1 ? '' : 's').' remaining.';

            return response()->json([
                'ok' => false,
                'blocked' => $blocked,
                'attempts_used' => $attemptsUsed,
                'attempts_remaining' => $attemptsRemaining,
                'liveness_passed' => $result['liveness_passed'],
                'similarity' => $result['similarity'],
                'message' => $message,
            ], $blocked ? 423 : 422);
        }

        $path = 'kyc/selfies/'.$profile->verification_session.'.jpg';
        if (! Storage::disk('local')->put($path, $selfieBytes)) {
            $logger->record($request, 'selfie_storage_failed', [], $profile, 40);

            return response()->json(['ok' => false, 'message' => 'The verified selfie could not be stored securely. Please retry.'], 500);
        }
        $profile->update([
            'selfie_path' => $path,
            'liveness_passed' => true,
            'face_match_passed' => true,
            'face_similarity' => $result['similarity'],
            'status' => 'document',
        ]);
        $logger->record($request, 'face_verification_passed', [
            'similarity' => $result['similarity'],
            'threshold' => $threshold,
        ], $profile);

        return response()->json([
            'ok' => true,
            'step' => 'document',
            'similarity' => $result['similarity'],
            'message' => 'Liveness confirmed and the NIN portrait match passed.',
        ]);
    }

    public function document(Request $request, NinSlipVerificationService $verifier)
    {
        $data = $request->validate([
            'document' => ['required', 'file', 'mimes:pdf', 'max:5120'],
            'consent' => ['accepted'],
        ]);

        $profile = $this->profile($request);
        if (! $profile->face_match_passed || ! $profile->liveness_passed) {
            return response()->json([
                'ok' => false,
                'message' => 'Complete face matching and liveness checks before uploading your NIN slip.',
            ], 422);
        }

        try {
            $result = $verifier->verify($data['document'], $profile);
        } catch (ConnectionException|\RuntimeException|RequestException|\UnexpectedValueException $exception) {
            report($exception);
            app(SecurityLogger::class)->record($request, 'document_analysis_provider_error', [], $profile, 55);

            return response()->json([
                'ok' => false,
                'message' => 'Document authenticity analysis is unavailable. Your verification has not advanced.',
            ], 502);
        }

        if (! ($result['text_matches'] ?? false)) {
            $profile->update([
                'document_text_matches' => false,
                'document_ai_status' => 'flagged',
            ]);
            app(SecurityLogger::class)->record($request, 'nin_slip_content_mismatch', [
                'reason' => $result['reason'] ?? 'content_mismatch',
                'metadata' => $result['metadata'] ?? [],
            ], $profile, 95);

            return response()->json([
                'ok' => false,
                'message' => $result['reason'] ?? 'The NIN slip did not match your verified identity.',
            ], 422);
        }

        $path = $data['document']->storeAs(
            'kyc/documents',
            $profile->verification_session.'.pdf',
            'local',
        );
        if (! $path) {
            app(SecurityLogger::class)->record($request, 'nin_slip_storage_failed', [], $profile, 40);

            return response()->json(['ok' => false, 'message' => 'The NIN slip could not be stored securely. Please retry.'], 500);
        }
        $aiStatus = $result['ai_status'] ?? 'review';
        $profile->update([
            'document_path' => $path,
            'document_text_matches' => true,
            'document_ai_status' => $aiStatus,
            'document_ai_score' => $result['ai_score'] ?? null,
            'document_metadata' => $result['metadata'] ?? [],
            'status' => $aiStatus === 'clear' ? 'verified' : 'review',
        ]);
        app(SecurityLogger::class)->record($request, match ($aiStatus) {
            'clear' => 'nin_slip_verified',
            'flagged' => 'nin_slip_ai_flagged',
            default => 'nin_slip_manual_review_required',
        }, [
            'ai_status' => $aiStatus,
            'ai_score' => $result['ai_score'] ?? null,
            'metadata' => $result['metadata'] ?? [],
        ], $profile, $aiStatus === 'flagged' ? 95 : ($aiStatus === 'review' ? 40 : 0));

        if ($aiStatus === 'flagged') {
            return response()->json([
                'ok' => false,
                'requires_review' => true,
                'message' => 'The document was flagged as potentially generated or altered. It cannot be used to activate an account.',
            ], 422);
        }

        return response()->json([
            'ok' => true,
            'step' => 'review',
            'requires_review' => $aiStatus !== 'clear',
            'message' => $result['reason'] ?? 'NIN slip contents and authenticity checks passed.',
        ], $aiStatus === 'clear' ? 200 : 202);
    }

    public function activate(Request $request)
    {
        $profile = $this->profile($request);
        $this->calculateRisk($profile, $request);
        $profile->refresh();

        if (! $profile->nin_hash
            || ! $profile->selfie_path
            || ! $profile->face_match_passed
            || ! $profile->liveness_passed
            || ! $profile->document_path
            || ! $profile->document_text_matches
            || $profile->document_ai_status !== 'clear') {
            return response()->json([
                'ok' => false,
                'message' => 'Complete passing face-match, liveness, and document content/authenticity checks first.',
            ], 422);
        }

        if ($profile->risk_score >= 70) {
            $profile->update(['status' => 'blocked']);

            return response()->json([
                'ok' => false,
                'message' => 'Your verification was blocked for security review.',
            ], 422);
        }

        $profile->update(['status' => 'active']);
        $wallet = Wallet::firstOrCreate(
            ['kyc_profile_id' => $profile->id],
            ['wallet_id' => (string) Str::uuid(), 'currency' => 'USDT', 'status' => 'active'],
        );
        $wallet->update(['status' => 'active']);
        app(SecurityLogger::class)->record($request, 'wallet_activated', [], $profile);

        return response()->json([
            'ok' => true,
            'status' => 'active',
            'message' => 'Wallet activated securely.',
        ]);
    }

    private function profile(Request $request): KycProfile
    {
        $profile = KycProfile::findOrFail((int) $request->session()->get('kyc_profile_id'));
        abort_if($profile->ip_address !== $request->ip(), 403, 'Verification session IP changed.');

        return $profile;
    }

    private function decodeNinPhoto(string $photo): ?array
    {
        $encoded = $photo;
        if (preg_match('/^data:image\/(jpeg|png);base64,/', $photo, $matches)) {
            $encoded = substr($photo, strlen($matches[0]));
        }

        $bytes = base64_decode($encoded, true);
        if ($bytes === false || strlen($bytes) > 5 * 1024 * 1024) {
            return null;
        }
        $image = getimagesizefromstring($bytes);
        if (! $image || ! in_array($image['mime'] ?? null, ['image/jpeg', 'image/png'], true)) {
            return null;
        }

        return ['bytes' => $bytes, 'mime' => $image['mime']];
    }

    private function calculateRisk(KycProfile $profile, Request $request): void
    {
        $score = 0;
        $flags = [];

        $agent = strtolower((string) $request->userAgent());
        if (preg_match('/(headless|selenium|phantom|puppeteer|playwright|automation)/', $agent)) {
            $score += 50;
            $flags[] = 'automation_user_agent';
        }

        $recentFromIp = KycProfile::where('ip_address', $request->ip())
            ->where('created_at', '>=', now()->subHour())
            ->count();
        if ($recentFromIp > 3) {
            $score += 35;
            $flags[] = 'high_registration_velocity';
        }

        $sameDeviceCount = KycProfile::where('device_hash', $profile->device_hash)
            ->where('id', '!=', $profile->id)
            ->count();
        if ($sameDeviceCount > 0) {
            $score += min(70, 50 + (($sameDeviceCount - 1) * 10));
            $flags[] = 'device_reuse';
            app(SecurityLogger::class)->record($request, 'device_reuse_attempt', [], $profile, 60);
        }

        $profile->update([
            'risk_score' => min(100, $score),
            'risk_flags' => $flags,
        ]);
        if ($score >= 35) {
            app(SecurityLogger::class)->record($request, 'suspicious_activity_detected', [
                'flags' => $flags,
                'score' => min(100, $score),
            ], $profile, $score);
        }
    }
}
