<?php

namespace App\Services;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\RequestException;
use Illuminate\Support\Facades\Http;

class BiometricVerificationService
{
    public function configured(): bool
    {
        return filled(config('services.biometric.url')) && filled(config('services.biometric.token'));
    }

    /**
     * The provider returns liveness_passed, similarity (0-100), and optionally face_match_passed.
     */
    public function verify(
        string $selfie,
        string $selfieMime,
        string $ninPhoto,
        string $ninPhotoMime,
        string $livenessVideo,
        string $videoMime,
        string $sessionId,
    ): array {
        try {
            $response = Http::acceptJson()
                ->connectTimeout(5)
                //->withToken(config('services.biometric.token'))
                ->withHeaders([
                    'X-API-Key' => config('services.biometric.token'),
                ])
                ->timeout(120)
                ->attach('selfie', $selfie, 'selfie.'.$this->extension($selfieMime), ['Content-Type' => $selfieMime])
                ->attach('nin_photo', $ninPhoto, 'nin-photo.'.$this->extension($ninPhotoMime), ['Content-Type' => $ninPhotoMime])
                ->attach('liveness_video', $livenessVideo, 'liveness.'.$this->videoExtension($videoMime), ['Content-Type' => $videoMime])
                ->post(config('services.biometric.url'), [
                    'session_id' => $sessionId,
                    'challenge' => 'head_turn',
                ]);
        } catch (ConnectionException $exception) {
            throw new \RuntimeException('Biometric provider connection failed.', previous: $exception);
        }

        if (! $response->successful()) {
            throw new RequestException($response);
        }

        $result = $response->json();
        if (! is_array($result)
            || ! is_bool($result['liveness_passed'] ?? null)
            || ! is_numeric($result['similarity'] ?? null)
            || (array_key_exists('face_match_passed', $result) && ! is_bool($result['face_match_passed']))
            || (float) $result['similarity'] < 0
            || (float) $result['similarity'] > 100) {
            throw new \UnexpectedValueException('Biometric provider returned an invalid result.');
        }

        return [
            'liveness_passed' => $result['liveness_passed'],
            'similarity' => (float) $result['similarity'],
            'face_match_passed' => $result['face_match_passed'] ?? null,
        ];
    }

    private function extension(string $mime): string
    {
        return $mime === 'image/png' ? 'png' : 'jpg';
    }

    private function videoExtension(string $mime): string
    {
        return $mime === 'video/mp4' ? 'mp4' : 'webm';
    }
}
