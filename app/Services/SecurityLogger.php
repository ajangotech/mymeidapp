<?php

namespace App\Services;

use App\Models\KycProfile;
use App\Models\SecurityEvent;
use Illuminate\Http\Request;

class SecurityLogger
{
    public function record(
        Request $request,
        string $type,
        array $details = [],
        ?KycProfile $profile = null,
        int $risk = 0,
    ): void {
        SecurityEvent::create([
            'kyc_profile_id' => $profile?->id,
            'event_type' => $type,
            'ip_address' => $request->ip() ?? '0.0.0.0',
            'device_hash' => $profile?->device_hash,
            'risk_score' => min(100, max(0, $risk)),
            'details' => $details,
            'user_agent' => substr((string) $request->userAgent(), 0, 255),
        ]);
    }
}
