<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class SecurityEvent extends Model
{
    protected $fillable = [
        'kyc_profile_id', 'event_type', 'ip_address', 'device_hash',
        'risk_score', 'details', 'user_agent',
    ];

    protected $casts = ['details' => 'array'];

    public function profile(): BelongsTo
    {
        return $this->belongsTo(KycProfile::class, 'kyc_profile_id');
    }
}
