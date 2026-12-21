<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasOne;

class KycProfile extends Model
{
    protected $fillable = [
        'verification_session', 'name', 'email', 'password', 'phone', 'nin_hash', 'nin',
        'first_name', 'middle_name', 'last_name', 'birthdate', 'gender', 'country',
        'nationality', 'residence_state', 'city', 'address', 'nin_photo', 'selfie_path',
        'document_path', 'status', 'risk_score', 'risk_flags', 'device_hash', 'ip_address',
        'user_agent', 'totp_secret', 'totp_confirmed_at', 'active_session_id', 'last_login_at',
        'locked_until', 'last_totp_counter', 'liveness_passed', 'face_match_passed',
        'face_similarity', 'face_verification_attempts', 'document_text_matches', 'document_ai_status', 'document_ai_score',
        'document_metadata',
    ];

    protected $casts = [
        'birthdate' => 'date',
        'risk_flags' => 'array',
        'password' => 'hashed',
        'nin' => 'encrypted',
        'nin_photo' => 'encrypted',
        'totp_secret' => 'encrypted',
        'totp_confirmed_at' => 'datetime',
        'last_login_at' => 'datetime',
        'locked_until' => 'datetime',
        'liveness_passed' => 'boolean',
        'face_match_passed' => 'boolean',
        'face_similarity' => 'decimal:2',
        'document_text_matches' => 'boolean',
        'document_ai_score' => 'decimal:2',
        'document_metadata' => 'array',
    ];

    public function wallet(): HasOne
    {
        return $this->hasOne(Wallet::class);
    }
}
