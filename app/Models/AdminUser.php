<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class AdminUser extends Model
{
    protected $fillable = [
        'name', 'email', 'password', 'is_active', 'last_login_at', 'totp_secret',
        'totp_confirmed_at', 'last_totp_counter', 'active_session_id',
    ];

    protected $hidden = ['password'];

    protected $casts = [
        'password' => 'hashed',
        'totp_secret' => 'encrypted',
        'is_active' => 'boolean',
        'last_login_at' => 'datetime',
        'totp_confirmed_at' => 'datetime',
    ];
}
