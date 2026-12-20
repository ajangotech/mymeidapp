<?php

return [
    'sms_otp_code' => env('SMS_OTP_CODE', '123456'),
    'ipinfo_token' => env('IPINFO_TOKEN'),
    'ip_risk_fail_closed' => (bool) env('IP_RISK_FAIL_CLOSED', false),
    'nin_hash_key' => env('NIN_HASH_KEY') ?: env('APP_KEY'),
];
