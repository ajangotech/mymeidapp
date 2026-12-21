<?php

$trustedProxiesSetting = trim((string) env('TRUSTED_PROXIES', '127.0.0.1,::1'));
$trustedProxies = $trustedProxiesSetting === '*'
    ? '*'
    : array_values(array_filter(array_map('trim', explode(',', $trustedProxiesSetting))));

return [
    'sms_otp_code' => env('SMS_OTP_CODE', '123456'),
    'ipinfo_token' => env('IPINFO_TOKEN'),
    'ipinfo_api_mode' => env('IPINFO_API_MODE', 'auto'),
    'ip_risk_fail_closed' => (bool) env('IP_RISK_FAIL_CLOSED', false),
    'trusted_proxies' => $trustedProxies,
    'nin_hash_key' => env('NIN_HASH_KEY') ?: env('APP_KEY'),
];
