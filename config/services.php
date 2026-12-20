<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Third Party Services
    |--------------------------------------------------------------------------
    |
    | This file is for storing the credentials for third party services such
    | as Resend, Postmark, AWS, and more. This file provides the de facto
    | location for this type of information, allowing packages to have
    | a conventional file to locate the various service credentials.
    |
    */

    'postmark' => [
        'key' => env('POSTMARK_API_KEY'),
    ],

    'resend' => [
        'key' => env('RESEND_API_KEY'),
    ],

    'ses' => [
        'key' => env('AWS_ACCESS_KEY_ID'),
        'secret' => env('AWS_SECRET_ACCESS_KEY'),
        'region' => env('AWS_DEFAULT_REGION', 'us-east-1'),
    ],

    'slack' => [
        'notifications' => [
            'bot_user_oauth_token' => env('SLACK_BOT_USER_OAUTH_TOKEN'),
            'channel' => env('SLACK_BOT_USER_DEFAULT_CHANNEL'),
        ],
    ],

    'aspget' => [
        'token' => env('ASPGET_API_TOKEN'),
    ],

    'biometric' => [
        'url' => env('FACE_VERIFICATION_URL', 'http://127.0.0.1:8001/verify'),
        'token' => env('FACE_VERIFICATION_TOKEN'),
        'match_threshold' => (float) env('FACE_MATCH_THRESHOLD', 85),
    ],

    'document_analysis' => [
        'url' => env('DOCUMENT_VERIFICATION_URL'),
        'token' => env('DOCUMENT_VERIFICATION_TOKEN'),
        'confidence_threshold' => (float) env('DOCUMENT_AI_CONFIDENCE', 90),
    ],

];
