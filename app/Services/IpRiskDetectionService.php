<?php

namespace App\Services;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

class IpRiskDetectionService
{
    public function lookupConfigured(): bool
    {
        return filled(config('security.ipinfo_token'));
    }

    /**
     * @return array{
     *     available: bool,
     *     mode?: string,
     *     vpn?: bool,
     *     proxy?: bool,
     *     tor?: bool,
     *     relay?: bool,
     *     anonymous?: bool,
     *     hosting?: bool,
     *     service?: string|null
     * }
     */
    public function lookup(string $ip): array
    {
        $token = (string) config('security.ipinfo_token');
        if ($token === '') {
            return ['available' => false];
        }

        $configuredMode = (string) config('security.ipinfo_api_mode', 'auto');
        $modes = match ($configuredMode) {
            'auto' => ['plus', 'core'],
            'plus', 'core', 'enterprise' => [$configuredMode],
            default => [],
        };

        if ($modes === []) {
            Log::error('IP risk detection has an unsupported IPinfo API mode.', [
                'mode' => $configuredMode,
            ]);

            return ['available' => false];
        }

        foreach ($modes as $mode) {
            $result = $this->lookupWithMode($ip, $token, $mode);
            if ($result['available']) {
                return $result;
            }

            if ($configuredMode !== 'auto'
                || ! in_array($result['status'] ?? null, [401, 403, 404], true)) {
                return ['available' => false];
            }
        }

        return ['available' => false];
    }

    /**
     * @return array{
     *     available: bool,
     *     status?: int,
     *     mode?: string,
     *     vpn?: bool,
     *     proxy?: bool,
     *     tor?: bool,
     *     relay?: bool,
     *     anonymous?: bool,
     *     hosting?: bool,
     *     service?: string|null
     * }
     */
    private function lookupWithMode(string $ip, string $token, string $mode): array
    {
        $url = match ($mode) {
            'plus' => 'https://api.ipinfo.io/lookup/'.$ip.'/anonymous',
            'core' => 'https://api.ipinfo.io/lookup/'.$ip,
            'enterprise' => 'https://ipinfo.io/'.$ip.'/privacy',
        };

        try {
            $response = Http::acceptJson()
                ->connectTimeout(2)
                ->timeout(4)
                ->get($url, ['token' => $token]);
        } catch (ConnectionException) {
            Log::warning('IP risk provider connection failed.', [
                'ip' => $ip,
                'mode' => $mode,
            ]);

            return ['available' => false];
        }

        if (! $response->successful()) {
            Log::warning('IP risk provider returned a non-success status.', [
                'ip' => $ip,
                'mode' => $mode,
                'status' => $response->status(),
            ]);

            return [
                'available' => false,
                'status' => $response->status(),
            ];
        }

        $data = $response->json();
        if (! is_array($data)) {
            Log::warning('IP risk provider returned an invalid response.', [
                'ip' => $ip,
                'mode' => $mode,
            ]);

            return ['available' => false];
        }

        $risk = match ($mode) {
            'plus' => $this->normalizePlusResponse($data),
            'core' => $this->normalizeCoreResponse($data),
            'enterprise' => $this->normalizeEnterpriseResponse($data),
        };

        if (! ($risk['available'] ?? false)) {
            Log::warning('IP risk provider response did not match the expected schema.', [
                'ip' => $ip,
                'mode' => $mode,
            ]);
        }

        return $risk;
    }

    private function normalizePlusResponse(array $data): array
    {
        foreach (['is_vpn', 'is_proxy', 'is_tor', 'is_relay'] as $field) {
            if (! is_bool($data[$field] ?? null)) {
                return ['available' => false];
            }
        }

        $risk = [
            'vpn' => $data['is_vpn'],
            'proxy' => $data['is_proxy'],
            'tor' => $data['is_tor'],
            'relay' => $data['is_relay'],
        ];

        return [
            'available' => true,
            'mode' => 'plus',
            ...$risk,
            'anonymous' => in_array(true, $risk, true),
            'hosting' => false,
            'service' => is_string($data['service'] ?? null) ? $data['service'] : null,
        ];
    }

    private function normalizeCoreResponse(array $data): array
    {
        if (! is_bool($data['is_anonymous'] ?? null)) {
            return ['available' => false];
        }
        if (array_key_exists('is_hosting', $data) && ! is_bool($data['is_hosting'])) {
            return ['available' => false];
        }

        return [
            'available' => true,
            'mode' => 'core',
            'vpn' => false,
            'proxy' => false,
            'tor' => false,
            'relay' => false,
            'anonymous' => $data['is_anonymous'],
            'hosting' => (bool) ($data['is_hosting'] ?? false),
            'service' => null,
        ];
    }

    private function normalizeEnterpriseResponse(array $data): array
    {
        foreach (['vpn', 'proxy', 'tor', 'relay'] as $field) {
            if (! is_bool($data[$field] ?? null)) {
                return ['available' => false];
            }
        }
        if (array_key_exists('hosting', $data) && ! is_bool($data['hosting'])) {
            return ['available' => false];
        }

        $risk = [
            'vpn' => $data['vpn'],
            'proxy' => $data['proxy'],
            'tor' => $data['tor'],
            'relay' => $data['relay'],
        ];

        return [
            'available' => true,
            'mode' => 'enterprise',
            ...$risk,
            'anonymous' => in_array(true, $risk, true),
            'hosting' => (bool) ($data['hosting'] ?? false),
            'service' => is_string($data['service'] ?? null) ? $data['service'] : null,
        ];
    }
}
