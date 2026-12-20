<?php

namespace App\Http\Middleware;

use Closure;
use App\Models\IpRule;
use App\Services\SecurityLogger;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Symfony\Component\HttpFoundation\Response;

class BlockRiskyIp
{
    /**
     * Handle an incoming request.
     *
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $ip = $request->ip();
        $rule = IpRule::where('ip_address', $ip)->first();
        if ($rule?->action === 'allow') {
            return $next($request);
        }
        if ($rule?->action === 'block') {
            return $this->deny($request, 'ip_blocked', ['reason' => $rule->reason], 90);
        }

        $token = config('security.ipinfo_token');
        if (!$token) {
            if (config('security.ip_risk_fail_closed')) {
                return $this->deny($request, 'ip_risk_provider_not_configured', [], 70);
            }
            return $next($request);
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return $next($request);
        }

        $risk = Cache::remember('ip-risk:' . $ip, now()->addHours(6), function () use ($ip, $token) {
            try {
                $response = Http::acceptJson()
                    ->timeout(3)
                    ->get('https://ipinfo.io/' . urlencode($ip) . '/privacy', ['token' => $token]);

                if (!$response->successful()) {
                    return ['available' => false];
                }

                return ['available' => true] + $response->json();
            } catch (\Throwable $exception) {
                report($exception);
                return ['available' => false];
            }
        });

        if (($risk['available'] ?? false) && (($risk['vpn'] ?? false) || ($risk['proxy'] ?? false) || ($risk['tor'] ?? false))) {
            return $this->deny($request, 'vpn_or_proxy_blocked', [
                'vpn' => (bool) ($risk['vpn'] ?? false),
                'proxy' => (bool) ($risk['proxy'] ?? false),
                'tor' => (bool) ($risk['tor'] ?? false),
            ], 85);
        }

        if (!($risk['available'] ?? true) && config('security.ip_risk_fail_closed')) {
            return $this->deny($request, 'ip_risk_provider_unavailable', [], 70);
        }

        return $next($request);
    }

    private function deny(Request $request, string $type, array $details, int $score): Response
    {
        app(SecurityLogger::class)->record($request, $type, $details, null, $score);
        if ($request->expectsJson()) {
            return response()->json(['message' => 'Access is restricted by security policy.'], 403);
        }

        return response()->view('security-blocked', ['reason' => $type], 403);
    }
}
