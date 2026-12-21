<?php

namespace App\Http\Middleware;

use App\Models\IpRule;
use App\Services\IpRiskDetectionService;
use App\Services\SecurityLogger;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

class BlockRiskyIp
{
    public function __construct(private IpRiskDetectionService $ipRiskDetection) {}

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

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return $next($request);
        }

        if (! $this->ipRiskDetection->lookupConfigured()) {
            if (config('security.ip_risk_fail_closed')) {
                return $this->deny($request, 'ip_risk_provider_not_configured', [], 70);
            }

            if (Cache::add('ip-risk-unconfigured-warning', true, now()->addHour())) {
                Log::warning('IP risk detection skipped because IPINFO_TOKEN is not configured.');
            }

            return $next($request);
        }

        $mode = config('security.ipinfo_api_mode', 'auto');
        $cacheKey = 'ip-risk-v2:'.$mode.':'.$ip;
        $risk = Cache::get($cacheKey);
        if (! is_array($risk)) {
            $risk = $this->ipRiskDetection->lookup($ip);
            if ($risk['available'] ?? false) {
                Cache::put($cacheKey, $risk, now()->addMinutes(30));
            }
        }

        if (! ($risk['available'] ?? false) && config('security.ip_risk_fail_closed')) {
            return $this->deny($request, 'ip_risk_provider_unavailable', [
                'mode' => $mode,
            ], 70);
        }

        $isAnonymous = ($risk['vpn'] ?? false)
            || ($risk['proxy'] ?? false)
            || ($risk['tor'] ?? false)
            || ($risk['relay'] ?? false)
            || ($risk['anonymous'] ?? false);

        if (($risk['available'] ?? false) && $isAnonymous) {
            return $this->deny($request, 'vpn_or_proxy_blocked', [
                'vpn' => (bool) ($risk['vpn'] ?? false),
                'proxy' => (bool) ($risk['proxy'] ?? false),
                'tor' => (bool) ($risk['tor'] ?? false),
                'relay' => (bool) ($risk['relay'] ?? false),
                'anonymous' => (bool) ($risk['anonymous'] ?? false),
                'hosting' => (bool) ($risk['hosting'] ?? false),
                'provider_mode' => $risk['mode'] ?? $mode,
                'service' => $risk['service'] ?? null,
            ], 85);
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
