<?php

namespace App\Http\Middleware;

use App\Models\KycProfile;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnforceActiveAccountSession
{
    /**
     * Handle an incoming request.
     *
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $profile = KycProfile::find($request->session()->get('auth_profile_id'));
        if (! $profile || $profile->active_session_id !== $request->session()->getId()) {
            $request->session()->forget('auth_profile_id');

            return redirect()->route('login.show')->withErrors(['login' => 'Your session expired or was signed out elsewhere.']);
        }

        if ($profile->status !== 'active' && ! $request->routeIs('logout')) {
            return redirect()->route('kyc.index');
        }

        return $next($request);
    }
}
