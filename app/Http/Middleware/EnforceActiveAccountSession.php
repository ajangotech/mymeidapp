<?php

namespace App\Http\Middleware;

use Closure;
use App\Models\KycProfile;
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
        if (!$profile || $profile->status !== 'active' || $profile->active_session_id !== $request->session()->getId()) {
            if ($profile && $profile->active_session_id === $request->session()->getId()) {
                $profile->update(['active_session_id' => null]);
            }
            $request->session()->forget('auth_profile_id');
            return redirect()->route('login.show')->withErrors(['login' => 'Your session expired or was signed out elsewhere.']);
        }

        return $next($request);
    }
}
