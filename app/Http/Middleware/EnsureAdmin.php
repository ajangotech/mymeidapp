<?php

namespace App\Http\Middleware;

use App\Models\AdminUser;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnsureAdmin
{
    public function handle(Request $request, Closure $next): Response
    {
        $admin = AdminUser::find($request->session()->get('admin_user_id'));
        if (!$admin || !$admin->is_active || $admin->active_session_id !== $request->session()->getId()) {
            $request->session()->forget('admin_user_id');
            return redirect()->route('admin.login')->withErrors(['login' => 'Admin sign-in is required.']);
        }

        return $next($request);
    }
}
