<?php

use App\Http\Controllers\AdminController;
use App\Http\Controllers\AuthController;
use App\Http\Controllers\KycController;
use Illuminate\Support\Facades\Route;

Route::get('/', function () {
    return view('home');
});

Route::get('/kyc', [KycController::class, 'index'])->name('kyc.index');
Route::get('/kyc/nin-photo', [KycController::class, 'ninPhoto'])->name('kyc.nin-photo');
Route::post('/kyc/start', [KycController::class, 'start'])->name('kyc.start')->middleware('throttle:8,1');
Route::post('/kyc/nin', [KycController::class, 'verifyNin'])->name('kyc.nin')->middleware('throttle:6,1');
Route::post('/kyc/details', [KycController::class, 'details'])->name('kyc.details');
Route::post('/kyc/selfie', [KycController::class, 'selfie'])->name('kyc.selfie');
Route::post('/kyc/document', [KycController::class, 'document'])->name('kyc.document');
Route::post('/kyc/activate', [KycController::class, 'activate'])->name('kyc.activate');

Route::get('/login', [AuthController::class, 'showLogin'])->name('login.show');
Route::post('/login', [AuthController::class, 'login'])->name('login.submit')->middleware('throttle:10,1');
Route::post('/login/sms', [AuthController::class, 'verifySms'])->name('login.sms')->middleware('throttle:10,1');
Route::post('/login/authenticator', [AuthController::class, 'verifyTotp'])->name('login.totp')->middleware('throttle:10,1');
Route::middleware('account')->group(function () {
    Route::get('/account', [AuthController::class, 'account'])->name('account');
    Route::post('/logout', [AuthController::class, 'logout'])->name('logout');
});

Route::get('/admin/login', [AdminController::class, 'showLogin'])->name('admin.login');
Route::post('/admin/login', [AdminController::class, 'login'])->name('admin.login.submit')->middleware('throttle:5,1');
Route::post('/admin/login/authenticator', [AdminController::class, 'verifyTotp'])->name('admin.login.totp')->middleware('throttle:5,1');
Route::middleware('admin')->prefix('admin')->name('admin.')->group(function () {
    Route::get('/', [AdminController::class, 'dashboard'])->name('dashboard');
    Route::post('/logout', [AdminController::class, 'logout'])->name('logout');
    Route::post('/ip-rules', [AdminController::class, 'addIpRule'])->name('ip.store');
    Route::delete('/ip-rules/{ipRule}', [AdminController::class, 'deleteIpRule'])->name('ip.delete');
    Route::post('/sessions/users/{profile}/revoke', [AdminController::class, 'revokeUserSession'])->name('sessions.user.revoke');
    Route::post('/sessions/admins/{admin}/revoke', [AdminController::class, 'revokeAdminSession'])->name('sessions.admin.revoke');
    Route::post('/kyc/{profile}/reset', [AdminController::class, 'resetVerificationSession'])->name('kyc.reset');
    Route::post('/kyc/{profile}/status', [AdminController::class, 'updateKyc'])->name('kyc.update');
    Route::post('/kyc/{profile}/document-verdict', [AdminController::class, 'updateDocumentReview'])->name('kyc.document-verdict');
    Route::get('/kyc/{profile}/document', [AdminController::class, 'showDocument'])->name('kyc.document');
});
