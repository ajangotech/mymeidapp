<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Run the migrations.
     */
    public function up(): void
    {
        Schema::table('kyc_profiles', function (Blueprint $table) {
            $table->string('totp_secret')->nullable();
            $table->timestamp('totp_confirmed_at')->nullable();
            $table->string('active_session_id')->nullable()->index();
            $table->timestamp('last_login_at')->nullable();
            $table->timestamp('locked_until')->nullable();
            $table->unsignedBigInteger('last_totp_counter')->nullable();
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('kyc_profiles', function (Blueprint $table) {
            $table->dropColumn(['totp_secret', 'totp_confirmed_at', 'active_session_id', 'last_login_at', 'locked_until', 'last_totp_counter']);
        });
    }
};
