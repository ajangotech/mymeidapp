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
        Schema::create('security_events', function (Blueprint $table) {
            $table->id();
            $table->foreignId('kyc_profile_id')->nullable()->constrained('kyc_profiles')->nullOnDelete();
            $table->string('event_type', 80)->index();
            $table->string('ip_address', 45)->index();
            $table->string('device_hash', 64)->nullable()->index();
            $table->unsignedTinyInteger('risk_score')->default(0);
            $table->json('details')->nullable();
            $table->string('user_agent', 255)->nullable();
            $table->timestamps();
        });

        Schema::create('ip_rules', function (Blueprint $table) {
            $table->id();
            $table->string('ip_address', 45)->unique();
            $table->enum('action', ['block', 'allow'])->default('block');
            $table->string('reason')->nullable();
            $table->string('created_by')->nullable();
            $table->timestamps();
        });

        Schema::create('wallets', function (Blueprint $table) {
            $table->id();
            $table->foreignId('kyc_profile_id')->unique()->constrained('kyc_profiles')->cascadeOnDelete();
            $table->string('wallet_id', 36)->unique();
            $table->string('currency', 12)->default('USDT');
            $table->string('status', 20)->default('active');
            $table->decimal('balance', 24, 8)->default(0);
            $table->timestamps();
        });

        Schema::create('admin_users', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
            $table->string('password');
            $table->string('totp_secret')->nullable();
            $table->timestamp('totp_confirmed_at')->nullable();
            $table->unsignedBigInteger('last_totp_counter')->nullable();
            $table->string('active_session_id')->nullable()->index();
            $table->boolean('is_active')->default(true);
            $table->timestamp('last_login_at')->nullable();
            $table->timestamps();
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::dropIfExists('admin_users');
        Schema::dropIfExists('wallets');
        Schema::dropIfExists('ip_rules');
        Schema::dropIfExists('security_events');
    }
};
