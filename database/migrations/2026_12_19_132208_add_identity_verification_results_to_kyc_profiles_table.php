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
            Schema::table('kyc_profiles', function (Blueprint $table) {
                $table->boolean('liveness_passed')->default(false);
                $table->boolean('face_match_passed')->default(false);
                $table->decimal('face_similarity', 5, 2)->nullable();
                $table->boolean('document_text_matches')->default(false);
                $table->string('document_ai_status', 20)->default('pending');
                $table->decimal('document_ai_score', 5, 2)->nullable();
                $table->json('document_metadata')->nullable();
            });
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('kyc_profiles', function (Blueprint $table) {
            Schema::table('kyc_profiles', function (Blueprint $table) {
                $table->dropColumn([
                    'liveness_passed',
                    'face_match_passed',
                    'face_similarity',
                    'document_text_matches',
                    'document_ai_status',
                    'document_ai_score',
                    'document_metadata',
                ]);
            });
        });
    }
};
