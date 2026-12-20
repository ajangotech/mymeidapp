<?php

namespace Database\Seeders;

use App\Models\AdminUser;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\Hash;

class AdminUserSeeder extends Seeder
{
    public function run(): void
    {
        $email = env('ADMIN_EMAIL');
        $password = env('ADMIN_PASSWORD');
        if (!$email || !$password) {
            return;
        }
        if (strlen($password) < 16) {
            throw new \InvalidArgumentException('ADMIN_PASSWORD must be at least 16 characters long.');
        }

        AdminUser::updateOrCreate(
            ['email' => $email],
            [
                'name' => env('ADMIN_NAME', 'MEID Administrator'),
                'password' => Hash::make($password),
                'is_active' => true,
            ],
        );
    }
}
