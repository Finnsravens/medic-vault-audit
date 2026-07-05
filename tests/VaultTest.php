<?php
/**
 * =====================================================================
 * VaultTest.php  (PHPUnit) - place under tests/
 * ---------------------------------------------------------------------
 * Asserts the three required runtime states:
 *   STATE 1  untampered cryptographic lifecycle round-trips cleanly
 *   STATE 2  tampered ciphertext throws an AEAD exception (handled)
 *   STATE 3  credential hash (Argon2id) integrity
 * Run:  ./vendor/bin/phpunit tests/VaultTest.php
 * =====================================================================
 */
declare(strict_types=1);

use PHPUnit\Framework\TestCase;

// Satisfy the top-level key guard in crypto_vault.php before including it,
// so we can reuse the real vault_encrypt() / vault_decrypt() functions.
$_ENV['MEDVAULT_KEY'] = base64_encode(random_bytes(32));
require_once __DIR__ . '/../crypto_vault.php';

final class VaultTest extends TestCase
{
    private string $key;

    protected function setUp(): void
    {
        // A fresh 256-bit key per test keeps cases independent.
        $this->key = random_bytes(32);
    }

    /** STATE 1 - a clean encrypt/decrypt cycle returns the original plaintext. */
    public function testCleanRoundTrip(): void
    {
        $blob = vault_encrypt('DIAGNOSIS: Stage-2 Carcinoma', $this->key);
        $this->assertSame(
            'DIAGNOSIS: Stage-2 Carcinoma',
            vault_decrypt($blob, $this->key)
        );
    }

    /** STATE 2 - flipping one ciphertext bit MUST trigger the AEAD exception. */
    public function testTamperedCiphertextThrows(): void
    {
        $blob = vault_encrypt('sensitive medical payload', $this->key);
        $raw  = base64_decode($blob);

        // Corrupt one byte inside the ciphertext region (offset 20 > IV of 12).
        $raw[20] = $raw[20] ^ "\x01";

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Authentication tag mismatch');

        vault_decrypt(base64_encode($raw), $this->key);
    }

    /** STATE 3 - Argon2id verifies the right key and rejects the wrong one. */
    public function testArgon2idCredentialIntegrity(): void
    {
        $hash = password_hash('doctorsecret', PASSWORD_ARGON2ID);

        $this->assertTrue(password_verify('doctorsecret', $hash));
        $this->assertFalse(password_verify('wrong-key', $hash));
    }
}
