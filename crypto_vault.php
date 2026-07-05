<?php
/**
 * =====================================================================
 * crypto_vault.php  (SECURE REFACTOR) - Patient Records AEAD Protection
 * ---------------------------------------------------------------------
 * Fixes:
 *   Flaw F - AES-128-ECB pattern leakage -> AES-256-GCM (AEAD)
 *   Flaw G - Hardcoded key               -> key loaded from environment
 *   Runtime trap - unhandled decrypt fail -> handled RuntimeException
 * =====================================================================
 */
declare(strict_types=1);

const CIPHER  = 'aes-256-gcm';  // AEAD: confidentiality + integrity
const IV_LEN  = 12;             // 96-bit nonce (recommended length for GCM)
const TAG_LEN = 16;             // 128-bit authentication tag

$key = base64_decode($_ENV['MEDVAULT_KEY'] ?? '', true);
if ($key === false || strlen($key) !== 32) {   // must be exactly 32 bytes
    http_response_code(500);
    exit('Key material unavailable.');
}

/**
 * Encrypt and SERIALIZE:  base64( iv(12) || ciphertext || tag(16) ).
 */
function vault_encrypt(string $plaintext, string $key): string
{
    $iv  = random_bytes(IV_LEN);
    $tag = '';                                  // filled by reference below

    $ct = openssl_encrypt(
        $plaintext,
        CIPHER,
        $key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag,                                   // out-param: 16-byte auth tag
        '',                                     // no associated data here
        TAG_LEN
    );

    if ($ct === false) {
        throw new RuntimeException('Encryption failed.');
    }

    return base64_encode($iv . $ct . $tag);
}

/**
 * UNPACK and decrypt. A tampered ciphertext/tag raises a HANDLED exception.
 */
function vault_decrypt(string $blob, string $key): string
{
    $raw = base64_decode($blob, true);
    if ($raw === false || strlen($raw) < IV_LEN + TAG_LEN) {
        throw new RuntimeException('Malformed ciphertext envelope.');
    }

    $iv  = substr($raw, 0, IV_LEN);             // first 12 bytes
    $tag = substr($raw, -TAG_LEN);              // last 16 bytes
    $ct  = substr($raw, IV_LEN, -TAG_LEN);      // the middle slice

    $pt = openssl_decrypt($ct, CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag);

    if ($pt === false) {
        throw new RuntimeException('Authentication tag mismatch: data rejected.');
    }

    return $pt;
}

/* ---------------------------------------------------------------------
 * REQUEST HANDLER - all crypto is wrapped in try/catch so a failure
 * returns a clean 500 with no internal detail leaked to the client.
 * ------------------------------------------------------------------- */
if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST') {
    try {
        $blob = vault_encrypt((string) ($_POST['payload'] ?? ''), $key);
        echo json_encode(['status' => 'vaulted', 'data' => $blob]);
    } catch (Throwable $e) {
        http_response_code(500);
        echo json_encode(['status' => 'error']);   // no stack trace / no detail
    }
}
