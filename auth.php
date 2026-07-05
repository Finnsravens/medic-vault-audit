<?php
/**
 * =====================================================================
 * auth.php  (SECURE REFACTOR) - Staff Key Authentication System
 * ---------------------------------------------------------------------
 * Fixes:
 *   Flaw D - Byte vs character bound -> mb_strlen() code-point check
 *   Flaw E - Obsolete MD5 hashing    -> Argon2id + password_verify()
 * =====================================================================
 */
declare(strict_types=1);

require_once 'db_config.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $inputKey = (string) ($_POST['auth_key'] ?? '');
    $username = (string) ($_POST['username'] ?? '');

    if (mb_strlen($inputKey, 'UTF-8') > 256) {
        http_response_code(413);                 // 413 Payload Too Large
        exit('Rejected: key exceeds character bound.');
    }

    $stmt = $pdo->prepare(
        'SELECT auth_key_hash FROM staff_credentials WHERE username = :u'
    );
    $stmt->bindValue(':u', $username, PDO::PARAM_STR);
    $stmt->execute();
    $stored = $stmt->fetchColumn();   // false if the user does not exist

    if ($stored !== false && password_verify($inputKey, $stored)) {

        if (password_needs_rehash($stored, PASSWORD_ARGON2ID)) {
            $newHash = password_hash($inputKey, PASSWORD_ARGON2ID);
            $up = $pdo->prepare(
                'UPDATE staff_credentials SET auth_key_hash = :h WHERE username = :u'
            );
            $up->bindValue(':h', $newHash, PDO::PARAM_STR);
            $up->bindValue(':u', $username, PDO::PARAM_STR);
            $up->execute();
        }

        echo 'Access Granted.';
    } else {
        http_response_code(401);                 // 401 Unauthorized
        echo 'Access Denied.';                   // generic message: no user enumeration
    }
}
