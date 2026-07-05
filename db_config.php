<?php
/**
 * =====================================================================
 * db_config.php  (SECURE) - Database connection bootstrap
 * ---------------------------------------------------------------------
 * - Loads credentials from the environment (.env), never hardcoded.
 * - Connects with a LEAST-PRIVILEGE account (not root), shrinking the
 *   blast radius if search.php/auth.php are ever abused.
 * - Configures PDO to throw exceptions and to use REAL prepared
 *   statements (emulation off) so parameterisation is enforced server-side.
 * =====================================================================
 */
declare(strict_types=1);

/* Minimal .env loader (use vlucas/phpdotenv in production).
 * Populates $_ENV from a KEY=VALUE file kept out of version control. */
$envFile = __DIR__ . '/.env';
if (is_readable($envFile)) {
    foreach (file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
        if ($line[0] === '#' || !str_contains($line, '=')) {
            continue;
        }
        [$k, $v] = explode('=', $line, 2);
        $_ENV[trim($k)] = trim($v);
    }
}

$dsn  = $_ENV['DB_DSN']  ?? 'mysql:host=127.0.0.1;dbname=medic_vault_db;charset=utf8mb4';
$user = $_ENV['DB_USER'] ?? '';   // e.g. medvault_app  (SELECT/limited grants only)
$pass = $_ENV['DB_PASS'] ?? '';

$options = [
    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION, // fail loudly, catchably
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES   => false,                 // true server-side prepares
];

try {
    $pdo = new PDO($dsn, $user, $pass, $options);
} catch (PDOException $e) {
    http_response_code(500);
    exit('Database connection unavailable.');   // no credentials leaked to client
}
