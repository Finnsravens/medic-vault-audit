<?php
/**
 * =====================================================================
 * search.php  (SECURE REFACTOR) - Patient & Medical Record Search Proxy
 * ---------------------------------------------------------------------
 * Fixes:
 *   Flaw A - SQL Injection      -> PDO prepared statement (data/command split)
 *   Flaw B - Reflected XSS      -> htmlspecialchars() output encoding (results)
 *   Flaw C - Reflected XSS      -> htmlspecialchars() output encoding (no-result)
 *   (root DB account)           -> least-privilege account via db_config.php
 * =====================================================================
 */
declare(strict_types=1);

require_once 'db_config.php';

$keyword = isset($_GET['keyword']) ? trim($_GET['keyword']) : '';

$sql = 'SELECT id, name, illness_history
        FROM patient_records
        WHERE name LIKE :kw';

$stmt = $pdo->prepare($sql);

$stmt->bindValue(':kw', '%' . $keyword . '%', PDO::PARAM_STR);
$stmt->execute();

$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

header('Content-Type: text/html; charset=UTF-8');

$safeKeyword = htmlspecialchars($keyword, ENT_QUOTES | ENT_HTML5, 'UTF-8');

if ($rows) {
    foreach ($rows as $row) {
        $name    = htmlspecialchars($row['name'], ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $history = htmlspecialchars($row['illness_history'], ENT_QUOTES | ENT_HTML5, 'UTF-8');

        echo "<div>Result found for keyword: {$safeKeyword}<br>";
        echo "Patient: {$name} | History: {$history}</div><hr>";
    }
} else {
    echo 'No records found for: ' . $safeKeyword;
}
