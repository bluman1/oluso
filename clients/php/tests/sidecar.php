<?php
// A fake sidecar for PHP's built-in server. The "mode" query parameter of the checked URL picks its answer.

declare(strict_types=1);

$dir = getenv('OLUSO_TEST_DIR');
$path = $_SERVER['REQUEST_URI'];
$data = json_decode((string) file_get_contents('php://input'), true);
$log = static function (string $kind, array $entry) use ($dir): void {
    file_put_contents($dir . '/' . $kind . '.log', json_encode($entry, JSON_THROW_ON_ERROR) . "\n", FILE_APPEND);
};
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !is_array($data)) {
    http_response_code(400);
    return;
}
if (($_SERVER['HTTP_AUTHORIZATION'] ?? '') !== 'Bearer test-token') {
    http_response_code(401);
    return;
}
if ($path === '/.oluso/api/record') {
    $log('records', $data);
    http_response_code($data['reference'] === 'ol_1' ? 204 : 404);
    return;
}
if ($path !== '/.oluso/api/check') {
    http_response_code(404);
    return;
}
$log('checks', $data);
parse_str((string) parse_url($data['url'], PHP_URL_QUERY), $query);
$mode = $query['mode'] ?? '';
$decision = ['reference' => 'ol_1', 'verdict' => 'allow', 'enforced' => true, 'stop' => false, 'record' => true];
$stop = ['status' => 429, 'headers' => [['Content-Type', 'application/json'], ['Set-Cookie', 'a=1'],
    ['Set-Cookie', 'b=2'], ['Content-Length', '999']], 'body' => '{"error":"Challenge"}'];
header('Content-Type: application/json');
switch ($mode) {
    case 'stop':
        $decision = array_merge($decision, ['verdict' => 'challenge', 'stop' => true, 'answer' => $stop]);
        break;
    case 'badanswer':
        $decision = array_merge($decision, ['stop' => true, 'answer' => ['status' => 7, 'headers' => [], 'body' => '']]);
        break;
    case 'noanswer':
        $decision['stop'] = true;
        break;
    case 'norecord':
        $decision['record'] = false;
        break;
    case 'noreference':
        $decision['reference'] = null;
        break;
    case 'slow':
        usleep(900000);
        break;
    case 'error':
        http_response_code(500);
        break;
    case 'junk':
        echo '<html>';
        return;
}
echo json_encode($decision, JSON_THROW_ON_ERROR);
