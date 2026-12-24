<?php
// A plain PHP app behind the guard, for PHP's built-in server.

declare(strict_types=1);

require __DIR__ . '/../src/autoload.php';

$oluso = Oluso\Guard::start([
    'base_url' => getenv('OLUSO_TEST_SIDECAR'),
    'token' => 'test-token',
    'timeout_ms' => 500,
    'fail_open' => getenv('OLUSO_TEST_CLOSED') !== '1',
    'keys' => static fn (array $request): array => isset($_POST['coupon']) ? ['code' => $_POST['coupon']] : [],
    'logger' => static function (string $message): void {
    },
]);

switch (parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH)) {
    case '/header':
        header('X-Oluso-Outcome: Failure ');
        echo 'wrong password';
        break;
    case '/flushed':
        header('X-Oluso-Outcome: failure');
        echo 'part one,';
        flush();
        echo 'part two';
        break;
    case '/empty':
        header('X-Oluso-Outcome: failure');
        break;
    case '/declined':
        header('X-Oluso-Outcome: failure');
        http_response_code(402);
        $oluso->setOutcome('card_declined');
        $oluso->setKey('card', 'fp_9');
        break;
    case '/crash':
        throw new RuntimeException('app');
    case '/late':
        register_shutdown_function(static function (): void {
            http_response_code(503);
            echo 'from the app\'s own shutdown function';
        });
        break;
    case '/body':
        echo file_get_contents('php://input');
        break;
    case '/upload':
        echo $_POST['title'] . '|' . $_FILES['photo']['name'];
        break;
    default:
        echo 'app ' . $oluso->decision->verdict . ' ' . ($oluso->decision->reference ?? 'none');
}
