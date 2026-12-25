<?php
// A small stand-in for a WordPress request, for PHP's built-in server: load plugins, fire plugins_loaded, run the
// page, fire shutdown.

declare(strict_types=1);

require __DIR__ . '/wp_stubs.php';

define('ABSPATH', __DIR__ . '/');
define('OLUSO_BASE_URL', getenv('OLUSO_TEST_SIDECAR'));
define('OLUSO_API_TOKEN', 'test-token');
define('OLUSO_TIMEOUT_MS', getenv('OLUSO_TEST_TIMEOUT') === 'text' ? 'soon' : 500);
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
// WordPress sets this before it loads plugins: the script PHP runs, which is index.php for a page or a REST call.
$pagenow = preg_match('~([^/]+\.php)(/.*)?$~i', $path, $found) === 1 ? strtolower($found[1]) : 'index.php';
if ($path === '/wp-cron.php') {
    define('DOING_CRON', true);
}
if ($path === '/wp-admin/admin-ajax.php') {
    define('DOING_AJAX', true);
}
register_shutdown_function(static function (): void {
    do_action('shutdown');
});
if (isset($_GET['edge'])) {
    add_filter('oluso_edge', static fn (array $edge): array => ['country' => 'NZ', 'asn' => 64500, 'scheme' => 'https']);
}
if (isset($_GET['filters'])) {
    add_filter('oluso_client_ip', static fn (string $ip, array $request): string => '203.0.113.7', 10, 2);
    add_filter('oluso_action', static fn (?string $action, array $request): string => 'comment', 10, 2);
    add_filter('oluso_keys', static fn (array $keys): array => ['code' => 'SAVE']);
}
add_action('plugins_loaded', static function (): void {
    header('X-Later-Plugin: ran');
}, 1);

require __DIR__ . '/../oluso/oluso.php';

do_action('plugins_loaded');

$processed = static function (WC_Order $order): void {
    do_action('woocommerce_checkout_order_processed', 7, [], $order);
};
switch ($path) {
    case '/wp-login.php':
        if (isset($_POST['log'])) {
            do_action('wp_login_failed', $_POST['log'], null);
        }
        echo 'wrong password';
        break;
    case '/declined':
        $order = new WC_Order('pending');
        $processed($order);
        $order->update_status('failed');
        break;
    case '/declined-saved-card':
        $order = new WC_Order('pending', [2, 3]);
        $processed($order);
        $order->update_status('failed');
        break;
    case '/declined-again': // the order failed before, so its status doesn't change
        $order = new WC_Order('failed');
        $processed($order);
        $order->update_status('failed');
        break;
    case '/declined-blocks':
        $order = new WC_Order('pending');
        do_action('woocommerce_store_api_checkout_order_processed', $order);
        $order->update_status('failed');
        break;
    case '/declined-in-a-batch': // two payments in one request, and the last one works
        $order = new WC_Order('pending');
        do_action('woocommerce_store_api_checkout_order_processed', $order);
        $order->update_status('failed');
        do_action('woocommerce_store_api_checkout_order_processed', $order);
        $order->update_status('processing');
        break;
    case '/redirected': // a retry the gateway sends to its own page; the order keeps its old status until then
        $order = new WC_Order('failed');
        $processed($order);
        echo apply_filters('woocommerce_payment_successful_result', ['result' => 'success'], 7)['result'];
        break;
    case '/redirected-blocks':
        $order = new WC_Order('failed');
        do_action('woocommerce_store_api_checkout_order_processed', $order);
        do_action('woocommerce_rest_checkout_process_payment_with_context', new stdClass(), new Test_Payment_Result('pending'));
        break;
    case '/paid-second-try':
        $order = new WC_Order('pending');
        $processed($order);
        $order->update_status('failed');
        $order->update_status('processing');
        break;
    case '/webhook': // the gateway's own server reports a failure, with no shopper in the request
        $order = new WC_Order('pending');
        $order->update_status('failed');
        break;
    case '/pay-again':
        $order = new WC_Order('failed');
        do_action('woocommerce_before_pay_action', $order);
        break;
    case '/own-outcome':
        do_action('oluso_key', 'card', 'fp_1');
        do_action('oluso_outcome', 'purchased');
        do_action('wp_login_failed', 'ada', null);
        break;
    default:
        if (isset($_GET['fail'])) { // a theme or plugin that signs people in at a path of its own
            do_action('wp_login_failed', 'ada', null);
        }
        $exchange = oluso_exchange();
        echo 'page ' . ($exchange === null ? 'unchecked' : $exchange->decision->verdict);
}
