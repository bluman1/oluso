<?php
// The parts of WordPress and WooCommerce the plugin touches, cut down to what the tests need.

declare(strict_types=1);

$GLOBALS['hooks'] = [];

function add_filter(string $hook, callable $run, int $priority = 10, int $args = 1): bool
{
    $GLOBALS['hooks'][$hook][$priority][] = [$run, $args];
    return true;
}

function add_action(string $hook, callable $run, int $priority = 10, int $args = 1): bool
{
    return add_filter($hook, $run, $priority, $args);
}

function apply_filters(string $hook, mixed $value, mixed ...$more): mixed
{
    $runs = $GLOBALS['hooks'][$hook] ?? [];
    ksort($runs);
    foreach ($runs as $list) {
        foreach ($list as [$run, $args]) {
            $value = $run(...array_slice([$value, ...$more], 0, $args));
        }
    }
    return $value;
}

function do_action(string $hook, mixed ...$values): void
{
    $runs = $GLOBALS['hooks'][$hook] ?? [];
    ksort($runs);
    foreach ($runs as $list) {
        foreach ($list as [$run, $args]) {
            $run(...array_slice($values, 0, $args));
        }
    }
}

function rest_get_url_prefix(): string
{
    return 'wp-json';
}

function home_url(): string
{
    if (getenv('OLUSO_TEST_HOME') === 'broken') {
        throw new RuntimeException('from a filter on the address');
    }
    return (string) (getenv('OLUSO_TEST_HOME') ?: 'http://localhost');
}

/** Where WordPress's own files are, which can be a folder below the home page. */
function site_url(): string
{
    return (string) (getenv('OLUSO_TEST_CORE') ?: home_url());
}

/** The user the signed-in cookie is for: 1 writes posts, 2 is a customer, and any other value is made up. */
function wp_validate_auth_cookie(string $cookie = '', string $scheme = ''): int|false
{
    if (($_COOKIE['wordpress_logged_in_0a1b'] ?? '') === 'broken') {
        throw new RuntimeException('from a plugin that signs people in its own way');
    }
    $id = $scheme === 'logged_in' ? (int) ($_COOKIE['wordpress_logged_in_0a1b'] ?? 0) : 0;
    return in_array($id, [1, 2], true) ? $id : false;
}

function user_can(int $user, string $capability): bool
{
    return $user === 1 && $capability === 'edit_posts';
}

final class WooCommerce
{
}

final class Test_Token
{
    public function get_fingerprint(): string
    {
        return 'fp_9';
    }
}

/** Like WooCommerce's own result before 10.5: a protected status read through __get, with no __isset. */
final class Test_Payment_Result
{
    public function __construct(protected string $status)
    {
    }

    public function __get(string $name): mixed
    {
        return $name === 'status' ? $this->status : null;
    }
}

final class WC_Payment_Tokens
{
    public static function get(int $id): ?object
    {
        return $id === 3 ? new Test_Token() : null;
    }
}

final class WC_Order
{
    public static ?WC_Order $stored = null;

    public function __construct(private string $status, private array $tokens = [])
    {
        self::$stored = $this;
    }

    public function get_id(): int
    {
        return 7;
    }

    public function get_status(): string
    {
        return $this->status;
    }

    public function has_status(string $status): bool
    {
        return $this->status === $status;
    }

    public function get_payment_tokens(): array
    {
        return $this->tokens;
    }

    /** Like WooCommerce, fires the hooks only when the status changes. */
    public function update_status(string $to): void
    {
        $from = $this->status;
        if ($from !== $to) {
            $this->status = $to;
            do_action('woocommerce_order_status_' . $to, 7, $this, ['from' => $from, 'to' => $to]);
            do_action('woocommerce_order_status_changed', 7, $from, $to, $this);
        }
    }
}

function wc_get_order(int $id): WC_Order|false
{
    return $id === 7 && WC_Order::$stored !== null ? WC_Order::$stored : false;
}
