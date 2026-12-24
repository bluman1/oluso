<?php

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/** Checks the request before other plugins and the theme run, and records the response when it ends. */
final class Oluso_Plugin
{
    /** The client's settings, and the wp-config.php constant for each. */
    private const CONSTANTS = [
        'base_url' => 'OLUSO_BASE_URL',
        'token' => 'OLUSO_API_TOKEN',
        'timeout_ms' => 'OLUSO_TIMEOUT_MS',
        'fail_open' => 'OLUSO_FAIL_OPEN',
        'max_body' => 'OLUSO_MAX_BODY',
        'outcome_header' => 'OLUSO_OUTCOME_HEADER',
    ];

    private static ?Oluso\Exchange $exchange = null;

    public static function boot(): void
    {
        add_action('plugins_loaded', [self::class, 'check'], PHP_INT_MIN);
        add_action('oluso_outcome', [self::class, 'set_outcome'], 10, 1);
        add_action('oluso_key', [self::class, 'set_key'], 10, 2);
        add_action('wp_login_failed', [self::class, 'login_failed'], 10, 0);
        Oluso_WooCommerce::boot();
    }

    public static function exchange(): ?Oluso\Exchange
    {
        return self::$exchange;
    }

    public static function check(): void
    {
        if (PHP_SAPI === 'cli' || defined('WP_CLI') || defined('DOING_CRON')) {
            return; // no visitor to check
        }
        try {
            $client = new Oluso\Client(self::settings());
        } catch (Throwable $error) {
            error_log('oluso: ' . $error->getMessage()); // about the settings, before any request is read
            return;
        }
        $request = Oluso\HttpRequest::fromGlobals($client->setting('max_body'));
        try {
            $request['client_ip'] = (string) apply_filters('oluso_client_ip', $request['client_ip'], $request);
        } catch (Throwable $error) {
            error_log('oluso: the oluso_client_ip filter failed: ' . get_class($error));
        }
        $exchange = Oluso\Guard::check($client, $request);
        self::$exchange = $exchange;
        // This runs after WordPress's own shutdown function, which fires the shutdown action.
        Oluso\AfterResponse::last(static function () use ($client, $exchange): void {
            Oluso\Guard::record($client, $exchange);
        });
    }

    /** @param mixed $outcome */
    public static function set_outcome($outcome): void
    {
        if (self::$exchange !== null && is_string($outcome)) {
            self::$exchange->setOutcome($outcome);
        }
    }

    /**
     * @param mixed $name
     * @param mixed $value
     */
    public static function set_key($name, $value): void
    {
        if (self::$exchange !== null && is_string($name) && is_scalar($value) && (string) $value !== '') {
            self::$exchange->setKey($name, (string) $value);
        }
    }

    /** WordPress shows the sign-in form again with a 200, so the status alone doesn't say it failed. */
    public static function login_failed(): void
    {
        if (self::$exchange !== null && self::$exchange->outcome() === null) {
            self::$exchange->setOutcome('failure');
        }
    }

    private static function settings(): array
    {
        $settings = [];
        foreach (self::CONSTANTS as $name => $constant) {
            if (defined($constant)) {
                $settings[$name] = constant($constant);
            }
        }
        $settings['action'] = static fn (array $request): mixed => apply_filters('oluso_action', null, $request);
        $settings['target'] = static fn (array $request): mixed => apply_filters('oluso_target', self::target(), $request);
        $settings['keys'] = static fn (array $request): mixed => apply_filters('oluso_keys', [], $request);
        $settings['account'] = static fn (array $request): mixed => apply_filters('oluso_account', null, $request);
        $settings['edge'] = static fn (array $request): mixed => apply_filters('oluso_edge', [], $request);
        return $settings;
    }

    /** The account a sign-in or password reset names, in the fields WordPress uses. */
    private static function target(): ?string
    {
        foreach (['log', 'user_login'] as $field) {
            if (isset($_POST[$field]) && is_string($_POST[$field]) && $_POST[$field] !== '') {
                return $_POST[$field];
            }
        }
        return null;
    }
}
