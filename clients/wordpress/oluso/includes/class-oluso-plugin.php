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
    /** What to send for an action that the policy may be too old to have: the strictest one it had for the request. */
    private const OLDER_ACTIONS = ['mixed_form' => 'login', 'page_password' => 'login', 'edit_verified' => 'edit'];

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
        $request = Oluso_Request::prepare(Oluso\HttpRequest::fromGlobals($client->setting('max_body')));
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

    /**
     * WordPress shows the sign-in form again with a 200, so the status alone doesn't say it failed. Where the policy
     * takes every post for a sign-in, that action's limits count failure. Anywhere else, such as admin-ajax.php, only
     * an outcome of its own says that this was a sign-in. It counts as failure when the policy is older than the name.
     */
    public static function login_failed(): void
    {
        if (self::$exchange !== null && self::$exchange->outcome() === null) {
            $expected = in_array(Oluso_Request::script(), ['wp-login.php', 'xmlrpc.php'], true)
                || (Oluso_WooCommerce::form()[0] ?? null) === 'login';
            self::$exchange->setOutcome($expected ? 'failure' : 'sign_in_failed', $expected ? null : 'failure');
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
        $settings['action'] = static function (array $request): mixed {
            $action = apply_filters('oluso_action', self::action($request), $request);
            return is_string($action) && isset(self::OLDER_ACTIONS[$action])
                ? [$action, self::OLDER_ACTIONS[$action]] : $action;
        };
        $settings['not_actions'] = static fn (array $request): array => Oluso_Request::not_actions();
        $settings['target'] = static fn (array $request): mixed => apply_filters('oluso_target', self::target(), $request);
        $settings['keys'] = static fn (array $request): mixed => apply_filters('oluso_keys', [], $request);
        $settings['account'] = static fn (array $request): mixed => apply_filters('oluso_account', null, $request);
        $settings['edge'] = static fn (array $request): mixed => apply_filters('oluso_edge', [], $request);
        return $settings;
    }

    /**
     * The policy action for a request that its path doesn't identify, or null. The sender picks the fields, so a form
     * with limits comes before the action that loosens the checks, and that one needs an editor who is signed in.
     */
    private static function action(array $request): ?string
    {
        try {
            $form = Oluso_WooCommerce::form();
            if ($form !== null) {
                return $form[0];
            }
            if (Oluso_Request::names_two_things()) {
                return 'mixed_form';
            }
            if (Oluso_Request::opens_protected_page()) {
                return 'page_password';
            }
            if (Oluso_Request::is_editor() && Oluso_Request::saves((string) ($request['url'] ?? ''))) {
                return 'edit_verified';
            }
        } catch (Throwable $error) { // the check goes on: a hook that throws would let the request through unchecked
            error_log('oluso: could not name the action: ' . get_class($error));
        }
        return null;
    }

    /** The account a sign-in, password reset, or registration names, in the fields WordPress and WooCommerce use. */
    private static function target(): ?string
    {
        $account = Oluso_WooCommerce::form()[1] ?? null;
        foreach ($account === null ? ['log', 'user_login'] : [$account] as $field) {
            if (isset($_POST[$field]) && is_string($_POST[$field]) && $_POST[$field] !== '') {
                return $_POST[$field];
            }
        }
        return null;
    }
}
