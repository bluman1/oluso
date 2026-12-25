<?php

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Names the policy action for WooCommerce's account forms, and reports a payment that failed in the shopper's own
 * request as card_declined. Nothing here runs without WooCommerce. A failure that a payment service reports later, in
 * a request of its own, says nothing about the sender of that request, so only an order this request sent to payment
 * counts.
 */
final class Oluso_WooCommerce
{
    /**
     * The sign-in, reset, and registration forms, which WooCommerce handles whatever page they post to: the fields it
     * looks for, and the field that names the account.
     */
    private const ACCOUNT_FORMS = [
        [['login', 'username', 'password'], 'username'],
        [['wc_reset_password'], 'user_login'],
        [['register', 'email'], 'email'],
    ];
    /** The fields of the form for saving a card, which WooCommerce handles on any page of the site. */
    private const CARD_FORM = ['woocommerce_add_payment_method', 'payment_method'];

    private static ?int $order_id = null;
    /** The order had already failed before this attempt, so another failure doesn't change its status. */
    private static bool $failed_before = false;
    /** The gateway accepted the attempt, or sent the shopper on to finish it. */
    private static bool $accepted = false;
    /** The last status the order moved to in this request. */
    private static ?string $moved_to = null;
    /** A payment before the last one in this request failed. A batch can hold many. */
    private static bool $declined_earlier = false;

    public static function boot(): void
    {
        add_action('woocommerce_checkout_order_processed', [self::class, 'classic_checkout'], PHP_INT_MAX, 3);
        add_action('woocommerce_store_api_checkout_order_processed', [self::class, 'attempt'], PHP_INT_MAX, 1);
        add_action('woocommerce_before_pay_action', [self::class, 'pay_page'], PHP_INT_MAX, 1);
        add_action('woocommerce_order_status_changed', [self::class, 'status_changed'], 10, 3);
        add_filter('woocommerce_payment_successful_result', [self::class, 'successful_result'], PHP_INT_MAX, 1);
        add_action('woocommerce_rest_checkout_process_payment_with_context', [self::class, 'blocks_result'], PHP_INT_MAX, 2);
        add_action('shutdown', [self::class, 'report'], PHP_INT_MAX, 0);
    }

    /**
     * The policy action for the WooCommerce form this request posts, and the field that names its account.
     *
     * The action takes the place of the path's own, so extra fields mustn't move a request off limits it would meet
     * without them. Sign-in limits count tries by account, and the limits on cards, comments, and batches count by
     * session or allow fewer from one address, so neither covers the other. No page sends an account form together
     * with one of those, and a request that does is mixed_form, which the policy refuses.
     *
     * The paths of wp-login.php and xmlrpc.php have sign-in limits already. WooCommerce reads no form in a request
     * under /wp-json/, but it does read the account forms in one that names its REST route with rest_route. It saves a
     * card only from a page of the site.
     *
     * @return array{0: string, 1: ?string}|null
     */
    public static function form(): ?array
    {
        if (!class_exists('WooCommerce', false)) {
            return null;
        }
        $script = Oluso_Request::script();
        $path = explode('?', (string) ($_SERVER['REQUEST_URI'] ?? ''), 2)[0];
        if (in_array($script, ['wp-login.php', 'xmlrpc.php'], true) || str_contains($path, rest_get_url_prefix() . '/')) {
            return null;
        }
        $rest = Oluso_Request::rest_route() !== null;
        $card = $script === 'index.php' && !$rest && self::posts(self::CARD_FORM);
        foreach (self::ACCOUNT_FORMS as [$fields, $account]) {
            if (self::posts($fields)) {
                return [$card || $rest || $script === 'wp-comments-post.php' ? 'mixed_form' : 'login', $account];
            }
        }
        return $card ? ['save_card', null] : null;
    }

    private static function posts(array $fields): bool
    {
        return array_diff($fields, array_keys($_POST)) === [];
    }

    /**
     * @param mixed $order_id
     * @param mixed $posted
     * @param mixed $order
     */
    public static function classic_checkout($order_id, $posted, $order = null): void
    {
        self::attempt($order);
    }

    /** @param mixed $order */
    public static function pay_page($order): void
    {
        // WooCommerce turns these away before any payment.
        if ((!empty($_POST['terms-field']) && empty($_POST['terms'])) || empty($_POST['payment_method'])) {
            return;
        }
        self::attempt($order);
    }

    /** @param mixed $order */
    public static function attempt($order): void
    {
        if (is_object($order) && method_exists($order, 'get_id') && method_exists($order, 'has_status')) {
            self::$declined_earlier = self::$declined_earlier || self::$moved_to === 'failed';
            self::$order_id = (int) $order->get_id();
            self::$failed_before = (bool) $order->has_status('failed');
            self::$accepted = false;
            self::$moved_to = null;
        }
    }

    /**
     * @param mixed $order_id
     * @param mixed $from
     * @param mixed $to
     */
    public static function status_changed($order_id, $from, $to): void
    {
        if (self::$order_id !== null && (int) $order_id === self::$order_id) {
            self::$moved_to = (string) $to;
        }
    }

    /**
     * @param mixed $result
     * @return mixed
     */
    public static function successful_result($result)
    {
        self::$accepted = true;
        return $result;
    }

    /**
     * @param mixed $context
     * @param mixed $result
     */
    public static function blocks_result($context, $result): void
    {
        if (!is_object($result)) {
            return;
        }
        // WooCommerce before 10.5 has no get_status. Its status is a magic property, which isset and ?? don't see.
        $status = method_exists($result, 'get_status') ? $result->get_status() : $result->status;
        if (in_array($status, ['success', 'pending'], true)) {
            self::$accepted = true;
        }
    }

    public static function report(): void
    {
        $exchange = Oluso_Plugin::exchange();
        if ($exchange === null || self::$order_id === null || $exchange->outcome() !== null) {
            return;
        }
        try {
            $order = function_exists('wc_get_order') ? wc_get_order(self::$order_id) : null;
            if (!is_object($order) || !(self::$declined_earlier || self::declined($order))) {
                return;
            }
            $exchange->setOutcome('card_declined');
            $card = apply_filters('oluso_card_fingerprint', self::fingerprint($order), $order);
            if (is_string($card) && $card !== '') {
                $exchange->setKey('card', $card);
            }
        } catch (Throwable $error) {
            error_log('oluso: could not read the order: ' . get_class($error));
        }
    }

    private static function declined(object $order): bool
    {
        if (self::$moved_to !== null) {
            return self::$moved_to === 'failed';
        }
        return self::$failed_before && !self::$accepted && $order->get_status() === 'failed';
    }

    /** The fingerprint of the saved card on the order, when the gateway's token class has one. */
    private static function fingerprint(object $order): string
    {
        if (!method_exists($order, 'get_payment_tokens') || !class_exists('WC_Payment_Tokens')) {
            return '';
        }
        foreach ($order->get_payment_tokens() as $token) {
            $token = is_object($token) ? $token : WC_Payment_Tokens::get((int) $token);
            if (is_object($token) && method_exists($token, 'get_fingerprint')) {
                $value = $token->get_fingerprint();
                if (is_string($value) && $value !== '') {
                    return $value;
                }
            }
        }
        return '';
    }
}
