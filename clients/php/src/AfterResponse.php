<?php

declare(strict_types=1);

namespace Oluso;

/** Runs work once the response is on its way, where PHP can do that. */
final class AfterResponse
{
    /**
     * Runs the task as the very last thing in the request. A shutdown function registered inside another one goes to
     * the end of the queue, so the app's own shutdown functions run first.
     */
    public static function last(callable $task): void
    {
        register_shutdown_function(static function () use ($task): void {
            register_shutdown_function($task);
        });
    }

    /** Sends the response now, under PHP-FPM and LiteSpeed. Under other servers it goes when the script ends. */
    public static function finish(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close(); // or the client's next request waits for this one
        }
        ignore_user_abort(true);
        if (function_exists('fastcgi_finish_request')) {
            fastcgi_finish_request();
        } elseif (function_exists('litespeed_finish_request')) {
            litespeed_finish_request();
        }
    }

    /** True when each request ends with its own shutdown, as under PHP-FPM, and false in a long-running worker. */
    public static function perRequest(): bool
    {
        return in_array(PHP_SAPI, ['fpm-fcgi', 'cgi-fcgi', 'apache2handler', 'litespeed', 'cli-server'], true);
    }
}
