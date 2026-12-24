<?php

declare(strict_types=1);

namespace Oluso;

/** Checks the request PHP is serving, for an app with no framework. */
final class Guard
{
    /**
     * Checks the request, and sends the answer and exits when it should stop. Otherwise returns the exchange, and
     * records the response when the script ends. Call it before any output.
     */
    public static function start(array $settings = []): Exchange
    {
        $client = new Client($settings);
        $exchange = self::check($client, HttpRequest::fromGlobals($client->setting('max_body')));
        AfterResponse::last(static function () use ($client, $exchange): void {
            self::record($client, $exchange);
        });
        return $exchange;
    }

    /** The check alone, for an app that calls record itself. Sends the answer and exits when the request stops. */
    public static function check(Client $client, array $request): Exchange
    {
        $decision = $client->judge(static fn (): array => $request, $request);
        if ($decision->answer !== null) {
            self::send($decision->answer);
            exit;
        }
        $exchange = new Exchange($decision);
        header_register_callback(static function () use ($client, $exchange): void {
            self::takeOutcomeHeader($client, $exchange);
        });
        return $exchange;
    }

    /** Reads the outcome header and removes it, so it doesn't reach the client. */
    public static function takeOutcomeHeader(Client $client, Exchange $exchange): void
    {
        $name = $client->setting('outcome_header');
        foreach (headers_list() as $line) {
            $parts = explode(':', $line, 2);
            if (count($parts) === 2 && strcasecmp(trim($parts[0]), $name) === 0) {
                $exchange->headerOutcome($parts[1]);
                header_remove($name);
            }
        }
    }

    /** Sends the response where the server allows it, then reports it. */
    public static function record(Client $client, Exchange $exchange): void
    {
        if (!headers_sent()) {
            self::takeOutcomeHeader($client, $exchange);
        }
        if (!$exchange->decision->record) {
            return;
        }
        $status = http_response_code();
        AfterResponse::finish();
        $client->record($exchange, is_int($status) ? $status : 200);
    }

    private static function send(Answer $answer): void
    {
        while (ob_get_level() > 0 && @ob_end_clean()) {
            // drop anything the app printed before the check
        }
        if (!headers_sent()) {
            http_response_code($answer->status);
            $seen = ['set-cookie' => true]; // always added: the app's own cookies stay
            foreach ($answer->headers as [$name, $value]) {
                header("$name: $value", !isset($seen[strtolower($name)]), $answer->status);
                $seen[strtolower($name)] = true;
            }
        }
        echo $answer->body;
    }
}
