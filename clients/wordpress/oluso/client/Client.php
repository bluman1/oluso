<?php

declare(strict_types=1);

namespace Oluso;

use InvalidArgumentException;
use RuntimeException;
use Throwable;

/** Asks the sidecar about requests, and tells it how they went. Neither call throws. */
final class Client
{
    private const DEFAULTS = [
        'base_url' => 'http://127.0.0.1:9180', // where the sidecar listens
        'token' => null,                       // the API token; the OLUSO_API_TOKEN environment variable when null
        'timeout_ms' => 300,                   // the most a check or a record can take
        'fail_open' => true,                   // let the request through when a check fails; false answers 503
        'max_body' => 1000000,                 // bytes of body sent to the sidecar
        'outcome_header' => 'X-Oluso-Outcome', // response header that names the outcome
        // Hooks. Each is called with the request before the check, and can return null.
        'action' => null,                      // the policy action, when the URL doesn't identify it, or a list of
                                               // two: that action, and the one to use when the policy lacks it
        'not_actions' => null,                 // actions that a route mustn't give this sender, as a list
        'target' => null,                      // the account a sign-in or reset is for
        'keys' => null,                        // the policy's keys the request carries, as an array
        'account' => null,                     // what the signed-in account has proven, as an array
        'edge' => null,                        // country, asn, and scheme, when the app's own edge knows them
        'logger' => null,                      // called with a message for each failure; error_log when null
    ];

    /** For an answer to a challenge, which the sidecar may ask a challenge provider about. */
    private const CHALLENGE_TIMEOUT_MS = 15000;

    private array $settings;

    public function __construct(array $settings = [])
    {
        $unknown = array_diff_key($settings, self::DEFAULTS);
        if ($unknown !== []) {
            throw new InvalidArgumentException('Unknown Oluso setting: ' . implode(', ', array_keys($unknown)));
        }
        $all = array_merge(self::DEFAULTS, $settings);
        if (!is_string($all['base_url']) || preg_match('~\Ahttps?://[^/\s]+[^\s]*\z~i', $all['base_url']) !== 1) {
            throw new InvalidArgumentException('Oluso base_url must be an http or https URL');
        }
        $all['base_url'] = rtrim($all['base_url'], '/');
        if ($all['token'] === null) {
            $all['token'] = (string) getenv('OLUSO_API_TOKEN');
        }
        if (!is_string($all['token']) || preg_match('/[\r\n\0]/', $all['token']) === 1) {
            throw new InvalidArgumentException('Oluso token must be one line of text');
        }
        foreach (['timeout_ms', 'max_body'] as $name) {
            if (!is_int($all[$name]) || $all[$name] < 1) {
                throw new InvalidArgumentException("Oluso $name must be a whole number above 0");
            }
        }
        if (!is_bool($all['fail_open'])) {
            throw new InvalidArgumentException('Oluso fail_open must be true or false');
        }
        if (!is_string($all['outcome_header']) || preg_match('/\A[A-Za-z0-9-]+\z/', $all['outcome_header']) !== 1) {
            throw new InvalidArgumentException('Oluso outcome_header must be a header name');
        }
        foreach (['action', 'target', 'keys', 'account', 'edge', 'logger'] as $name) {
            if ($all[$name] !== null && !is_callable($all[$name])) {
                throw new InvalidArgumentException("Oluso $name must be callable");
            }
        }
        if (!function_exists('curl_init')) {
            throw new RuntimeException('Oluso needs the curl extension');
        }
        $this->settings = $all;
    }

    public function setting(string $name): mixed
    {
        return $this->settings[$name];
    }

    /**
     * The decision on a request. When the check fails, the decision lets the request through, or stops it with a
     * 503 when fail_open is false.
     *
     * @param callable $describe returns the request's method, url, host, client_ip, headers, body, and body_complete
     * @param mixed    $native   the framework's request, passed to the hooks
     */
    public function judge(callable $describe, mixed $native): Decision
    {
        try {
            $request = $describe();
            [$status, $text] = $this->post('/.oluso/api/check', $this->payload($request, $native),
                $this->checkTimeout($request));
            if ($status !== 200) {
                throw new Failure("the sidecar answered $status");
            }
            $decision = Decision::from(json_decode($text, true));
            if ($decision === null) {
                throw new Failure('the sidecar\'s answer is not a decision');
            }
            return $decision;
        } catch (Throwable $error) {
            $this->log('check failed', $error);
            return Decision::failure($this->settings['fail_open']);
        }
    }

    /** Reports how the app answered. Does nothing when the decision asks for no record. */
    public function record(Exchange $exchange, int $status): void
    {
        if (!$exchange->decision->record) {
            return;
        }
        $payload = ['reference' => $exchange->decision->reference, 'status' => $status];
        $outcome = $exchange->outcome();
        if ($outcome !== null && $outcome !== '') {
            $otherwise = $exchange->otherwise();
            $payload['outcome'] = $otherwise ?? $outcome;
            if ($otherwise !== null) {
                $payload['prefer_outcome'] = $outcome;
            }
        }
        if ($exchange->keys() !== []) {
            $payload['keys'] = (object) $exchange->keys();
        }
        try {
            [$code] = $this->post('/.oluso/api/record', $payload, $this->settings['timeout_ms']);
            if ($code === 404) {
                throw new Failure('the sidecar does not know the reference');
            }
            if ($code < 200 || $code > 299) {
                throw new Failure("the sidecar answered $code");
            }
        } catch (Throwable $error) {
            $this->log('record failed', $error);
        }
    }

    /** The timeout setting, or at least CHALLENGE_TIMEOUT_MS for a POST to the challenge path. */
    private function checkTimeout(array $request): int
    {
        $path = explode('?', (string) ($request['url'] ?? ''), 2)[0];
        return ($request['method'] ?? '') === 'POST' && $path === '/.oluso/challenge'
            ? max($this->settings['timeout_ms'], self::CHALLENGE_TIMEOUT_MS) : $this->settings['timeout_ms'];
    }

    private function payload(array $request, mixed $native): array
    {
        $body = (string) ($request['body'] ?? '');
        $complete = ($request['body_complete'] ?? true) !== false;
        unset($request['body'], $request['body_complete']);
        if (strlen($body) > $this->settings['max_body']) {
            $body = substr($body, 0, $this->settings['max_body']);
            $complete = false;
        }
        if ($body !== '' || !$complete) {
            if (preg_match('//u', $body) === 1) {
                $request['body'] = $body;
            } else {
                $request['body_base64'] = base64_encode($body);
            }
            if (!$complete) {
                $request['body_complete'] = false; // the sidecar takes a body as whole without this
            }
        }
        $action = $this->hook('action', $native);
        [$prefer, $action] = is_array($action) ? [$action[0] ?? null, $action[1] ?? null] : [null, $action];
        $names = ['action' => $action, 'prefer_action' => $prefer, 'target' => $this->hook('target', $native)];
        foreach ($names as $name => $value) {
            if (is_scalar($value) && (string) $value !== '') {
                $request[$name] = (string) $value;
            }
        }
        $barred = $this->hook('not_actions', $native);
        if (is_array($barred) && $barred !== []) {
            $request['not_actions'] = array_map('strval', array_values($barred));
        }
        $keys = $this->hook('keys', $native);
        if (is_array($keys)) {
            $keys = array_map('strval', array_filter($keys, 'is_scalar'));
            if ($keys !== []) {
                $request['keys'] = (object) $keys;
            }
        }
        $account = $this->hook('account', $native);
        if (is_array($account)) {
            $request['account'] = (object) $account;
        }
        $edge = $this->hook('edge', $native);
        if (is_array($edge)) {
            $country = $edge['country'] ?? null;
            if (is_string($country) && $country !== '') {
                $request['country'] = $country;
            }
            $asn = $edge['asn'] ?? null;
            if (is_int($asn) || (is_string($asn) && ctype_digit($asn))) {
                $request['asn'] = (int) $asn;
            }
            $scheme = $edge['scheme'] ?? null;
            if (is_string($scheme) && in_array(strtolower($scheme), ['http', 'https'], true)) {
                $request['scheme'] = strtolower($scheme);
            }
        }
        return $request;
    }

    private function hook(string $name, mixed $native): mixed
    {
        $hook = $this->settings[$name];
        return $hook === null ? null : $hook($native);
    }

    /** @return array{0: int, 1: string} the status and body of the sidecar's response */
    private function post(string $path, array $payload, int $timeout): array
    {
        $json = json_encode($payload, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES
            | JSON_UNESCAPED_UNICODE);
        $headers = ['Content-Type: application/json', 'Expect:'];
        if ($this->settings['token'] !== '') {
            $headers[] = 'Authorization: Bearer ' . $this->settings['token'];
        }
        $curl = curl_init($this->settings['base_url'] . $path);
        curl_setopt_array($curl, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $json,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROXY => '', // requests can carry passwords, so never through a proxy from the environment
            CURLOPT_NOSIGNAL => true, // timeouts under a second need this
            CURLOPT_CONNECTTIMEOUT_MS => $this->settings['timeout_ms'],
            CURLOPT_TIMEOUT_MS => $timeout,
        ]);
        $text = curl_exec($curl);
        if (!is_string($text)) {
            throw new Failure((string) curl_strerror(curl_errno($curl)));
        }
        return [(int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE), $text];
    }

    /** Logs a failure without the request's contents: another class's message could quote them. */
    private function log(string $what, Throwable $error): void
    {
        $message = "oluso: $what: " . ($error instanceof Failure ? $error->getMessage() : get_class($error));
        $logger = $this->settings['logger'];
        if ($logger === null) {
            error_log($message);
            return;
        }
        try {
            $logger($message);
        } catch (Throwable) {
            error_log($message);
        }
    }
}
