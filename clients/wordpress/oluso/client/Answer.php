<?php

declare(strict_types=1);

namespace Oluso;

/** The response to send for a request that stops. */
final class Answer
{
    /** @param array<int, array{0: string, 1: string}> $headers name and value pairs, in order */
    public function __construct(
        public readonly int $status,
        public readonly array $headers,
        public readonly string $body,
    ) {
    }

    /** The answer in a sidecar's response, or null when it isn't one that can be sent. */
    public static function from(mixed $data): ?self
    {
        if (!is_array($data)) {
            return null;
        }
        $status = $data['status'] ?? null;
        $pairs = $data['headers'] ?? null;
        $body = $data['body'] ?? '';
        if (!is_int($status) || $status < 200 || $status > 599 || !is_array($pairs) || !is_string($body)) {
            return null;
        }
        $headers = [];
        foreach ($pairs as $pair) {
            $name = is_array($pair) ? ($pair[0] ?? null) : null;
            $value = is_array($pair) ? ($pair[1] ?? null) : null;
            if (!is_string($name) || !is_string($value)
                || preg_match('/\A[A-Za-z0-9!#$%&\'*+.^_`|~-]+\z/', $name) !== 1
                || preg_match('/[\r\n\0]/', $value) === 1) {
                return null;
            }
            // These belong to the connection to the client, so the server sets them.
            if (!in_array(strtolower($name), ['content-length', 'transfer-encoding', 'connection'], true)) {
                $headers[] = [$name, $value];
            }
        }
        return new self($status, $headers, $body);
    }

    public static function unavailable(): self
    {
        return new self(503, [['Content-Type', 'application/json'], ['Cache-Control', 'no-store']],
            '{"error":"Unavailable"}');
    }
}
