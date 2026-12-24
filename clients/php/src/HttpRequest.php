<?php

declare(strict_types=1);

namespace Oluso;

/** Reads the parts of a request that a check sends. */
final class HttpRequest
{
    /**
     * The request PHP is serving now.
     *
     * @return array{method: string, url: string, host: string, client_ip: string, headers: array, body: ?string, body_complete: bool}
     */
    public static function fromGlobals(int $maxBody): array
    {
        $method = (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');
        $headers = [];
        if (function_exists('getallheaders')) {
            foreach (getallheaders() as $name => $value) {
                $headers[] = [(string) $name, (string) $value];
            }
        } else {
            $headers = self::headersFromServer($_SERVER);
        }
        $raw = (string) file_get_contents('php://input', false, null, 0, $maxBody + 1);
        $names = array_map(static fn (array $file): mixed => $file['name'] ?? '', $_FILES);
        $body = self::body($raw, (string) ($_SERVER['CONTENT_TYPE'] ?? ''), (string) ($_SERVER['CONTENT_LENGTH'] ?? ''),
            (string) ($_SERVER['HTTP_TRANSFER_ENCODING'] ?? ''), $_POST, $names, $maxBody);
        return [
            'method' => $method,
            'url' => self::pathAndQuery((string) ($_SERVER['REQUEST_URI'] ?? '/')),
            'host' => (string) ($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME'] ?? ''),
            'client_ip' => (string) ($_SERVER['REMOTE_ADDR'] ?? ''),
            'headers' => $headers,
        ] + $body;
    }

    /**
     * The body for a check, and whether it is all of it. PHP parses a multipart body itself and doesn't keep the
     * original, so that one is put together again.
     *
     * @param string $raw       up to $maxBody + 1 bytes of the original, or '' when there is none to read
     * @param array  $fields    the fields PHP parsed
     * @param array  $fileNames the names of the files PHP parsed, '' where no file was chosen
     * @return array{body: ?string, body_complete: bool}
     */
    public static function body(string $raw, string $contentType, string $contentLength, string $transferEncoding,
        array $fields, array $fileNames, int $maxBody): array
    {
        $length = ctype_digit($contentLength) ? (int) $contentLength : 0;
        if ($raw !== '') {
            return ['body' => $raw, 'body_complete' => strlen($raw) >= min($length, $maxBody + 1)];
        }
        $body = self::multipart($contentType, $fields, $fileNames);
        if ($body === null) {
            // Nothing was read. That is all of it only when the request said it had no body: PHP drops a form over
            // its own limits, and some setups give a chunked body to nobody.
            $none = ($contentLength === '' || ($length === 0 && ctype_digit($contentLength))) && $transferEncoding === '';
            return ['body' => null, 'body_complete' => $none];
        }
        foreach (self::flatten($fileNames) as [, $name]) {
            if ($name !== '') {
                return ['body' => $body, 'body_complete' => false]; // the file's contents are missing
            }
        }
        return ['body' => $body, 'body_complete' => true];
    }

    private static function isMultipart(string $contentType): bool
    {
        return stripos(ltrim($contentType), 'multipart/form-data') === 0;
    }

    /** The path and query as the client sent them. An absolute request target loses its scheme and host. */
    public static function pathAndQuery(string $target): string
    {
        if (preg_match('~\A[a-z][a-z0-9+.-]*://[^/?#]*(.*)\z~is', $target, $match) === 1) {
            $target = $match[1];
        }
        if ($target === '*' || str_starts_with($target, '/')) {
            return $target;
        }
        return '/' . $target;
    }

    /** @return array<int, array{0: string, 1: string}> */
    public static function headersFromServer(array $server): array
    {
        $headers = [];
        foreach ($server as $key => $value) {
            $key = (string) $key;
            if (str_starts_with($key, 'HTTP_')) {
                $key = substr($key, 5);
            } elseif (($key !== 'CONTENT_TYPE' && $key !== 'CONTENT_LENGTH') || (string) $value === '') {
                continue;
            }
            $headers[] = [ucwords(strtolower(str_replace('_', '-', $key)), '-'), (string) $value];
        }
        return $headers;
    }

    /**
     * A multipart body put together again from the fields and file names PHP parsed out of it. File contents are
     * left out. Null for any other content type.
     */
    public static function multipart(string $contentType, array $fields, array $fileNames): ?string
    {
        if (!self::isMultipart($contentType)
            || preg_match('/boundary=(?:"([^"]+)"|([^;,\s]+))/i', $contentType, $match) !== 1) {
            return null;
        }
        $boundary = $match[1] !== '' ? $match[1] : $match[2];
        $body = '';
        foreach (self::flatten($fields) as [$name, $value]) {
            $body .= "--$boundary\r\nContent-Disposition: form-data; name=\"" . self::quoted($name) . "\"\r\n\r\n$value\r\n";
        }
        foreach (self::flatten($fileNames) as [$name, $value]) {
            $body .= "--$boundary\r\nContent-Disposition: form-data; name=\"" . self::quoted($name) . '"; filename="'
                . self::quoted($value) . "\"\r\nContent-Type: application/octet-stream\r\n\r\n\r\n";
        }
        return $body === '' ? null : $body . "--$boundary--\r\n";
    }

    /**
     * Nested fields as pairs, named the way a form names them: a[b].
     *
     * @return array<int, array{0: string, 1: string}>
     */
    private static function flatten(array $values, string $prefix = ''): array
    {
        $pairs = [];
        foreach ($values as $key => $value) {
            $name = $prefix === '' ? (string) $key : $prefix . '[' . $key . ']';
            if (is_array($value)) {
                array_push($pairs, ...self::flatten($value, $name));
            } elseif ($value === null || is_scalar($value)) {
                $pairs[] = [$name, (string) $value];
            }
        }
        return $pairs;
    }

    private static function quoted(string $text): string
    {
        return str_replace(['"', "\r", "\n"], ['%22', '%0D', '%0A'], $text);
    }
}
