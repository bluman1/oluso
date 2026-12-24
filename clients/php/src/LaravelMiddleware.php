<?php

declare(strict_types=1);

namespace Oluso;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Laravel middleware. The app finds the exchange in $request->attributes->get('oluso'). It keeps nothing about a
 * request in itself, because Laravel makes a new instance to call terminate.
 */
final class LaravelMiddleware
{
    public function __construct(private readonly Client $client)
    {
    }

    public function handle(Request $request, Closure $next): Response
    {
        $decision = $this->client->judge(fn (): array => $this->describe($request), $request);
        if ($decision->answer !== null) {
            $response = new Response($decision->answer->body, $decision->answer->status);
            $seen = [];
            foreach ($decision->answer->headers as [$name, $value]) {
                $response->headers->set($name, $value, !isset($seen[strtolower($name)]));
                $seen[strtolower($name)] = true;
            }
            return $response;
        }
        $exchange = new Exchange($decision);
        $request->attributes->set('oluso', $exchange);
        $response = $next($request);
        $name = $this->client->setting('outcome_header');
        $outcome = $response->headers->get($name);
        if ($outcome !== null) {
            $exchange->headerOutcome($outcome);
            $response->headers->remove($name);
        }
        return $response;
    }

    /** Laravel calls this after the response is sent, under PHP-FPM. */
    public function terminate(Request $request, Response $response): void
    {
        $exchange = $request->attributes->get('oluso');
        if ($exchange instanceof Exchange) {
            $this->client->record($exchange, $response->getStatusCode());
        }
    }

    private function describe(Request $request): array
    {
        $headers = [];
        foreach ($request->headers->all() as $name => $values) {
            foreach ($values as $value) {
                $headers[] = [(string) $name, (string) $value];
            }
        }
        $method = (string) $request->server->get('REQUEST_METHOD', 'GET'); // before any _method override
        $names = $request->files->all();
        array_walk_recursive($names, static function (mixed &$file): void {
            $file = is_object($file) ? (string) $file->getClientOriginalName() : '';
        });
        $body = HttpRequest::body((string) $request->getContent(), (string) $request->headers->get('Content-Type'),
            (string) $request->headers->get('Content-Length'), (string) $request->headers->get('Transfer-Encoding'),
            $request->request->all(), $names, $this->client->setting('max_body'));
        try {
            $host = (string) $request->httpHost();
        } catch (\Throwable) {
            $host = (string) $request->headers->get('Host'); // a malformed host must not skip the check
        }
        return [
            'method' => $method,
            'url' => HttpRequest::pathAndQuery((string) $request->server->get('REQUEST_URI', '/')),
            'host' => $host,
            'client_ip' => (string) $request->ip(),
            'headers' => $headers,
        ] + $body;
    }
}
