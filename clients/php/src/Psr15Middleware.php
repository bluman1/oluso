<?php

declare(strict_types=1);

namespace Oluso;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/** PSR-15 middleware. The app finds the exchange in the request's "oluso" attribute. */
final class Psr15Middleware implements MiddlewareInterface
{
    /** @param \Closure|null $clientIp given the request, returns the client's address; REMOTE_ADDR when null */
    public function __construct(
        private readonly Client $client,
        private readonly ResponseFactoryInterface $responses,
        private readonly StreamFactoryInterface $streams,
        private readonly ?\Closure $clientIp = null,
    ) {
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $decision = $this->client->judge(fn (): array => $this->describe($request), $request);
        if ($decision->answer !== null) {
            $response = $this->responses->createResponse($decision->answer->status)
                ->withBody($this->streams->createStream($decision->answer->body));
            foreach ($decision->answer->headers as [$name, $value]) {
                $response = $response->withAddedHeader($name, $value);
            }
            return $response;
        }
        $exchange = new Exchange($decision);
        try {
            $response = $handler->handle($request->withAttribute('oluso', $exchange));
        } catch (\Throwable $error) {
            $this->record($exchange, 500);
            throw $error;
        }
        $name = $this->client->setting('outcome_header');
        $outcome = $response->getHeaderLine($name);
        if ($outcome !== '') {
            $exchange->headerOutcome($outcome);
            $response = $response->withoutHeader($name);
        }
        $this->record($exchange, $response->getStatusCode());
        return $response;
    }

    /** After the response where each request has its own shutdown, and right away in a long-running worker. */
    private function record(Exchange $exchange, int $status): void
    {
        if (!$exchange->decision->record) {
            return;
        }
        if (!AfterResponse::perRequest()) {
            $this->client->record($exchange, $status);
            return;
        }
        AfterResponse::last(function () use ($exchange, $status): void {
            AfterResponse::finish();
            $this->client->record($exchange, $status);
        });
    }

    private function describe(ServerRequestInterface $request): array
    {
        $headers = [];
        foreach ($request->getHeaders() as $name => $values) {
            foreach ($values as $value) {
                $headers[] = [(string) $name, (string) $value];
            }
        }
        $ip = $this->clientIp === null ? ($request->getServerParams()['REMOTE_ADDR'] ?? '') : ($this->clientIp)($request);
        return [
            'method' => $request->getMethod(),
            'url' => HttpRequest::pathAndQuery($request->getRequestTarget()),
            'host' => $request->getHeaderLine('Host'),
            'client_ip' => (string) $ip,
            'headers' => $headers,
        ] + $this->body($request);
    }

    /** @return array{body: ?string, body_complete: bool} */
    private function body(ServerRequestInterface $request): array
    {
        $stream = $request->getBody();
        $length = $request->getHeaderLine('Content-Length');
        $encoding = $request->getHeaderLine('Transfer-Encoding');
        if (!$stream->isSeekable()) {
            // Reading it would leave the app without a body, so none is sent, and it counts as whole only when it is
            // known to be empty. A header that says there is a body wins over the stream's own size. An HTTP/2 body
            // needs no Content-Length, so a missing one proves nothing, except on a method that carries no body.
            $noBodyHeader = $encoding === '' && ($length === '' || (ctype_digit($length) && (int) $length === 0));
            $empty = $noBodyHeader && ($stream->getSize() === 0 || $length !== ''
                || in_array(strtoupper($request->getMethod()), ['GET', 'HEAD', 'OPTIONS'], true));
            return ['body' => null, 'body_complete' => $empty];
        }
        $maxBody = $this->client->setting('max_body');
        $limit = $maxBody + 1;
        $body = '';
        $stream->rewind();
        while (strlen($body) < $limit && !$stream->eof()) {
            $part = $stream->read($limit - strlen($body));
            if ($part === '') {
                break;
            }
            $body .= $part;
        }
        $stream->rewind();
        $fields = $request->getParsedBody();
        $names = $request->getUploadedFiles();
        array_walk_recursive($names, static function (mixed &$file): void {
            $file = is_object($file) ? (string) $file->getClientFilename() : '';
        });
        return HttpRequest::body($body, $request->getHeaderLine('Content-Type'), $length, $encoding,
            is_array($fields) ? $fields : [], $names, $maxBody);
    }
}
