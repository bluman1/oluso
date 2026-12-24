<?php
// The few PSR interfaces the middleware names, cut down to the methods it calls, and small classes that implement
// them. They stand in for the psr/* packages, which these tests don't install.

declare(strict_types=1);

namespace Psr\Http\Message {
    interface StreamInterface
    {
    }
    interface MessageInterface
    {
    }
    interface ServerRequestInterface extends MessageInterface
    {
    }
    interface ResponseInterface extends MessageInterface
    {
    }
    interface ResponseFactoryInterface
    {
        public function createResponse(int $code = 200, string $reasonPhrase = ''): ResponseInterface;
    }
    interface StreamFactoryInterface
    {
        public function createStream(string $content = ''): StreamInterface;
    }
}

namespace Psr\Http\Server {
    use Psr\Http\Message\ResponseInterface;
    use Psr\Http\Message\ServerRequestInterface;

    interface RequestHandlerInterface
    {
        public function handle(ServerRequestInterface $request): ResponseInterface;
    }
    interface MiddlewareInterface
    {
        public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface;
    }
}

namespace OlusoTest {
    use Psr\Http\Message\ResponseFactoryInterface;
    use Psr\Http\Message\ResponseInterface;
    use Psr\Http\Message\ServerRequestInterface;
    use Psr\Http\Message\StreamFactoryInterface;
    use Psr\Http\Message\StreamInterface;
    use Psr\Http\Server\RequestHandlerInterface;

    final class Stream implements StreamInterface
    {
        private int $at = 0;

        public function __construct(private string $text, private bool $seekable = true, private bool $sized = true)
        {
        }

        public function getSize(): ?int
        {
            return $this->sized ? strlen($this->text) : null;
        }

        public function isSeekable(): bool
        {
            return $this->seekable;
        }

        public function rewind(): void
        {
            $this->at = 0;
        }

        public function eof(): bool
        {
            return $this->at >= strlen($this->text);
        }

        public function read(int $length): string
        {
            $part = substr($this->text, $this->at, min($length, 3)); // short reads, as real streams give
            $this->at += strlen($part);
            return $part;
        }

        public function getContents(): string
        {
            $part = substr($this->text, $this->at);
            $this->at = strlen($this->text);
            return $part;
        }
    }

    abstract class Message
    {
        /** @var array<string, string[]> */
        public array $headers = [];
        public StreamInterface $body;

        public function getHeaders(): array
        {
            return $this->headers;
        }

        public function getHeaderLine(string $name): string
        {
            foreach ($this->headers as $key => $values) {
                if (strcasecmp((string) $key, $name) === 0) {
                    return implode(', ', $values);
                }
            }
            return '';
        }

        public function withAddedHeader(string $name, string $value): static
        {
            $copy = clone $this;
            $copy->headers[$name][] = $value;
            return $copy;
        }

        public function withoutHeader(string $name): static
        {
            $copy = clone $this;
            foreach (array_keys($copy->headers) as $key) {
                if (strcasecmp((string) $key, $name) === 0) {
                    unset($copy->headers[$key]);
                }
            }
            return $copy;
        }

        public function getBody(): StreamInterface
        {
            return $this->body;
        }

        public function withBody(StreamInterface $body): static
        {
            $copy = clone $this;
            $copy->body = $body;
            return $copy;
        }
    }

    final class ServerRequest extends Message implements ServerRequestInterface
    {
        public array $attributes = [];
        public mixed $parsed = null;
        public string $method = 'POST';

        public function getMethod(): string
        {
            return $this->method;
        }

        public function getRequestTarget(): string
        {
            return '/pay?mode=' . ($this->attributes['mode'] ?? '');
        }

        public function getServerParams(): array
        {
            return ['REMOTE_ADDR' => '203.0.113.7'];
        }

        public function getParsedBody(): mixed
        {
            return $this->parsed;
        }

        public function getUploadedFiles(): array
        {
            return [];
        }

        public function getAttribute(string $name, mixed $default = null): mixed
        {
            return $this->attributes[$name] ?? $default;
        }

        public function withAttribute(string $name, mixed $value): static
        {
            $copy = clone $this;
            $copy->attributes[$name] = $value;
            return $copy;
        }
    }

    final class Response extends Message implements ResponseInterface
    {
        public function __construct(public int $status)
        {
            $this->body = new Stream('');
        }

        public function getStatusCode(): int
        {
            return $this->status;
        }
    }

    final class Factory implements ResponseFactoryInterface, StreamFactoryInterface
    {
        public function createResponse(int $code = 200, string $reasonPhrase = ''): ResponseInterface
        {
            return new Response($code);
        }

        public function createStream(string $content = ''): StreamInterface
        {
            return new Stream($content);
        }
    }

    final class Handler implements RequestHandlerInterface
    {
        public function __construct(private \Closure $run)
        {
        }

        public function handle(ServerRequestInterface $request): ResponseInterface
        {
            return ($this->run)($request);
        }
    }
}
