<?php
// Small stand-ins for the Laravel request and the Symfony response, with the members the middleware uses. They
// check the middleware's own logic; they can't show that a Laravel version still has those members.

declare(strict_types=1);

namespace OlusoTest {
    final class Bag
    {
        public function __construct(private array $values = [])
        {
        }

        public function all(): array
        {
            return $this->values;
        }

        public function get(string $name, mixed $default = null): mixed
        {
            $value = $this->values[$name] ?? $default;
            return $value;
        }

        public function set(string $name, mixed $value): void
        {
            $this->values[$name] = $value;
        }
    }

    final class HeaderBag
    {
        /** @var array<string, string[]> */
        private array $values = [];

        public function __construct(array $values = [])
        {
            foreach ($values as $name => $value) {
                $this->set($name, $value);
            }
        }

        public function all(): array
        {
            return $this->values;
        }

        public function get(string $name, ?string $default = null): ?string
        {
            return $this->values[strtolower($name)][0] ?? $default;
        }

        public function set(string $name, string|array|null $values, bool $replace = true): void
        {
            $old = $replace ? [] : ($this->values[strtolower($name)] ?? []);
            $this->values[strtolower($name)] = array_merge($old, array_values((array) $values));
        }

        public function remove(string $name): void
        {
            unset($this->values[strtolower($name)]);
        }
    }

    final class UploadedFile
    {
        public function getClientOriginalName(): string
        {
            return 'cat.png';
        }
    }
}

namespace Illuminate\Http {
    use OlusoTest\Bag;
    use OlusoTest\HeaderBag;

    class Request
    {
        public Bag $attributes;

        public function __construct(public Bag $server, public HeaderBag $headers, public Bag $request,
            public Bag $files, private string $content)
        {
            $this->attributes = new Bag();
        }

        public function ip(): ?string
        {
            return '203.0.113.7';
        }

        public function httpHost(): string
        {
            return 'shop.example.com';
        }

        public function getContent(): string
        {
            return $this->content;
        }
    }
}

namespace Symfony\Component\HttpFoundation {
    use OlusoTest\HeaderBag;

    class Response
    {
        public HeaderBag $headers;

        public function __construct(private ?string $content = '', private int $status = 200, array $headers = [])
        {
            $this->headers = new HeaderBag($headers);
        }

        public function getStatusCode(): int
        {
            return $this->status;
        }

        public function getContent(): string|false
        {
            return (string) $this->content;
        }
    }
}
