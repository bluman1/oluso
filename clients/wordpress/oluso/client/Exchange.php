<?php

declare(strict_types=1);

namespace Oluso;

/** One request: the decision on it, and what the app says about how it went. */
final class Exchange
{
    private ?string $outcome = null;
    private ?string $otherwise = null;
    private ?string $headerOutcome = null;
    /** @var array<string, string> */
    private array $keys = [];

    public function __construct(public readonly Decision $decision)
    {
    }

    /**
     * Says how the request went: "failure", "success", "not_found", or an outcome the policy declares. The sidecar
     * ignores one the policy lacks, or counts $otherwise in its place.
     */
    public function setOutcome(string $outcome, ?string $otherwise = null): void
    {
        $this->outcome = $outcome;
        $this->otherwise = $otherwise;
    }

    /** What to count when the policy doesn't declare outcome(), or null. */
    public function otherwise(): ?string
    {
        return $this->otherwise;
    }

    /** Reports a key the app learned while answering, such as the fingerprint of a declined card. */
    public function setKey(string $name, string $value): void
    {
        $this->keys[$name] = $value;
    }

    /** The outcome from the response header. setOutcome wins over it. */
    public function headerOutcome(string $outcome): void
    {
        $this->headerOutcome = strtolower(trim($outcome));
    }

    public function outcome(): ?string
    {
        return $this->outcome ?? $this->headerOutcome;
    }

    /** @return array<string, string> */
    public function keys(): array
    {
        return $this->keys;
    }
}
