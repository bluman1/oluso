<?php

declare(strict_types=1);

namespace Oluso;

/** The sidecar's verdict on a request. */
final class Decision
{
    public function __construct(
        /** Names the decision in logs; null when there is none. */
        public readonly ?string $reference,
        /** allow, challenge, hold, or block. */
        public readonly string $verdict,
        /** False while the policy only watches. */
        public readonly bool $enforced,
        /** Send the answer and don't run the app. */
        public readonly bool $stop,
        /** Report the app's response to the sidecar. */
        public readonly bool $record,
        /** Set only when stop is true. */
        public readonly ?Answer $answer = null,
        /** True when the check itself failed. */
        public readonly bool $failed = false,
    ) {
    }

    /** The decision in a sidecar's response, or null when it isn't one. */
    public static function from(mixed $data): ?self
    {
        if (!is_array($data) || !is_bool($data['stop'] ?? null)) {
            return null;
        }
        $answer = null;
        if ($data['stop']) {
            $answer = Answer::from($data['answer'] ?? null);
            if ($answer === null) {
                return null;
            }
        }
        $reference = $data['reference'] ?? null;
        $verdict = $data['verdict'] ?? null;
        $reference = is_string($reference) && $reference !== '' ? $reference : null;
        return new self(
            $reference,
            is_string($verdict) ? $verdict : 'allow',
            ($data['enforced'] ?? false) === true,
            $data['stop'],
            !$data['stop'] && $reference !== null && ($data['record'] ?? false) === true,
            $answer,
        );
    }

    /** What stands in for a decision when the check fails. */
    public static function failure(bool $failOpen): self
    {
        return new self(null, 'allow', false, !$failOpen, false, $failOpen ? null : Answer::unavailable(), true);
    }
}
