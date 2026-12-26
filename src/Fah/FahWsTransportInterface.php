<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Hardware\Fah;

use Closure;
use React\Promise\PromiseInterface;
use Throwable;

/**
 * Abstract WebSocket transport for fah-client-bastet loopback sessions.
 * Enables deterministic offline testing while preserving strict loopback URI validation.
 */
interface FahWsTransportInterface
{
    /**
     * Open a WebSocket text session to a validated, normalized loopback ws:// URI.
     *
     * @param callable(string): void $onMessage Invoked for each complete incoming UTF-8 text message.
     * @param callable(?Throwable): void $onClose Invoked once when the session closes or fails.
     * @return PromiseInterface<array{send: Closure(string): void, close: Closure(): void}>
     */
    public function connect(
        string $normalizedUri,
        float $timeoutSeconds,
        callable $onMessage,
        callable $onClose,
    ): PromiseInterface;
}
