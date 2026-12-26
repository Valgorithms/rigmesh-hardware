<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Hardware\Fah;

use React\Promise\PromiseInterface;

interface FahClientInterface
{
    public const string STATUS_SCHEMA = 'rigmesh.fah.status.v1';

    /**
     * Query the sanitized Folding@home client status (rigmesh.fah.status.v1).
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function status(): PromiseInterface;

    /**
     * Pause Folding@home folding (optionally scoped to a specific group).
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function pause(?string $group = null): PromiseInterface;

    /**
     * Resume Folding@home folding (optionally scoped to a specific group).
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function resume(?string $group = null): PromiseInterface;
}
