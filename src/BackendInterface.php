<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Hardware;

use React\Promise\PromiseInterface;
use Valgorithms\Rigmesh\Protocol\Dto\DeviceInfo;

interface BackendInterface
{
    public function name(): string;

    /**
     * @return PromiseInterface<list<DeviceInfo>>
     */
    public function discover(): PromiseInterface;
}
