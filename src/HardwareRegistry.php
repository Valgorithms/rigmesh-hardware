<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Hardware;

use React\Promise\PromiseInterface;
use Valgorithms\Rigmesh\Protocol\Dto\DeviceInfo;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

use function React\Promise\all;

final class HardwareRegistry
{
    /** @var list<BackendInterface> */
    private array $backends = [];

    /**
     * @param list<BackendInterface> $backends
     */
    public function __construct(array $backends = [])
    {
        foreach ($backends as $backend) {
            $this->register($backend);
        }
    }

    public function register(BackendInterface $backend): void
    {
        $this->backends[] = $backend;
    }

    /**
     * @return PromiseInterface<list<DeviceInfo>>
     */
    public function discoverAll(): PromiseInterface
    {
        $promises = array_map(
            static fn (BackendInterface $b): PromiseInterface => $b->discover(),
            $this->backends
        );

        return all($promises)->then(static function (array $batches): array {
            $byKey = [];
            foreach ($batches as $devices) {
                foreach ($devices as $device) {
                    $key = $device->backend . ':' . $device->id;
                    $byKey[$key] = $device;
                }
            }

            return array_values($byKey);
        });
    }

    /**
     * Produce a public-safe sanitized inventory report with explicit provenance and OS environment.
     *
     * @return PromiseInterface<array<string, mixed>>
     */
    public function inventoryReport(OsEnvironment $osEnv, Provenance $provenance = Provenance::Measured): PromiseInterface
    {
        return $this->discoverAll()->then(static function (array $devices) use ($osEnv, $provenance): array {
            $report = [
                'schema' => 'rigmesh.hardware.inventory.v1',
                'os_env' => $osEnv->value,
                'provenance' => $provenance->value,
                'device_count' => count($devices),
                'devices' => array_map(static fn (DeviceInfo $d): array => $d->toArray(), $devices),
            ];

            /** @var array<string, mixed> */
            return PrivacySanitizer::sanitizeArray($report);
        });
    }
}
