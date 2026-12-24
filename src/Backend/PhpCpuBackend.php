<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Hardware\Backend;

use React\Promise\PromiseInterface;
use Valgorithms\Rigmesh\Hardware\BackendInterface;
use Valgorithms\Rigmesh\Protocol\Dto\DeviceInfo;
use Valgorithms\Rigmesh\Protocol\Enum\DeviceKind;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

use function React\Promise\resolve;

/**
 * Zero-dependency local CPU fallback backend available on every OS.
 */
final class PhpCpuBackend implements BackendInterface
{
    public function __construct(
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        private readonly Provenance $provenance = Provenance::Measured,
    ) {
    }

    public function name(): string
    {
        return 'php-cpu';
    }

    public function discover(): PromiseInterface
    {
        $arch = php_uname('m');
        $threads = self::detectLogicalCores();

        return resolve([
            new DeviceInfo(
                id: 'CPU.0',
                kind: DeviceKind::Cpu,
                name: 'Host CPU (' . $arch . ')',
                backend: $this->name(),
                vendor: 'host',
                driverVersion: 'php-' . PHP_VERSION,
                memoryBytes: null,
                provenance: $this->provenance,
                osEnv: $this->osEnv,
                metadata: [
                    'architecture' => $arch,
                    'logical_cores' => $threads,
                ],
            ),
        ]);
    }

    private static function detectLogicalCores(): ?int
    {
        $envCount = getenv('NUMBER_OF_PROCESSORS');
        if (is_string($envCount) && ctype_digit($envCount) && (int) $envCount > 0) {
            return (int) $envCount;
        }
        if (is_readable('/proc/cpuinfo')) {
            $content = (string) file_get_contents('/proc/cpuinfo');
            $count = preg_match_all('/^processor\s*:/m', $content);
            if ($count > 0) {
                return $count;
            }
        }

        return null;
    }
}
