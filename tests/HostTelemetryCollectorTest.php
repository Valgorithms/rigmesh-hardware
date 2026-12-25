<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Hardware\Tests;

use PHPUnit\Framework\TestCase;
use Valgorithms\Rigmesh\Hardware\Telemetry\HostTelemetryCollector;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

final class HostTelemetryCollectorTest extends TestCase
{
    public function testParseProcStatCpuLineHandlesLfCrlfAndDoesNotDoubleCountGuest(): void
    {
        $lineLf = "cpu  1000 200 300 4000 500 50 100 50 999 888\n";
        $parsedLf = HostTelemetryCollector::parseProcStatCpuLine($lineLf);

        self::assertIsArray($parsedLf);
        self::assertSame(1000, $parsedLf['user']);
        self::assertSame(200, $parsedLf['nice']);
        self::assertSame(300, $parsedLf['system']);
        self::assertSame(4000, $parsedLf['idle']);
        self::assertSame(500, $parsedLf['iowait']);
        self::assertSame(50, $parsedLf['irq']);
        self::assertSame(100, $parsedLf['softirq']);
        self::assertSame(50, $parsedLf['steal']);
        self::assertSame(999, $parsedLf['guest']);
        self::assertSame(888, $parsedLf['guest_nice']);
        self::assertSame(4500, $parsedLf['idle_total']);
        self::assertSame(6200, $parsedLf['total']);

        $lineCrlf = "cpu  100 20 30 850\r\n";
        $parsedCrlf = HostTelemetryCollector::parseProcStatCpuLine($lineCrlf);
        self::assertIsArray($parsedCrlf);
        self::assertSame(850, $parsedCrlf['idle_total']);
        self::assertSame(1000, $parsedCrlf['total']);

        $fullProcStat = "cpu  200 0 100 700 0 0 0 0\r\ncpu0 100 0 50 350 0 0 0 0\r\n";
        $parsedFull = HostTelemetryCollector::parseProcStatCpuLine($fullProcStat);
        self::assertIsArray($parsedFull);
        self::assertSame(1000, $parsedFull['total']);

        self::assertNull(HostTelemetryCollector::parseProcStatCpuLine("cpu0 100 20 30 400\n"));
        self::assertNull(HostTelemetryCollector::parseProcStatCpuLine("cpu 100 20 30 400 invalid\n"));
        self::assertNull(HostTelemetryCollector::parseProcStatCpuLine(""));
    }

    public function testComputeCpuUtilizationDeltaMathClampingAndZeroDeltaRefusal(): void
    {
        $a = HostTelemetryCollector::parseProcStatCpuLine('cpu  100 0 50 850 0 0 0 0');
        $b = HostTelemetryCollector::parseProcStatCpuLine('cpu  120 0 55 925 0 0 0 0');
        self::assertIsArray($a);
        self::assertIsArray($b);
        // totalDelta = 100, idleDelta = 75 => utilization = 25.0%
        self::assertSame(25.0, HostTelemetryCollector::computeCpuUtilization($a, $b));

        // Zero delta must honestly return null.
        self::assertNull(HostTelemetryCollector::computeCpuUtilization($a, $a));

        // Negative delta (counter reset) must honestly return null.
        self::assertNull(HostTelemetryCollector::computeCpuUtilization($b, $a));

        // Idle delta larger than total delta clamps to 0.0.
        self::assertSame(
            0.0,
            HostTelemetryCollector::computeCpuUtilization(
                ['total' => 100, 'idle_total' => 50],
                ['total' => 110, 'idle_total' => 70],
            ),
        );

        // Negative idle delta clamps to 100.0.
        self::assertSame(
            100.0,
            HostTelemetryCollector::computeCpuUtilization(
                ['total' => 100, 'idle_total' => 50],
                ['total' => 110, 'idle_total' => 45],
            ),
        );

        // Invalid sample returns null.
        self::assertNull(HostTelemetryCollector::computeCpuUtilization([], $b));
    }

    public function testParseMeminfoHandlesLfCrlfPrefersMemAvailableAndFallsBackToMemFree(): void
    {
        $lf = "MemTotal:       16777216 kB\nMemFree:         2097152 kB\nMemAvailable:    8388608 kB\n";
        self::assertSame(
            ['total_memory_mb' => 16384, 'free_memory_mb' => 8192],
            HostTelemetryCollector::parseMeminfo($lf),
        );

        $crlfFallback = "MemTotal:       33554432 kB\r\nMemFree:         4194304 kB\r\n";
        self::assertSame(
            ['total_memory_mb' => 32768, 'free_memory_mb' => 4096],
            HostTelemetryCollector::parseMeminfo($crlfFallback),
        );

        // MemAvailable: 0 kB is a valid reading and must NOT fall back to MemFree.
        $zeroAvailable = "MemTotal:        8388608 kB\r\nMemFree:         1048576 kB\r\nMemAvailable:          0 kB\r\n";
        self::assertSame(
            ['total_memory_mb' => 8192, 'free_memory_mb' => 0],
            HostTelemetryCollector::parseMeminfo($zeroAvailable),
        );

        self::assertSame(
            ['total_memory_mb' => null, 'free_memory_mb' => null],
            HostTelemetryCollector::parseMeminfo("SwapTotal: 1024 kB\n"),
        );
    }

    public function testParseThermalMillidegreesRangeChecksAndCrlf(): void
    {
        self::assertSame(42.5, HostTelemetryCollector::parseThermalMillidegrees("42500\r\n"));
        self::assertSame(0.0, HostTelemetryCollector::parseThermalMillidegrees("0\n"));
        self::assertSame(-40.0, HostTelemetryCollector::parseThermalMillidegrees('-40000'));
        self::assertSame(150.0, HostTelemetryCollector::parseThermalMillidegrees('150000'));
        self::assertSame(-12.345, HostTelemetryCollector::parseThermalMillidegrees(" -12345 \r\n"));

        self::assertNull(HostTelemetryCollector::parseThermalMillidegrees('-40001'));
        self::assertNull(HostTelemetryCollector::parseThermalMillidegrees('150001'));
        self::assertNull(HostTelemetryCollector::parseThermalMillidegrees('42.5'));
        self::assertNull(HostTelemetryCollector::parseThermalMillidegrees('N/A'));
        self::assertNull(HostTelemetryCollector::parseThermalMillidegrees(''));
    }

    public function testParseBatteryCapacityClampsAndRejectsInvalidInput(): void
    {
        self::assertSame(87, HostTelemetryCollector::parseBatteryCapacity("87\r\n"));
        self::assertSame(0, HostTelemetryCollector::parseBatteryCapacity('-12'));
        self::assertSame(100, HostTelemetryCollector::parseBatteryCapacity('108'));
        self::assertSame(0, HostTelemetryCollector::parseBatteryCapacity('0'));
        self::assertSame(100, HostTelemetryCollector::parseBatteryCapacity('100'));

        self::assertNull(HostTelemetryCollector::parseBatteryCapacity('85.5'));
        self::assertNull(HostTelemetryCollector::parseBatteryCapacity('unknown'));
        self::assertNull(HostTelemetryCollector::parseBatteryCapacity(''));
    }

    public function testParseNativeProbeJsonSanitizesAndWhitelistsFields(): void
    {
        $raw = (string) json_encode([
            'schema' => HostTelemetryCollector::NATIVE_PROBE_SCHEMA,
            'logical_cores' => 8,
            'cpu_utilization_pct' => 125.5,
            'free_cores' => 99.0,
            'free_memory_mb' => 4096,
            'total_memory_mb' => 16384,
            'thermal_celsius' => 250.0,
            'battery_pct' => 140,
            'battery_charging' => true,
            'gpu_utilization_pct' => -5.0,
            'gpu_vram_free_mb' => 2048,
            'gpu_vram_total_mb' => 8192,
            'os_env' => 'windows',
            'provenance' => 'measured',
            'hostname' => 'secret-box',
            'username' => 'alice',
            'binary_path' => '/home/alice/telemetry_probe',
            'ip' => '192.0.2.10',
        ]);

        $parsed = HostTelemetryCollector::parseNativeProbeJson($raw);
        self::assertIsArray($parsed);
        self::assertSame(HostTelemetryCollector::NATIVE_PROBE_SCHEMA, $parsed['schema']);
        self::assertSame(8, $parsed['logical_cores']);
        self::assertSame(100.0, $parsed['cpu_utilization_pct']);
        self::assertSame(8.0, $parsed['free_cores']);
        self::assertSame(4096, $parsed['free_memory_mb']);
        self::assertSame(16384, $parsed['total_memory_mb']);
        self::assertNull($parsed['thermal_celsius']);
        self::assertSame(100, $parsed['battery_pct']);
        self::assertTrue($parsed['battery_charging']);
        self::assertSame(0.0, $parsed['gpu_utilization_pct']);
        self::assertSame(2048, $parsed['gpu_vram_free_mb']);
        self::assertSame(8192, $parsed['gpu_vram_total_mb']);
        self::assertSame('windows', $parsed['os_env']);
        self::assertSame('measured', $parsed['provenance']);
        self::assertArrayNotHasKey('hostname', $parsed);
        self::assertArrayNotHasKey('username', $parsed);
        self::assertArrayNotHasKey('binary_path', $parsed);
        self::assertArrayNotHasKey('ip', $parsed);

        $unknownMeta = (string) json_encode([
            'schema' => HostTelemetryCollector::NATIVE_PROBE_SCHEMA,
            'os_env' => 'alien-os',
            'provenance' => 'guessed',
            'logical_cores' => 4,
            'cpu_utilization_pct' => 25.0,
        ]);
        $parsedUnknown = HostTelemetryCollector::parseNativeProbeJson($unknownMeta);
        self::assertIsArray($parsedUnknown);
        self::assertSame('unknown', $parsedUnknown['os_env']);
        self::assertSame('untested', $parsedUnknown['provenance']);
        self::assertSame(3.0, $parsedUnknown['free_cores']);

        self::assertNull(HostTelemetryCollector::parseNativeProbeJson('{invalid json'));
        self::assertNull(HostTelemetryCollector::parseNativeProbeJson('{"schema":"wrong.v1"}'));
        self::assertNull(HostTelemetryCollector::parseNativeProbeJson(''));
    }

    public function testCollectWithInjectedProbesComputesSnapshotAndHandlesGpuFailure(): void
    {
        $statSamples = [
            "cpu  1000 0 200 3800 0 0 0 0\r\n",
            "cpu  1025 0 210 3865 0 0 0 0\r\n",
        ];
        $statIndex = 0;

        $collector = new HostTelemetryCollector(
            osEnv: OsEnvironment::LinuxNative,
            cpuSampleIntervalMs: 0,
            procStatReader: static function () use ($statSamples, &$statIndex): string {
                return $statSamples[$statIndex++];
            },
            meminfoReader: static fn (): string => "MemTotal: 16777216 kB\r\nMemAvailable: 12582912 kB\r\n",
            thermalReader: static fn (): array => ["41000\n", "bad\n", "999999\n", "58250\r\n"],
            batteryReader: static fn (): array => [
                ['capacity' => "80\n", 'status' => 'Discharging'],
                ['capacity' => "60\r\n", 'status' => 'Charging'],
            ],
            logicalCoresReader: static fn (): int => 8,
            freeDiskMbReader: static fn (): int => 51200,
            gpuProbe: static fn (): array => [
                'gpu_utilization_pct' => 44.5,
                'gpu_vram_free_mb' => 6144,
                'gpu_vram_total_mb' => 8192,
            ],
        );

        $snapshot = $collector->collect();

        // totalDelta = 100, idleDelta = 65 => cpu_utilization_pct = 35.0, free_cores = 5.2
        self::assertSame(HostTelemetryCollector::SCHEMA, $snapshot['schema']);
        self::assertSame(8, $snapshot['logical_cores']);
        self::assertSame(35.0, $snapshot['cpu_utilization_pct']);
        self::assertSame(5.2, $snapshot['free_cores']);
        self::assertSame(12288, $snapshot['free_memory_mb']);
        self::assertSame(16384, $snapshot['total_memory_mb']);
        self::assertSame(51200, $snapshot['free_disk_mb']);
        self::assertSame(58.25, $snapshot['thermal_celsius']);
        self::assertSame(70, $snapshot['battery_pct']);
        self::assertTrue($snapshot['battery_charging']);
        self::assertSame(44.5, $snapshot['gpu_utilization_pct']);
        self::assertSame(6144, $snapshot['gpu_vram_free_mb']);
        self::assertSame(8192, $snapshot['gpu_vram_total_mb']);
        self::assertSame('linux-native', $snapshot['os_env']);
        self::assertSame('measured', $snapshot['provenance']);

        $untestedCollector = new HostTelemetryCollector(
            osEnv: OsEnvironment::Unknown,
            cpuSampleIntervalMs: 0,
            procStatReader: static fn (): ?string => null,
            meminfoReader: static fn (): ?string => null,
            thermalReader: static fn (): array => [],
            batteryReader: static fn (): array => [],
            logicalCoresReader: static fn (): ?int => null,
            freeDiskMbReader: static fn (): ?int => null,
            gpuProbe: static function (): never {
                throw new \RuntimeException('GPU probe unavailable');
            },
        );
        $untested = $untestedCollector->collect();
        self::assertSame('untested', $untested['provenance']);
        self::assertNull($untested['cpu_utilization_pct']);
        self::assertNull($untested['gpu_utilization_pct']);
    }

    public function testLiveLinuxHostTelemetryCollectionHasNoLeakedPathsOrHostnames(): void
    {
        if (PHP_OS_FAMILY !== 'Linux') {
            self::markTestSkipped('Live Linux procfs/sysfs test requires Linux.');
        }

        $collector = new HostTelemetryCollector(cpuSampleIntervalMs: 25);
        $snapshot = $collector->collect();

        self::assertSame(HostTelemetryCollector::SCHEMA, $snapshot['schema']);
        self::assertContains($snapshot['os_env'], [OsEnvironment::LinuxNative->value, OsEnvironment::Wsl2->value]);
        self::assertSame(Provenance::Measured->value, $snapshot['provenance']);
        self::assertIsInt($snapshot['logical_cores']);
        self::assertGreaterThan(0, $snapshot['logical_cores']);
        self::assertIsFloat($snapshot['cpu_utilization_pct']);
        self::assertGreaterThanOrEqual(0.0, $snapshot['cpu_utilization_pct']);
        self::assertLessThanOrEqual(100.0, $snapshot['cpu_utilization_pct']);
        self::assertIsFloat($snapshot['free_cores']);
        self::assertGreaterThanOrEqual(0.0, $snapshot['free_cores']);
        self::assertLessThanOrEqual((float) $snapshot['logical_cores'], $snapshot['free_cores']);
        self::assertIsInt($snapshot['total_memory_mb']);
        self::assertGreaterThan(0, $snapshot['total_memory_mb']);
        self::assertIsInt($snapshot['free_memory_mb']);
        self::assertGreaterThanOrEqual(0, $snapshot['free_memory_mb']);
        self::assertIsInt($snapshot['free_disk_mb']);
        self::assertGreaterThanOrEqual(0, $snapshot['free_disk_mb']);

        $json = (string) json_encode($snapshot);
        self::assertStringNotContainsString('/home/', $json);
        self::assertStringNotContainsString('/proc/', $json);
        self::assertStringNotContainsString('/sys/', $json);
        $hostname = gethostname();
        if (is_string($hostname) && strlen($hostname) > 2) {
            self::assertStringNotContainsString($hostname, $json);
        }
    }

    public function testInvokesCompiledNativeTelemetryProbeBinary(): void
    {
        $bin = getenv(HostTelemetryCollector::PROBE_BIN_ENV);
        if (!is_string($bin) || trim($bin) === '' || !is_file($bin)) {
            self::markTestSkipped(HostTelemetryCollector::PROBE_BIN_ENV . ' is not set to a compiled telemetry_probe binary.');
        }

        // Direct explicit path execution
        $explicitCollector = new HostTelemetryCollector(nativeProbeBin: $bin);
        $explicitSnapshot = $explicitCollector->collect();

        // Environment variable execution (inheriting parent environment)
        $envCollector = new HostTelemetryCollector();
        $envSnapshot = $envCollector->collect();

        foreach ([$explicitSnapshot, $envSnapshot] as $snapshot) {
            self::assertSame(HostTelemetryCollector::SCHEMA, $snapshot['schema']);
            self::assertSame(Provenance::Measured->value, $snapshot['provenance']);
            self::assertIsInt($snapshot['logical_cores']);
            self::assertGreaterThan(0, $snapshot['logical_cores']);
            self::assertIsFloat($snapshot['cpu_utilization_pct']);
            self::assertGreaterThanOrEqual(0.0, $snapshot['cpu_utilization_pct']);
            self::assertLessThanOrEqual(100.0, $snapshot['cpu_utilization_pct']);
            self::assertIsFloat($snapshot['free_cores']);
            self::assertIsInt($snapshot['total_memory_mb']);
            self::assertGreaterThan(0, $snapshot['total_memory_mb']);
            self::assertIsInt($snapshot['free_memory_mb']);

            $json = (string) json_encode($snapshot);
            self::assertStringNotContainsString($bin, $json);
            self::assertStringNotContainsString('/home/', $json);
            self::assertStringNotContainsString('/tmp/', $json);
            self::assertStringNotContainsString('/proc/', $json);
            self::assertStringNotContainsString('/sys/', $json);
        }
    }

    public function testCollectUsesInjectedNativeProbeRunnerAndRespectsMissingBinary(): void
    {
        $runnerCollector = new HostTelemetryCollector(
            nativeProbeBin: '/nonexistent/virtual/telemetry_probe',
            nativeProbeRunner: static fn (string $path): string => (string) json_encode([
                'schema' => HostTelemetryCollector::NATIVE_PROBE_SCHEMA,
                'os_env' => 'windows',
                'provenance' => 'simulated',
                'logical_cores' => 16,
                'cpu_utilization_pct' => 25.0,
                'free_cores' => 12.0,
                'free_memory_mb' => 8192,
                'total_memory_mb' => 32768,
                'thermal_celsius' => null,
                'battery_pct' => 92,
                'battery_charging' => false,
                'gpu_utilization_pct' => null,
                'gpu_vram_free_mb' => null,
                'gpu_vram_total_mb' => null,
                'secret_token' => 'must-not-leak',
            ]),
            freeDiskMbReader: static fn (): int => 102400,
        );
        $snap = $runnerCollector->collect();
        self::assertSame('windows', $snap['os_env']);
        self::assertSame('simulated', $snap['provenance']);
        self::assertSame(16, $snap['logical_cores']);
        self::assertSame(12.0, $snap['free_cores']);
        self::assertSame(25.0, $snap['cpu_utilization_pct']);
        self::assertSame(92, $snap['battery_pct']);
        self::assertFalse($snap['battery_charging']);
        self::assertSame(102400, $snap['free_disk_mb']);
        self::assertStringNotContainsString('must-not-leak', (string) json_encode($snap));
        self::assertStringNotContainsString('telemetry_probe', (string) json_encode($snap));
    }
}
