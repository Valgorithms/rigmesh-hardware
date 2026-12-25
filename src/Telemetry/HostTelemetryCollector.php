<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Hardware\Telemetry;

use Closure;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

/**
 * Cross-OS live host telemetry collector producing sanitized rigmesh.host.telemetry.v1 snapshots.
 *
 * Uses fast in-process Linux sysfs/procfs readers and an optional zero-dependency C11 native
 * probe binary (RIGMESH_TELEMETRY_PROBE_BIN). Never invokes wmic or PowerShell, never relies
 * on pcntl/POSIX signals or non-blocking anonymous pipes, and never leaks paths or hostnames.
 */
final class HostTelemetryCollector
{
    public const string SCHEMA = 'rigmesh.host.telemetry.v1';
    public const string NATIVE_PROBE_SCHEMA = 'rigmesh.telemetry.probe.v1';
    public const string PROBE_BIN_ENV = 'RIGMESH_TELEMETRY_PROBE_BIN';

    private const int MAX_PROBE_STDOUT_BYTES = 65536;
    private const float MIN_THERMAL_CELSIUS = -40.0;
    private const float MAX_THERMAL_CELSIUS = 150.0;

    /** @var (Closure(): ?string)|null */
    private readonly ?Closure $procStatReader;

    /** @var (Closure(): ?string)|null */
    private readonly ?Closure $meminfoReader;

    /** @var (Closure(): list<string>)|null */
    private readonly ?Closure $thermalReader;

    /** @var (Closure(): list<array{capacity: string, status?: ?string}>)|null */
    private readonly ?Closure $batteryReader;

    /** @var (Closure(): ?int)|null */
    private readonly ?Closure $logicalCoresReader;

    /** @var (Closure(): ?int)|null */
    private readonly ?Closure $freeDiskMbReader;

    /** @var (Closure(): ?array<string, mixed>)|null */
    private readonly ?Closure $gpuProbe;

    /** @var (Closure(string): ?string)|null */
    private readonly ?Closure $nativeProbeRunner;

    /** @var (Closure(int): void)|null */
    private readonly ?Closure $sleepMs;

    private readonly bool $hasInjectedOsReaders;

    /**
     * @param ?callable(): ?string $procStatReader
     * @param ?callable(): ?string $meminfoReader
     * @param ?callable(): list<string> $thermalReader
     * @param ?callable(): list<string|array{capacity: string, status?: ?string}> $batteryReader
     * @param ?callable(): ?int $logicalCoresReader
     * @param ?callable(): ?int $freeDiskMbReader
     * @param ?callable(): ?array<string, mixed> $gpuProbe
     * @param ?callable(string): ?string $nativeProbeRunner
     * @param ?callable(int): void $sleepMs
     */
    public function __construct(
        private readonly ?OsEnvironment $osEnv = null,
        private readonly ?Provenance $provenance = null,
        private readonly ?string $nativeProbeBin = null,
        private readonly int $cpuSampleIntervalMs = 50,
        ?callable $procStatReader = null,
        ?callable $meminfoReader = null,
        ?callable $thermalReader = null,
        ?callable $batteryReader = null,
        ?callable $logicalCoresReader = null,
        ?callable $freeDiskMbReader = null,
        ?callable $gpuProbe = null,
        ?callable $nativeProbeRunner = null,
        ?callable $sleepMs = null,
        private readonly ?string $diskPath = null,
    ) {
        $this->hasInjectedOsReaders = $procStatReader !== null
            || $meminfoReader !== null
            || $thermalReader !== null
            || $batteryReader !== null
            || $logicalCoresReader !== null;

        $this->procStatReader = $procStatReader !== null ? $procStatReader(...) : null;
        $this->meminfoReader = $meminfoReader !== null ? $meminfoReader(...) : null;
        $this->thermalReader = $thermalReader !== null ? $thermalReader(...) : null;
        $this->batteryReader = $batteryReader !== null ? $batteryReader(...) : null;
        $this->logicalCoresReader = $logicalCoresReader !== null ? $logicalCoresReader(...) : null;
        $this->freeDiskMbReader = $freeDiskMbReader !== null ? $freeDiskMbReader(...) : null;
        $this->gpuProbe = $gpuProbe !== null ? $gpuProbe(...) : null;
        $this->nativeProbeRunner = $nativeProbeRunner !== null ? $nativeProbeRunner(...) : null;
        $this->sleepMs = $sleepMs !== null ? $sleepMs(...) : null;
    }

    /**
     * Collect a sanitized host telemetry snapshot.
     *
     * @return array{
     *     schema: string,
     *     logical_cores: ?int,
     *     free_cores: ?float,
     *     cpu_utilization_pct: ?float,
     *     free_memory_mb: ?int,
     *     total_memory_mb: ?int,
     *     free_disk_mb: ?int,
     *     thermal_celsius: ?float,
     *     battery_pct: ?int,
     *     battery_charging: ?bool,
     *     gpu_utilization_pct: ?float,
     *     gpu_vram_free_mb: ?int,
     *     gpu_vram_total_mb: ?int,
     *     os_env: string,
     *     provenance: string
     * }
     */
    public function collect(): array
    {
        $native = $this->collectFromNativeProbe();

        $osEnv = $this->osEnv;
        if ($osEnv === null) {
            $nativeOsEnv = isset($native['os_env']) && is_string($native['os_env'])
                ? OsEnvironment::tryFrom($native['os_env'])
                : null;
            $osEnv = $nativeOsEnv ?? self::detectOsEnvironment();
        }

        $logicalCores = $native['logical_cores'] ?? null;
        if ($logicalCores === null && $this->logicalCoresReader !== null) {
            $logicalCores = self::sanitizePositiveInt(($this->logicalCoresReader)());
        } elseif ($logicalCores === null) {
            $logicalCores = self::detectLogicalCores();
        }

        $cpuUtilPct = $native['cpu_utilization_pct'] ?? null;
        if ($cpuUtilPct === null) {
            $cpuUtilPct = $this->sampleCpuUtilization();
        }

        $freeCores = $native['free_cores'] ?? null;
        if ($logicalCores !== null && $cpuUtilPct !== null) {
            $freeCores = round(max(0.0, min((float) $logicalCores, $logicalCores * (1.0 - ($cpuUtilPct / 100.0)))), 2);
            if ($freeCores === -0.0) {
                $freeCores = 0.0;
            }
        }

        $totalMemoryMb = $native['total_memory_mb'] ?? null;
        $freeMemoryMb = $native['free_memory_mb'] ?? null;
        if ($totalMemoryMb === null || $freeMemoryMb === null) {
            $memRaw = $this->meminfoReader !== null
                ? ($this->meminfoReader)()
                : self::readFileIfReadable('/proc/meminfo');
            if (is_string($memRaw)) {
                $parsedMem = self::parseMeminfo($memRaw);
                $totalMemoryMb ??= $parsedMem['total_memory_mb'];
                $freeMemoryMb ??= $parsedMem['free_memory_mb'];
            }
        }

        $freeDiskMb = $this->freeDiskMbReader !== null
            ? self::sanitizeNonNegativeInt(($this->freeDiskMbReader)())
            : $this->readFreeDiskMb();

        $thermalCelsius = $native['thermal_celsius'] ?? null;
        if ($thermalCelsius === null) {
            $thermalCelsius = $this->readThermalCelsius();
        }

        $batteryPct = $native['battery_pct'] ?? null;
        $batteryCharging = $native['battery_charging'] ?? null;
        if ($batteryPct === null) {
            $battery = $this->readBattery();
            $batteryPct = $battery['battery_pct'];
            $batteryCharging ??= $battery['battery_charging'];
        }

        $gpuUtilPct = $native['gpu_utilization_pct'] ?? null;
        $gpuVramFreeMb = $native['gpu_vram_free_mb'] ?? null;
        $gpuVramTotalMb = $native['gpu_vram_total_mb'] ?? null;
        if ($this->gpuProbe !== null) {
            $gpu = $this->invokeGpuProbe();
            if ($gpu !== null) {
                $gpuUtilPct = $gpu['gpu_utilization_pct'] ?? $gpuUtilPct;
                $gpuVramFreeMb = $gpu['gpu_vram_free_mb'] ?? $gpuVramFreeMb;
                $gpuVramTotalMb = $gpu['gpu_vram_total_mb'] ?? $gpuVramTotalMb;
            }
        }

        $hasMeasurement = $cpuUtilPct !== null
            || $freeMemoryMb !== null
            || $totalMemoryMb !== null
            || $freeDiskMb !== null
            || $thermalCelsius !== null
            || $batteryPct !== null
            || $gpuUtilPct !== null
            || $gpuVramFreeMb !== null
            || $gpuVramTotalMb !== null;

        if ($this->provenance !== null) {
            $provenance = $this->provenance;
        } elseif ($hasMeasurement) {
            $nativeProvenance = isset($native['provenance']) && is_string($native['provenance'])
                ? Provenance::tryFrom($native['provenance'])
                : null;
            $provenance = $nativeProvenance === Provenance::Simulated
                ? Provenance::Simulated
                : Provenance::Measured;
        } else {
            $provenance = Provenance::Untested;
        }

        $snapshot = [
            'schema' => self::SCHEMA,
            'logical_cores' => $logicalCores,
            'free_cores' => $freeCores,
            'cpu_utilization_pct' => $cpuUtilPct,
            'free_memory_mb' => $freeMemoryMb,
            'total_memory_mb' => $totalMemoryMb,
            'free_disk_mb' => $freeDiskMb,
            'thermal_celsius' => $thermalCelsius,
            'battery_pct' => $batteryPct,
            'battery_charging' => $batteryCharging,
            'gpu_utilization_pct' => $gpuUtilPct,
            'gpu_vram_free_mb' => $gpuVramFreeMb,
            'gpu_vram_total_mb' => $gpuVramTotalMb,
            'os_env' => $osEnv->value,
            'provenance' => $provenance->value,
        ];

        /** @var array{schema: string, logical_cores: ?int, free_cores: ?float, cpu_utilization_pct: ?float, free_memory_mb: ?int, total_memory_mb: ?int, free_disk_mb: ?int, thermal_celsius: ?float, battery_pct: ?int, battery_charging: ?bool, gpu_utilization_pct: ?float, gpu_vram_free_mb: ?int, gpu_vram_total_mb: ?int, os_env: string, provenance: string} */
        return PrivacySanitizer::sanitizeArray($snapshot);
    }

    /**
     * Parse the aggregate "cpu ..." line from Linux /proc/stat (CRLF-safe).
     *
     * Note: guest and guest_nice are already included in user and nice by the Linux kernel,
     * so total = user + nice + system + idle + iowait + irq + softirq + steal.
     *
     * @return ?array{
     *     user: int,
     *     nice: int,
     *     system: int,
     *     idle: int,
     *     iowait: int,
     *     irq: int,
     *     softirq: int,
     *     steal: int,
     *     guest: int,
     *     guest_nice: int,
     *     idle_total: int,
     *     total: int
     * }
     */
    public static function parseProcStatCpuLine(string $line): ?array
    {
        $pattern = '/^cpu\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)(?:\s+(\d+))?(?:\s+(\d+))?(?:\s+(\d+))?(?:\s+(\d+))?(?:\s+(\d+))?(?:\s+(\d+))?[ \t]*\r?$/m';
        if (preg_match($pattern, $line, $m) !== 1) {
            return null;
        }

        $user = (int) $m[1];
        $nice = (int) $m[2];
        $system = (int) $m[3];
        $idle = (int) $m[4];
        $iowait = isset($m[5]) && $m[5] !== '' ? (int) $m[5] : 0;
        $irq = isset($m[6]) && $m[6] !== '' ? (int) $m[6] : 0;
        $softirq = isset($m[7]) && $m[7] !== '' ? (int) $m[7] : 0;
        $steal = isset($m[8]) && $m[8] !== '' ? (int) $m[8] : 0;
        $guest = isset($m[9]) && $m[9] !== '' ? (int) $m[9] : 0;
        $guestNice = isset($m[10]) && $m[10] !== '' ? (int) $m[10] : 0;

        $idleTotal = $idle + $iowait;
        $total = $user + $nice + $system + $idleTotal + $irq + $softirq + $steal;

        return [
            'user' => $user,
            'nice' => $nice,
            'system' => $system,
            'idle' => $idle,
            'iowait' => $iowait,
            'irq' => $irq,
            'softirq' => $softirq,
            'steal' => $steal,
            'guest' => $guest,
            'guest_nice' => $guestNice,
            'idle_total' => $idleTotal,
            'total' => $total,
        ];
    }

    /**
     * Compute aggregate CPU utilization percentage in [0.0, 100.0] from two /proc/stat samples.
     * Returns null when delta <= 0 or inputs are invalid.
     *
     * @param array<string, mixed> $sampleA
     * @param array<string, mixed> $sampleB
     */
    public static function computeCpuUtilization(array $sampleA, array $sampleB): ?float
    {
        $a = self::extractCpuTotals($sampleA);
        $b = self::extractCpuTotals($sampleB);
        if ($a === null || $b === null) {
            return null;
        }

        $totalDelta = $b['total'] - $a['total'];
        $idleDelta = $b['idle_total'] - $a['idle_total'];
        if ($totalDelta <= 0.0 || !is_finite($totalDelta) || !is_finite($idleDelta)) {
            return null;
        }

        $util = (1.0 - ($idleDelta / $totalDelta)) * 100.0;
        if (!is_finite($util)) {
            return null;
        }

        return self::clampPercentage($util);
    }

    /**
     * Parse Linux /proc/meminfo (CRLF-safe), preferring MemAvailable with MemFree fallback.
     *
     * @return array{total_memory_mb: ?int, free_memory_mb: ?int}
     */
    public static function parseMeminfo(string $raw): array
    {
        $totalKb = null;
        $availableKb = null;
        $freeKb = null;

        if (preg_match('/^MemTotal:\s+(\d+)\s+kB[ \t]*\r?$/mi', $raw, $m) === 1) {
            $totalKb = (int) $m[1];
        }
        if (preg_match('/^MemAvailable:\s+(\d+)\s+kB[ \t]*\r?$/mi', $raw, $m) === 1) {
            $availableKb = (int) $m[1];
        }
        if (preg_match('/^MemFree:\s+(\d+)\s+kB[ \t]*\r?$/mi', $raw, $m) === 1) {
            $freeKb = (int) $m[1];
        }

        $chosenFreeKb = $availableKb ?? $freeKb;

        return [
            'total_memory_mb' => $totalKb !== null && $totalKb >= 0 ? intdiv($totalKb, 1024) : null,
            'free_memory_mb' => $chosenFreeKb !== null && $chosenFreeKb >= 0 ? intdiv($chosenFreeKb, 1024) : null,
        ];
    }

    /**
     * Convert a /sys/class/thermal/thermal_zone*\/temp millidegree string to Celsius.
     * Rejects non-integer strings and readings outside [-40.0, 150.0].
     */
    public static function parseThermalMillidegrees(string $raw): ?float
    {
        $trimmed = trim($raw);
        if ($trimmed === '' || preg_match('/^-?\d+$/', $trimmed) !== 1) {
            return null;
        }

        $celsius = ((float) $trimmed) / 1000.0;
        if (!is_finite($celsius) || $celsius < self::MIN_THERMAL_CELSIUS || $celsius > self::MAX_THERMAL_CELSIUS) {
            return null;
        }

        $rounded = round($celsius, 3);

        return $rounded === -0.0 ? 0.0 : $rounded;
    }

    /**
     * Parse a /sys/class/power_supply/*\/capacity string and clamp to [0, 100].
     */
    public static function parseBatteryCapacity(string $raw): ?int
    {
        $trimmed = trim($raw);
        if ($trimmed === '' || preg_match('/^-?\d+$/', $trimmed) !== 1) {
            return null;
        }

        $value = (int) $trimmed;

        return max(0, min(100, $value));
    }

    /**
     * Parse and strictly whitelist JSON emitted by the native C11 telemetry_probe binary.
     * Never preserves filesystem paths, hostnames, usernames, or unexpected keys.
     *
     * @return ?array{
     *     schema: string,
     *     logical_cores: ?int,
     *     free_cores: ?float,
     *     cpu_utilization_pct: ?float,
     *     free_memory_mb: ?int,
     *     total_memory_mb: ?int,
     *     thermal_celsius: ?float,
     *     battery_pct: ?int,
     *     battery_charging: ?bool,
     *     gpu_utilization_pct: ?float,
     *     gpu_vram_free_mb: ?int,
     *     gpu_vram_total_mb: ?int,
     *     os_env: string,
     *     provenance: string
     * }
     */
    public static function parseNativeProbeJson(string $json): ?array
    {
        $trimmed = trim($json);
        if ($trimmed === '') {
            return null;
        }

        $decoded = json_decode($trimmed, true);
        if (!is_array($decoded) || ($decoded['schema'] ?? null) !== self::NATIVE_PROBE_SCHEMA) {
            return null;
        }

        $logicalCores = self::sanitizePositiveInt($decoded['logical_cores'] ?? null);
        $cpuUtilPct = self::sanitizePercentage($decoded['cpu_utilization_pct'] ?? null);
        $freeCores = self::sanitizeNonNegativeFloat($decoded['free_cores'] ?? null);
        if ($logicalCores !== null && $freeCores !== null && $freeCores > (float) $logicalCores) {
            $freeCores = (float) $logicalCores;
        }
        if ($logicalCores !== null && $cpuUtilPct !== null && $freeCores === null) {
            $freeCores = round(max(0.0, min((float) $logicalCores, $logicalCores * (1.0 - ($cpuUtilPct / 100.0)))), 2);
        }

        $thermal = self::sanitizeThermalCelsius($decoded['thermal_celsius'] ?? null);
        $batteryPct = self::sanitizeClampedInt($decoded['battery_pct'] ?? null, 0, 100);
        $batteryCharging = isset($decoded['battery_charging']) && is_bool($decoded['battery_charging'])
            ? $decoded['battery_charging']
            : null;

        $osEnvRaw = isset($decoded['os_env']) && is_string($decoded['os_env']) ? $decoded['os_env'] : '';
        $osEnv = (OsEnvironment::tryFrom($osEnvRaw) ?? OsEnvironment::Unknown)->value;

        $provRaw = isset($decoded['provenance']) && is_string($decoded['provenance']) ? $decoded['provenance'] : '';
        $provenance = (Provenance::tryFrom($provRaw) ?? Provenance::Untested)->value;

        $sanitized = [
            'schema' => self::NATIVE_PROBE_SCHEMA,
            'logical_cores' => $logicalCores,
            'free_cores' => $freeCores,
            'cpu_utilization_pct' => $cpuUtilPct,
            'free_memory_mb' => self::sanitizeNonNegativeInt($decoded['free_memory_mb'] ?? null),
            'total_memory_mb' => self::sanitizeNonNegativeInt($decoded['total_memory_mb'] ?? null),
            'thermal_celsius' => $thermal,
            'battery_pct' => $batteryPct,
            'battery_charging' => $batteryCharging,
            'gpu_utilization_pct' => self::sanitizePercentage($decoded['gpu_utilization_pct'] ?? null),
            'gpu_vram_free_mb' => self::sanitizeNonNegativeInt($decoded['gpu_vram_free_mb'] ?? null),
            'gpu_vram_total_mb' => self::sanitizeNonNegativeInt($decoded['gpu_vram_total_mb'] ?? null),
            'os_env' => $osEnv,
            'provenance' => $provenance,
        ];

        /** @var array{schema: string, logical_cores: ?int, free_cores: ?float, cpu_utilization_pct: ?float, free_memory_mb: ?int, total_memory_mb: ?int, thermal_celsius: ?float, battery_pct: ?int, battery_charging: ?bool, gpu_utilization_pct: ?float, gpu_vram_free_mb: ?int, gpu_vram_total_mb: ?int, os_env: string, provenance: string} */
        return PrivacySanitizer::sanitizeArray($sanitized);
    }

    /**
     * Detect the current OS environment, honestly distinguishing WSL2 from native Linux.
     */
    public static function detectOsEnvironment(): OsEnvironment
    {
        return match (PHP_OS_FAMILY) {
            'Windows' => OsEnvironment::Windows,
            'Darwin' => OsEnvironment::MacOs,
            'Linux' => self::isWsl2() ? OsEnvironment::Wsl2 : OsEnvironment::LinuxNative,
            default => OsEnvironment::Unknown,
        };
    }

    /**
     * @return ?array<string, mixed>
     */
    private function collectFromNativeProbe(): ?array
    {
        $bin = $this->resolveNativeProbeBin();
        if ($bin === null) {
            return null;
        }

        if ($this->nativeProbeRunner !== null) {
            $json = ($this->nativeProbeRunner)($bin);
        } else {
            $json = self::executeNativeProbeBinary($bin);
        }

        if (!is_string($json)) {
            return null;
        }

        return self::parseNativeProbeJson($json);
    }

    private function resolveNativeProbeBin(): ?string
    {
        if ($this->nativeProbeBin !== null) {
            $trimmed = trim($this->nativeProbeBin);

            return $trimmed !== '' ? $trimmed : null;
        }

        if ($this->hasInjectedOsReaders && $this->nativeProbeRunner === null) {
            return null;
        }

        $envBin = getenv(self::PROBE_BIN_ENV);
        if (!is_string($envBin)) {
            return null;
        }

        $trimmed = trim($envBin);

        return $trimmed !== '' ? $trimmed : null;
    }

    private static function executeNativeProbeBinary(string $bin): ?string
    {
        if (!is_file($bin)) {
            return null;
        }
        if (PHP_OS_FAMILY !== 'Windows' && !is_executable($bin)) {
            return null;
        }

        $nullDevice = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['file', $nullDevice, 'w'],
        ];

        $pipes = [];
        // Inherit parent env (null) so Windows SystemRoot/PATH remain intact, and bypass shell.
        $proc = @proc_open([$bin], $descriptors, $pipes, null, null, ['bypass_shell' => true]);
        if (!is_resource($proc)) {
            return null;
        }

        if (isset($pipes[0]) && is_resource($pipes[0])) {
            fclose($pipes[0]);
        }

        $stdout = '';
        if (isset($pipes[1]) && is_resource($pipes[1])) {
            $data = stream_get_contents($pipes[1], self::MAX_PROBE_STDOUT_BYTES);
            $stdout = is_string($data) ? $data : '';
            fclose($pipes[1]);
        }

        $exitCode = proc_close($proc);
        if ($exitCode !== 0 || $stdout === '') {
            return null;
        }

        return $stdout;
    }

    private function sampleCpuUtilization(): ?float
    {
        $read = $this->procStatReader ?? static fn (): ?string => self::readFileIfReadable('/proc/stat');
        $rawA = $read();
        if (!is_string($rawA)) {
            return null;
        }
        $sampleA = self::parseProcStatCpuLine($rawA);
        if ($sampleA === null) {
            return null;
        }

        if ($this->cpuSampleIntervalMs > 0) {
            if ($this->sleepMs !== null) {
                ($this->sleepMs)($this->cpuSampleIntervalMs);
            } else {
                usleep($this->cpuSampleIntervalMs * 1000);
            }
        }

        $rawB = $read();
        if (!is_string($rawB)) {
            return null;
        }
        $sampleB = self::parseProcStatCpuLine($rawB);
        if ($sampleB === null) {
            return null;
        }

        return self::computeCpuUtilization($sampleA, $sampleB);
    }

    private function readThermalCelsius(): ?float
    {
        $readings = $this->thermalReader !== null
            ? ($this->thermalReader)()
            : self::readLinuxThermalZones();

        $maxCelsius = null;
        foreach ($readings as $raw) {
            if (!is_string($raw)) {
                continue;
            }
            $celsius = self::parseThermalMillidegrees($raw);
            if ($celsius !== null && ($maxCelsius === null || $celsius > $maxCelsius)) {
                $maxCelsius = $celsius;
            }
        }

        return $maxCelsius;
    }

    /**
     * @return array{battery_pct: ?int, battery_charging: ?bool}
     */
    private function readBattery(): array
    {
        $entries = $this->batteryReader !== null
            ? ($this->batteryReader)()
            : self::readLinuxBatteries();

        $sum = 0;
        $count = 0;
        $anyCharging = null;

        foreach ($entries as $entry) {
            $capacityRaw = is_array($entry) ? ($entry['capacity'] ?? null) : $entry;
            if (!is_string($capacityRaw)) {
                continue;
            }
            $pct = self::parseBatteryCapacity($capacityRaw);
            if ($pct === null) {
                continue;
            }
            $sum += $pct;
            $count++;

            if (is_array($entry) && isset($entry['status']) && is_string($entry['status'])) {
                $status = strtolower(trim($entry['status']));
                if ($status === 'charging') {
                    $anyCharging = true;
                } elseif (in_array($status, ['discharging', 'full', 'not charging'], true) && $anyCharging === null) {
                    $anyCharging = false;
                }
            }
        }

        return [
            'battery_pct' => $count > 0 ? (int) round($sum / $count) : null,
            'battery_charging' => $anyCharging,
        ];
    }

    private function readFreeDiskMb(): ?int
    {
        $target = $this->diskPath;
        if ($target === null || $target === '') {
            if (PHP_OS_FAMILY === 'Windows') {
                $drive = getenv('SystemDrive');
                $target = (is_string($drive) && $drive !== '' ? $drive : 'C:') . '\\';
            } else {
                $target = '/';
            }
        }

        $bytes = @disk_free_space($target);
        if (!is_float($bytes) || !is_finite($bytes) || $bytes < 0.0) {
            return null;
        }

        return (int) floor($bytes / (1024.0 * 1024.0));
    }

    /**
     * @return ?array{gpu_utilization_pct: ?float, gpu_vram_free_mb: ?int, gpu_vram_total_mb: ?int}
     */
    private function invokeGpuProbe(): ?array
    {
        if ($this->gpuProbe === null) {
            return null;
        }

        try {
            $raw = ($this->gpuProbe)();
        } catch (Throwable) {
            return null;
        }

        if (!is_array($raw)) {
            return null;
        }

        return [
            'gpu_utilization_pct' => self::sanitizePercentage($raw['gpu_utilization_pct'] ?? null),
            'gpu_vram_free_mb' => self::sanitizeNonNegativeInt($raw['gpu_vram_free_mb'] ?? null),
            'gpu_vram_total_mb' => self::sanitizeNonNegativeInt($raw['gpu_vram_total_mb'] ?? null),
        ];
    }

    private static function isWsl2(): bool
    {
        $procVersion = self::readFileIfReadable('/proc/version');
        if ($procVersion !== null && (stripos($procVersion, 'microsoft') !== false || stripos($procVersion, 'wsl') !== false)) {
            return true;
        }

        foreach (['WSL_DISTRO_NAME', 'WSL_INTEROP'] as $envKey) {
            $val = getenv($envKey);
            if (is_string($val) && $val !== '') {
                return true;
            }
        }

        return false;
    }

    private static function detectLogicalCores(): ?int
    {
        $envCount = getenv('NUMBER_OF_PROCESSORS');
        if (is_string($envCount) && ctype_digit($envCount) && (int) $envCount > 0) {
            return (int) $envCount;
        }

        $cpuInfo = self::readFileIfReadable('/proc/cpuinfo');
        if ($cpuInfo !== null) {
            $count = preg_match_all('/^processor\s*:/m', $cpuInfo);
            if ($count > 0) {
                return $count;
            }
        }

        return null;
    }

    /**
     * @return list<string>
     */
    private static function readLinuxThermalZones(): array
    {
        if (PHP_OS_FAMILY !== 'Linux') {
            return [];
        }

        $files = @glob('/sys/class/thermal/thermal_zone*/temp');
        if (!is_array($files)) {
            return [];
        }

        $out = [];
        foreach ($files as $file) {
            $content = self::readFileIfReadable($file);
            if ($content !== null) {
                $out[] = $content;
            }
        }

        return $out;
    }

    /**
     * @return list<array{capacity: string, status: ?string}>
     */
    private static function readLinuxBatteries(): array
    {
        if (PHP_OS_FAMILY !== 'Linux') {
            return [];
        }

        $dirs = @glob('/sys/class/power_supply/*', GLOB_ONLYDIR);
        if (!is_array($dirs)) {
            return [];
        }

        $out = [];
        foreach ($dirs as $dir) {
            $type = self::readFileIfReadable($dir . '/type');
            if ($type === null || strtolower(trim($type)) !== 'battery') {
                continue;
            }

            $scope = self::readFileIfReadable($dir . '/scope');
            if ($scope !== null && strtolower(trim($scope)) === 'device') {
                continue;
            }

            $capacity = self::readFileIfReadable($dir . '/capacity');
            if ($capacity === null) {
                continue;
            }

            $out[] = [
                'capacity' => $capacity,
                'status' => self::readFileIfReadable($dir . '/status'),
            ];
        }

        return $out;
    }

    private static function readFileIfReadable(string $path): ?string
    {
        if (!is_readable($path)) {
            return null;
        }

        $content = @file_get_contents($path);

        return is_string($content) ? $content : null;
    }

    /**
     * @param array<string, mixed> $sample
     * @return ?array{total: float, idle_total: float}
     */
    private static function extractCpuTotals(array $sample): ?array
    {
        if (isset($sample['total'], $sample['idle_total']) && self::isFiniteNumber($sample['total']) && self::isFiniteNumber($sample['idle_total'])) {
            $total = (float) $sample['total'];
            $idle = (float) $sample['idle_total'];

            return ($total >= 0.0 && $idle >= 0.0) ? ['total' => $total, 'idle_total' => $idle] : null;
        }

        if (isset($sample['total'], $sample['idle']) && self::isFiniteNumber($sample['total']) && self::isFiniteNumber($sample['idle'])) {
            $total = (float) $sample['total'];
            $idle = (float) $sample['idle'];

            return ($total >= 0.0 && $idle >= 0.0) ? ['total' => $total, 'idle_total' => $idle] : null;
        }

        foreach (['user', 'nice', 'system', 'idle'] as $key) {
            if (!isset($sample[$key]) || !self::isFiniteNumber($sample[$key])) {
                return null;
            }
        }

        $iowait = isset($sample['iowait']) && self::isFiniteNumber($sample['iowait']) ? (float) $sample['iowait'] : 0.0;
        $irq = isset($sample['irq']) && self::isFiniteNumber($sample['irq']) ? (float) $sample['irq'] : 0.0;
        $softirq = isset($sample['softirq']) && self::isFiniteNumber($sample['softirq']) ? (float) $sample['softirq'] : 0.0;
        $steal = isset($sample['steal']) && self::isFiniteNumber($sample['steal']) ? (float) $sample['steal'] : 0.0;

        $idle = (float) $sample['idle'] + $iowait;
        $total = (float) $sample['user'] + (float) $sample['nice'] + (float) $sample['system'] + $idle + $irq + $softirq + $steal;

        return ($total >= 0.0 && $idle >= 0.0) ? ['total' => $total, 'idle_total' => $idle] : null;
    }

    private static function isFiniteNumber(mixed $value): bool
    {
        return (is_int($value) || is_float($value)) && is_finite((float) $value);
    }

    private static function clampPercentage(float $value): float
    {
        $clamped = round(max(0.0, min(100.0, $value)), 2);

        return $clamped === -0.0 ? 0.0 : $clamped;
    }

    private static function sanitizePercentage(mixed $value): ?float
    {
        if (!self::isFiniteNumber($value)) {
            return null;
        }

        return self::clampPercentage((float) $value);
    }

    private static function sanitizePositiveInt(mixed $value): ?int
    {
        if (!self::isFiniteNumber($value)) {
            return null;
        }

        $int = (int) $value;

        return $int >= 1 && (float) $int === (float) $value ? $int : null;
    }

    private static function sanitizeNonNegativeInt(mixed $value): ?int
    {
        if (!self::isFiniteNumber($value)) {
            return null;
        }

        $int = (int) $value;

        return $int >= 0 && (float) $int === (float) $value ? $int : null;
    }

    private static function sanitizeClampedInt(mixed $value, int $min, int $max): ?int
    {
        if (!self::isFiniteNumber($value)) {
            return null;
        }

        return max($min, min($max, (int) round((float) $value)));
    }

    private static function sanitizeNonNegativeFloat(mixed $value): ?float
    {
        if (!self::isFiniteNumber($value)) {
            return null;
        }

        $float = (float) $value;
        if ($float < 0.0) {
            return null;
        }

        $rounded = round($float, 2);

        return $rounded === -0.0 ? 0.0 : $rounded;
    }

    private static function sanitizeThermalCelsius(mixed $value): ?float
    {
        if (!self::isFiniteNumber($value)) {
            return null;
        }

        $float = (float) $value;
        if ($float < self::MIN_THERMAL_CELSIUS || $float > self::MAX_THERMAL_CELSIUS) {
            return null;
        }

        $rounded = round($float, 3);

        return $rounded === -0.0 ? 0.0 : $rounded;
    }
}
