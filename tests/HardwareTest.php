<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Hardware\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use Valgorithms\Rigmesh\Hardware\Backend\LoopbackWorkerClient;
use Valgorithms\Rigmesh\Hardware\Backend\PhpCpuBackend;
use Valgorithms\Rigmesh\Hardware\HardwareRegistry;
use Valgorithms\Rigmesh\Protocol\Enum\DeviceKind;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;

final class HardwareTest extends TestCase
{
    public function testPhpCpuBackendProducesSanitizedInventoryReport(): void
    {
        $registry = new HardwareRegistry([
            new PhpCpuBackend(OsEnvironment::Wsl2, Provenance::Simulated),
        ]);

        $report = null;
        $registry->inventoryReport(OsEnvironment::Wsl2, Provenance::Simulated)->then(
            static function (array $r) use (&$report): void {
                $report = $r;
            }
        );

        self::assertIsArray($report);
        self::assertSame('wsl2', $report['os_env']);
        self::assertSame('simulated', $report['provenance']);
        self::assertSame(1, $report['device_count']);
        self::assertSame('cpu', $report['devices'][0]['kind']);
    }

    public function testLoopbackWorkerClientAuthenticatesAndReceivesDevicesOverTcp(): void
    {
        $loop = new StreamSelectLoop();
        $codec = new FrameCodec();
        $secret = bin2hex(random_bytes(16));

        $server = new SocketServer('127.0.0.1:0', [], $loop);
        $server->on('connection', static function (ConnectionInterface $conn) use ($codec, $secret): void {
            $buf = '';
            $conn->on('data', static function (string $chunk) use ($conn, &$buf, $codec, $secret): void {
                $buf .= $chunk;
                $frames = $codec->drain($buf);
                if ($frames === []) {
                    return;
                }
                $req = $frames[0];
                if (!hash_equals($secret, (string) ($req->header['token'] ?? ''))) {
                    $conn->end($codec->encode(new Frame(['error' => 'unauthorized'])));

                    return;
                }
                $conn->end($codec->encode(new Frame([
                    'ok' => true,
                    'devices' => [
                        [
                            'id' => 'NPU.0',
                            'kind' => 'npu',
                            'name' => 'Intel(R) AI Boost',
                            'backend' => 'openvino',
                            'vendor' => 'Intel',
                            'provenance' => 'simulated',
                            'os_env' => 'windows',
                        ],
                    ],
                ])));
            });
        });

        $uri = (string) $server->getAddress();
        $goodClient = new LoopbackWorkerClient($uri, $secret, 'openvino', 3.0, $loop);
        $badClient = new LoopbackWorkerClient($uri, 'wrong-token', 'openvino', 3.0, $loop);

        $devices = null;
        $authError = null;

        $goodClient->discover()->then(static function (array $list) use (&$devices): void {
            $devices = $list;
        });

        $badClient->discover()->then(null, static function (\Throwable $e) use (&$authError): void {
            $authError = $e->getMessage();
        });

        $loop->addTimer(0.2, static function () use ($server, $loop): void {
            $server->close();
            $loop->stop();
        });
        $loop->run();

        self::assertIsArray($devices);
        self::assertCount(1, $devices);
        self::assertSame(DeviceKind::Npu, $devices[0]->kind);
        self::assertSame('Intel(R) AI Boost', $devices[0]->name);
        self::assertSame('unauthorized', $authError);
    }
}
