<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Hardware\Tests;

use Closure;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Hardware\Fah\FahBastetClient;
use Valgorithms\Rigmesh\Hardware\Fah\FahWsTransportInterface;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

use function React\Promise\reject;
use function React\Promise\resolve;

final class FahBastetClientTest extends TestCase
{
    private const string WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

    public function testStrictLoopbackValidationAndNormalization(): void
    {
        $default = new FahBastetClient();
        self::assertSame('ws://127.0.0.1:7396/api/websocket', $default->normalizedUri());
        self::assertSame('127.0.0.1:7396', $default->dialTarget());

        $localhost = new FahBastetClient('ws://LOCALHOST:7396/api/websocket');
        self::assertSame('ws://127.0.0.1:7396/api/websocket', $localhost->normalizedUri());
        self::assertSame('127.0.0.1:7396', $localhost->dialTarget());

        $ipv6 = new FahBastetClient('ws://[::1]:17396/api/websocket');
        self::assertSame('ws://[::1]:17396/api/websocket', $ipv6->normalizedUri());
        self::assertSame('[::1]:17396', $ipv6->dialTarget());

        $minPort = new FahBastetClient('ws://127.0.0.1:1/api/websocket');
        self::assertSame('127.0.0.1:1', $minPort->dialTarget());

        $maxPort = new FahBastetClient('ws://127.0.0.1:65535/api/websocket');
        self::assertSame('127.0.0.1:65535', $maxPort->dialTarget());

        $invalidUris = [
            '',
            '   ',
            'http://127.0.0.1:7396/api/websocket',
            'wss://127.0.0.1:7396/api/websocket',
            'tcp://127.0.0.1:7396',
            'ws://192.168.1.50:7396/api/websocket',
            'ws://10.0.0.5:7396/api/websocket',
            'ws://127.0.0.2:7396/api/websocket',
            'ws://0.0.0.0:7396/api/websocket',
            'ws://example.com:7396/api/websocket',
            'ws://[::]:7396/api/websocket',
            'ws://[::2]:7396/api/websocket',
            'ws://user:pass@127.0.0.1:7396/api/websocket',
            'ws://127.0.0.1:7396/api/websocket#frag',
            'ws://127.0.0.1:0/api/websocket',
            'ws://127.0.0.1:65536/api/websocket',
            'ws://127.0.0.1:/api/websocket',
            "ws://127.0.0.1:7396/api/websocket\n",
        ];

        foreach ($invalidUris as $badUri) {
            try {
                new FahBastetClient($badUri);
                self::fail('Expected InvalidArgumentException for URI: ' . $badUri);
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testEncodeClientFrameProducesMaskedFramesAcrossAllLengthTiers(): void
    {
        $mask = "\x12\x34\x56\x78";

        // 7-bit length (<= 125)
        $short = FahBastetClient::encodeClientFrame(0x1, 'hello', true, $mask);
        self::assertSame(0x81, ord($short[0]));
        self::assertSame(0x80 | 5, ord($short[1]));
        self::assertSame($mask, substr($short, 2, 4));
        $decodedShort = self::decodeServerSideFrames($short);
        self::assertCount(1, $decodedShort);
        self::assertTrue($decodedShort[0]['masked']);
        self::assertSame('hello', $decodedShort[0]['payload']);

        // 16-bit length (126: 126..65535)
        $mediumPayload = str_repeat('A', 300);
        $medium = FahBastetClient::encodeClientFrame(0x1, $mediumPayload, true, $mask);
        self::assertSame(0x80 | 126, ord($medium[1]));
        /** @var array{1: int} $u16 */
        $u16 = unpack('n', substr($medium, 2, 2));
        self::assertSame(300, $u16[1]);
        $decodedMedium = self::decodeServerSideFrames($medium);
        self::assertSame($mediumPayload, $decodedMedium[0]['payload']);

        // 64-bit length (127: > 65535)
        $largePayload = str_repeat('B', 70_000);
        $large = FahBastetClient::encodeClientFrame(0x1, $largePayload, true, $mask);
        self::assertSame(0x80 | 127, ord($large[1]));
        /** @var array{1: int} $u64 */
        $u64 = unpack('J', substr($large, 2, 8));
        self::assertSame(70_000, $u64[1]);
        $decodedLarge = self::decodeServerSideFrames($large);
        self::assertSame($largePayload, $decodedLarge[0]['payload']);
    }

    public function testLoopbackTcpWebSocketHandshakePauseResumeStatusAndFraming(): void
    {
        $loop = new StreamSelectLoop();
        $receivedCommands = [];
        $receivedPongs = [];
        $allClientFramesMasked = true;
        $receivedCloseFrame = false;

        $server = new SocketServer('127.0.0.1:0', [], $loop);
        $pausedState = false;

        $server->on('connection', static function (ConnectionInterface $conn) use (
            &$receivedCommands,
            &$receivedPongs,
            &$allClientFramesMasked,
            &$receivedCloseFrame,
            &$pausedState,
        ): void {
            $buf = '';
            $upgraded = false;

            $conn->on('data', static function (string $chunk) use (
                $conn,
                &$buf,
                &$upgraded,
                &$receivedCommands,
                &$receivedPongs,
                &$allClientFramesMasked,
                &$receivedCloseFrame,
                &$pausedState,
            ): void {
                $buf .= $chunk;
                if (!$upgraded) {
                    $pos = strpos($buf, "\r\n\r\n");
                    if ($pos === false) {
                        return;
                    }
                    $headersRaw = substr($buf, 0, $pos);
                    $buf = substr($buf, $pos + 4);
                    $upgraded = true;

                    if (preg_match('/^Sec-WebSocket-Key:\s*([^\r\n]+)/mi', $headersRaw, $m) !== 1) {
                        $conn->end("HTTP/1.1 400 Bad Request\r\n\r\n");

                        return;
                    }
                    $accept = base64_encode(sha1(trim($m[1]) . self::WS_GUID, true));
                    $conn->write(
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        . "Upgrade: websocket\r\n"
                        . "Connection: Upgrade\r\n"
                        . "Sec-WebSocket-Accept: {$accept}\r\n\r\n"
                    );

                    // Send initial Bastet v8 snapshot using 16-bit (126) frame with padding/info
                    $snapshotJson = json_encode([
                        'info' => [
                            'version' => '8.4.9',
                            'user' => 'secret_user_name',
                            'passkey' => 'deadbeefcafebabe1234567890abcdef',
                            'team_token' => 'team-secret-token',
                            'mach_name' => 'workstation-alpha',
                            'home_dir' => 'C:\\Users\\alice\\AppData\\Roaming\\FAHClient',
                            'ip' => '203.0.113.44',
                            'padding' => str_repeat('x', 200),
                        ],
                        'groups' => [
                            '' => ['paused' => $pausedState],
                        ],
                        'units' => [
                            [
                                'id' => 'wu-101',
                                'assignment' => ['project' => 18456],
                                'state' => $pausedState ? 'PAUSE' : 'RUN',
                                'ppd' => 1450000.5,
                                'progress' => 0.425,
                                'eta' => '1h 15m 30s',
                            ],
                        ],
                    ], JSON_THROW_ON_ERROR);

                    // Send Ping first, then fragmented snapshot (FIN=0 + interleaved Ping + FIN=1)
                    $half = intdiv(strlen($snapshotJson), 2);
                    $part1 = substr($snapshotJson, 0, $half);
                    $part2 = substr($snapshotJson, $half);
                    $conn->write(self::encodeServerFrame(0x1, $part1, false));
                    $conn->write(self::encodeServerFrame(0x9, 'ping-check', true));
                    $conn->write(self::encodeServerFrame(0x0, $part2, true));
                }

                foreach (self::decodeServerSideFrames($buf) as $frame) {
                    if (!$frame['masked']) {
                        $allClientFramesMasked = false;
                    }
                    if ($frame['opcode'] === 0xA) {
                        $receivedPongs[] = $frame['payload'];
                    } elseif ($frame['opcode'] === 0x8) {
                        $receivedCloseFrame = true;
                        $conn->end(self::encodeServerFrame(0x8, pack('n', 1000), true));
                    } elseif ($frame['opcode'] === 0x1) {
                        $cmd = json_decode($frame['payload'], true);
                        if (is_array($cmd)) {
                            $receivedCommands[] = $cmd;
                            if (($cmd['cmd'] ?? '') === 'state') {
                                $pausedState = ($cmd['state'] ?? '') === 'pause';
                                $delta = json_encode([
                                    ['groups', '', 'paused', $pausedState],
                                    ['units', 0, 'state', $pausedState ? 'PAUSE' : 'RUN'],
                                ], JSON_THROW_ON_ERROR);
                                $conn->write(self::encodeServerFrame(0x1, $delta, true));
                            }
                        }
                    }
                }
            });
        });

        $listenUri = (string) $server->getAddress();
        $port = (int) parse_url($listenUri, PHP_URL_PORT);

        // Dial via localhost to verify localhost -> 127.0.0.1 normalization with dns => false
        $client = new FahBastetClient(
            uri: "ws://localhost:{$port}/api/websocket",
            timeoutSeconds: 2.0,
            loop: $loop,
            provenance: Provenance::Simulated,
            osEnv: OsEnvironment::Windows,
        );

        $initialStatus = null;
        $pauseResult = null;
        $resumeResult = null;

        $client->status()->then(function (array $status) use (&$initialStatus, $client, &$pauseResult, &$resumeResult, $loop, $server): void {
            $initialStatus = $status;
            $client->pause()->then(function (array $res) use (&$pauseResult, $client, &$resumeResult, $loop, $server): void {
                $pauseResult = $res;
                $client->resume('gpu0')->then(function (array $res2) use (&$resumeResult, $loop, $server): void {
                    $resumeResult = $res2;
                    $server->close();
                    $loop->stop();
                });
            });
        });

        $loop->addTimer(2.0, static function () use ($loop, $server): void {
            $server->close();
            $loop->stop();
        });
        $loop->run();

        self::assertTrue($allClientFramesMasked);
        self::assertTrue($receivedCloseFrame);
        self::assertContains('ping-check', $receivedPongs);

        self::assertIsArray($initialStatus);
        self::assertSame('rigmesh.fah.status.v1', $initialStatus['schema']);
        self::assertTrue($initialStatus['connected']);
        self::assertFalse($initialStatus['paused']);
        self::assertTrue($initialStatus['folding']);
        self::assertSame(1450000.5, $initialStatus['total_ppd']);
        self::assertSame(1, $initialStatus['active_units']);
        self::assertSame(0, $initialStatus['completed_wus']);
        self::assertSame(0, $initialStatus['stalled_units']);
        self::assertSame('simulated', $initialStatus['provenance']);
        self::assertSame('windows', $initialStatus['os_env']);
        self::assertCount(1, $initialStatus['units']);
        self::assertSame(18456, $initialStatus['units'][0]['project']);
        self::assertSame('RUN', $initialStatus['units'][0]['state']);
        self::assertSame(42.5, $initialStatus['units'][0]['progress_pct']);
        self::assertSame(4530, $initialStatus['units'][0]['eta_seconds']);

        // Verify zero sensitive leakage
        $encodedStatus = (string) json_encode($initialStatus);
        self::assertStringNotContainsString('secret_user_name', $encodedStatus);
        self::assertStringNotContainsString('deadbeefcafebabe', $encodedStatus);
        self::assertStringNotContainsString('team-secret-token', $encodedStatus);
        self::assertStringNotContainsString('workstation-alpha', $encodedStatus);
        self::assertStringNotContainsString('alice', $encodedStatus);
        self::assertStringNotContainsString('203.0.113.44', $encodedStatus);

        self::assertIsArray($pauseResult);
        self::assertTrue($pauseResult['ok']);
        self::assertTrue($pauseResult['paused']);
        self::assertFalse($pauseResult['folding']);

        self::assertIsArray($resumeResult);
        self::assertTrue($resumeResult['ok']);
        self::assertFalse($resumeResult['paused']);
        self::assertTrue($resumeResult['folding']);
        self::assertSame('gpu0', $resumeResult['group']);

        self::assertSame([
            ['cmd' => 'state', 'state' => 'pause'],
            ['cmd' => 'state', 'state' => 'fold', 'group' => 'gpu0'],
        ], $receivedCommands);
    }

    public function testSixtyFourBitWebSocketFrameAndOversizedFrameRejection(): void
    {
        $loop = new StreamSelectLoop();
        $server = new SocketServer('127.0.0.1:0', [], $loop);

        $sendOversized = false;

        $server->on('connection', static function (ConnectionInterface $conn) use (&$sendOversized): void {
            $buf = '';
            $upgraded = false;
            $conn->on('data', static function (string $chunk) use ($conn, &$buf, &$upgraded, &$sendOversized): void {
                $buf .= $chunk;
                if (!$upgraded) {
                    $pos = strpos($buf, "\r\n\r\n");
                    if ($pos === false) {
                        return;
                    }
                    $headersRaw = substr($buf, 0, $pos);
                    $buf = substr($buf, $pos + 4);
                    $upgraded = true;
                    preg_match('/^Sec-WebSocket-Key:\s*([^\r\n]+)/mi', $headersRaw, $m);
                    $accept = base64_encode(sha1(trim($m[1]) . self::WS_GUID, true));
                    $conn->write(
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        . "Upgrade: websocket\r\n"
                        . "Connection: Upgrade\r\n"
                        . "Sec-WebSocket-Accept: {$accept}\r\n\r\n"
                    );

                    if ($sendOversized) {
                        // Emit a frame header advertising 5 MiB (> 4 MiB limit)
                        $header = chr(0x81) . chr(127) . pack('J', 5 * 1024 * 1024);
                        $conn->write($header . str_repeat('Z', 1024));
                    } else {
                        // Emit a >64 KiB JSON snapshot so 64-bit (127) length header is exercised
                        $units = [];
                        for ($i = 0; $i < 600; $i++) {
                            $units[] = [
                                'id' => 'wu-' . str_pad((string) $i, 4, '0', STR_PAD_LEFT),
                                'project' => 18000 + $i,
                                'state' => $i === 0 ? 'RUN' : 'WAIT',
                                'ppd' => $i === 0 ? 900000 : 0,
                                'progress' => 0.1,
                                'note' => str_repeat('n', 60),
                            ];
                        }
                        $json = json_encode(['units' => $units], JSON_THROW_ON_ERROR);
                        self::assertGreaterThan(65535, strlen($json));
                        $conn->write(self::encodeServerFrame(0x1, $json, true));
                    }
                }
            });
        });

        $port = (int) parse_url((string) $server->getAddress(), PHP_URL_PORT);
        $client = new FahBastetClient("ws://127.0.0.1:{$port}/api/websocket", 2.0, $loop);

        $largeStatus = null;
        $oversizedStatus = null;

        $client->status()->then(static function (array $s) use (&$largeStatus, &$sendOversized, $client, &$oversizedStatus, $loop, $server): void {
            $largeStatus = $s;
            $sendOversized = true;
            $client->status()->then(static function (array $s2) use (&$oversizedStatus, $loop, $server): void {
                $oversizedStatus = $s2;
                $server->close();
                $loop->stop();
            });
        });

        $loop->addTimer(2.0, static function () use ($loop, $server): void {
            $server->close();
            $loop->stop();
        });
        $loop->run();

        self::assertIsArray($largeStatus);
        self::assertTrue($largeStatus['connected']);
        self::assertSame(1, $largeStatus['active_units']);
        self::assertCount(600, $largeStatus['units']);
        self::assertSame(900000.0, $largeStatus['total_ppd']);

        self::assertIsArray($oversizedStatus);
        self::assertFalse($oversizedStatus['connected']);
        self::assertSame('untested', $oversizedStatus['provenance']);
    }

    public function testEconnrefusedResolvesStatusAsUntestedAndRejectsControlCommandsWithSanitizedError(): void
    {
        $loop = new StreamSelectLoop();

        // Reserve and immediately close an ephemeral loopback port to guarantee ECONNREFUSED
        $ephemeral = new SocketServer('127.0.0.1:0', [], $loop);
        $port = (int) parse_url((string) $ephemeral->getAddress(), PHP_URL_PORT);
        $ephemeral->close();

        $client = new FahBastetClient("ws://127.0.0.1:{$port}/api/websocket", 4.0, $loop, osEnv: OsEnvironment::Windows);

        $statusResult = null;
        $pauseError = null;
        $resumeError = null;
        $pending = 3;

        $safetyTimer = $loop->addTimer(4.5, static function () use ($loop): void {
            $loop->stop();
        });

        $doneOne = static function () use (&$pending, $loop, $safetyTimer): void {
            $pending--;
            if ($pending === 0) {
                $loop->cancelTimer($safetyTimer);
                $loop->stop();
            }
        };

        $client->status()->then(static function (array $status) use (&$statusResult, $doneOne): void {
            $statusResult = $status;
            $doneOne();
        });

        $client->pause()->then(null, static function (Throwable $e) use (&$pauseError, $doneOne): void {
            $pauseError = $e;
            $doneOne();
        });

        $client->resume()->then(null, static function (Throwable $e) use (&$resumeError, $doneOne): void {
            $resumeError = $e;
            $doneOne();
        });

        $loop->run();

        self::assertIsArray($statusResult);
        self::assertSame('rigmesh.fah.status.v1', $statusResult['schema']);
        self::assertFalse($statusResult['connected']);
        self::assertFalse($statusResult['paused']);
        self::assertFalse($statusResult['folding']);
        self::assertSame(0.0, $statusResult['total_ppd']);
        self::assertSame(0, $statusResult['active_units']);
        self::assertSame([], $statusResult['units']);
        self::assertSame('untested', $statusResult['provenance']);
        self::assertSame('windows', $statusResult['os_env']);

        self::assertInstanceOf(RuntimeException::class, $pauseError);
        self::assertInstanceOf(RuntimeException::class, $resumeError);
    }

    public function testBastetDeltaPatchMergingAcrossRunPauseFinishWaitDumpAndSanitization(): void
    {
        $loop = new StreamSelectLoop();
        $pushToClient = null;
        $sentMessages = [];

        $mockTransport = new class ($loop, $pushToClient, $sentMessages) implements FahWsTransportInterface {
            /** @var ?Closure(string): void */
            public ?Closure $onMsg = null;

            /**
             * @param ?Closure(string): void $pushRef
             * @param list<string> $sentRef
             */
            public function __construct(
                private readonly StreamSelectLoop $loop,
                private mixed &$pushRef,
                private array &$sentRef,
            ) {
            }

            public function connect(string $normalizedUri, float $timeoutSeconds, callable $onMessage, callable $onClose): PromiseInterface
            {
                $this->onMsg = $onMessage(...);
                $this->pushRef = $this->onMsg;

                $sentRef = &$this->sentRef;
                $onMsg = $this->onMsg;
                $onCloseFn = $onClose(...);

                $this->loop->futureTick(static function () use ($onMsg): void {
                    $onMsg(json_encode([
                        'info' => [
                            'username' => 'alice',
                            'passkey' => 'secret123',
                            'host' => 'my-pc.local',
                        ],
                        'groups' => ['' => ['paused' => false]],
                        'units' => [
                            [
                                'id' => 'u0',
                                'assignment' => ['project' => 18500],
                                'state' => 'RUN',
                                'ppd' => 1200000,
                                'progress' => 0.5,
                                'eta_seconds' => 600,
                            ],
                            [
                                'id' => 'u1',
                                'assignment' => ['project' => 18501],
                                'state' => 'WAIT',
                                'ppd' => 0,
                                'progress' => 0.0,
                                'retry' => 3,
                            ],
                        ],
                    ], JSON_THROW_ON_ERROR));
                });

                return resolve([
                    'send' => static function (string $text) use (&$sentRef): void {
                        $sentRef[] = $text;
                    },
                    'close' => static function () use ($onCloseFn): void {
                        $onCloseFn(null);
                    },
                ]);
            }
        };

        $client = new FahBastetClient(
            uri: 'ws://127.0.0.1:7396/api/websocket',
            loop: $loop,
            transport: $mockTransport,
            osEnv: OsEnvironment::LinuxNative,
        );

        $snapshots = [];
        $client->connect()->then(function () use ($client, $loop, &$pushToClient, &$snapshots): void {
            $loop->addTimer(0.02, function () use ($client, &$pushToClient, &$snapshots, $loop): void {
                $client->status()->then(static function (array $s) use (&$snapshots): void {
                    $snapshots['initial'] = $s;
                });

                // Delta 1: Pause unit u0 and group ""
                ($pushToClient)(json_encode([
                    ['groups', '', 'paused', true],
                    ['units', 0, 'state', 'PAUSE'],
                ], JSON_THROW_ON_ERROR));
                $client->status()->then(static function (array $s) use (&$snapshots): void {
                    $snapshots['paused'] = $s;
                });

                // Delta 2: Resume u0 -> RUN, then FINISH u0, and DUMP u1 (plus add u2 RUN)
                ($pushToClient)(json_encode(['units', 0, 'state', 'FINISH'], JSON_THROW_ON_ERROR));
                ($pushToClient)(json_encode(['units', 0, 'progress', 1.0], JSON_THROW_ON_ERROR));
                ($pushToClient)(json_encode(['units', 1, 'state', 'DUMP'], JSON_THROW_ON_ERROR));
                ($pushToClient)(json_encode(['units', 1, 'stalled', false], JSON_THROW_ON_ERROR));
                ($pushToClient)(json_encode([
                    'groups' => ['' => ['paused' => false]],
                ], JSON_THROW_ON_ERROR));
                ($pushToClient)(json_encode([
                    'units',
                    2,
                    [
                        'id' => 'u2',
                        'project' => 18502,
                        'state' => 'RUN',
                        'ppd' => 2100000,
                        'progress_pct' => 12.34,
                        'eta' => '02:30',
                    ],
                ], JSON_THROW_ON_ERROR));

                $client->status()->then(static function (array $s) use (&$snapshots, $client, $loop): void {
                    $snapshots['final'] = $s;
                    $client->close();
                    $loop->stop();
                });
            });
        });

        $loop->addTimer(1.0, static function () use ($loop): void {
            $loop->stop();
        });
        $loop->run();

        self::assertArrayHasKey('initial', $snapshots);
        self::assertTrue($snapshots['initial']['folding']);
        self::assertFalse($snapshots['initial']['paused']);
        self::assertSame(1, $snapshots['initial']['active_units']);
        self::assertSame(1, $snapshots['initial']['stalled_units']);
        self::assertSame(1200000.0, $snapshots['initial']['total_ppd']);
        self::assertSame('simulated', $snapshots['initial']['provenance']);

        self::assertArrayHasKey('paused', $snapshots);
        self::assertTrue($snapshots['paused']['paused']);
        self::assertFalse($snapshots['paused']['folding']);
        self::assertSame(0, $snapshots['paused']['active_units']);
        self::assertSame(0.0, $snapshots['paused']['total_ppd']);

        self::assertArrayHasKey('final', $snapshots);
        self::assertTrue($snapshots['final']['folding']);
        self::assertFalse($snapshots['final']['paused']);
        self::assertSame(1, $snapshots['final']['active_units']);
        self::assertSame(1, $snapshots['final']['completed_wus']);
        self::assertSame(0, $snapshots['final']['stalled_units']);
        self::assertSame(2100000.0, $snapshots['final']['total_ppd']);
        self::assertSame('FINISH', $snapshots['final']['units'][0]['state']);
        self::assertSame(100.0, $snapshots['final']['units'][0]['progress_pct']);
        self::assertSame('DUMP', $snapshots['final']['units'][1]['state']);
        self::assertSame('RUN', $snapshots['final']['units'][2]['state']);
        self::assertSame(150, $snapshots['final']['units'][2]['eta_seconds']);
    }

    public function testInjectedTransportRejectsControlWithSanitizedError(): void
    {
        $loop = new StreamSelectLoop();
        $transport = new class implements FahWsTransportInterface {
            public function connect(string $normalizedUri, float $timeoutSeconds, callable $onMessage, callable $onClose): PromiseInterface
            {
                return reject(new RuntimeException('Failed to connect to C:\\Users\\alice\\fah at 192.168.1.55'));
            }
        };

        $client = new FahBastetClient(
            uri: 'ws://127.0.0.1:7396/api/websocket',
            loop: $loop,
            transport: $transport,
        );

        $status = null;
        $errMsg = null;

        $client->status()->then(static function (array $s) use (&$status): void {
            $status = $s;
        });
        $client->pause()->then(null, static function (Throwable $e) use (&$errMsg): void {
            $errMsg = $e->getMessage();
        });

        $loop->run();

        self::assertIsArray($status);
        self::assertFalse($status['connected']);
        self::assertSame('untested', $status['provenance']);

        self::assertIsString($errMsg);
        self::assertStringNotContainsString('alice', $errMsg);
        self::assertStringNotContainsString('192.168.1.55', $errMsg);
        self::assertStringContainsString('[REDACTED_USER]', $errMsg);
        self::assertStringContainsString('[REDACTED_IP]', $errMsg);
    }

    public function testIpv6LoopbackSocketRoundTripWhenAvailable(): void
    {
        $loop = new StreamSelectLoop();
        try {
            $server = new SocketServer('[::1]:0', [], $loop);
        } catch (Throwable $e) {
            self::markTestSkipped('IPv6 loopback socket unavailable in this environment: ' . $e->getMessage());
        }

        $server->on('connection', static function (ConnectionInterface $conn): void {
            $buf = '';
            $conn->on('data', static function (string $chunk) use ($conn, &$buf): void {
                $buf .= $chunk;
                $pos = strpos($buf, "\r\n\r\n");
                if ($pos === false) {
                    return;
                }
                $headersRaw = substr($buf, 0, $pos);
                preg_match('/^Sec-WebSocket-Key:\s*([^\r\n]+)/mi', $headersRaw, $m);
                $accept = base64_encode(sha1(trim($m[1]) . self::WS_GUID, true));
                $conn->write(
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    . "Upgrade: websocket\r\n"
                    . "Connection: Upgrade\r\n"
                    . "Sec-WebSocket-Accept: {$accept}\r\n\r\n"
                    . self::encodeServerFrame(0x1, json_encode([
                        'groups' => ['' => ['paused' => false]],
                        'units' => [['id' => 'v6-wu', 'project' => 19001, 'state' => 'RUN', 'ppd' => 500000, 'progress' => 0.25]],
                    ], JSON_THROW_ON_ERROR), true)
                );
            });
        });

        $addr = (string) $server->getAddress();
        $port = (int) parse_url($addr, PHP_URL_PORT);
        $client = new FahBastetClient("ws://[::1]:{$port}/api/websocket", 2.0, $loop, provenance: Provenance::Simulated);

        $status = null;
        $client->status()->then(static function (array $s) use (&$status, $loop, $server): void {
            $status = $s;
            $server->close();
            $loop->stop();
        });

        $loop->addTimer(1.5, static function () use ($loop, $server): void {
            $server->close();
            $loop->stop();
        });
        $loop->run();

        self::assertIsArray($status);
        self::assertTrue($status['connected']);
        self::assertSame(500000.0, $status['total_ppd']);
        self::assertSame('v6-wu', $status['units'][0]['unit_id']);
    }

    public function testNonScalarUnitFieldsDoNotTriggerArrayToStringConversion(): void
    {
        $loop = new StreamSelectLoop();
        $transport = new class ($loop) implements FahWsTransportInterface {
            public function __construct(private readonly StreamSelectLoop $loop)
            {
            }

            public function connect(string $normalizedUri, float $timeoutSeconds, callable $onMessage, callable $onClose): PromiseInterface
            {
                $this->loop->futureTick(static function () use ($onMessage): void {
                    $onMessage(json_encode([
                        'groups' => ['' => ['paused' => ['unexpected']]],
                        'units' => [
                            [
                                'id' => ['nested'],
                                'state' => ['RUN'],
                                'ppd' => ['bad'],
                                'progress' => ['bad'],
                                'eta' => ['bad'],
                                'eta_seconds' => ['bad'],
                                'stalled' => ['bad'],
                                'error' => ['bad'],
                                'retry' => ['bad'],
                                'assignment' => ['project' => ['bad']],
                            ],
                            [
                                'id' => ['nested'],
                                'unit_id' => 42,
                                'state' => 'RUN',
                                'ppd' => 1000,
                                'progress' => 0.5,
                            ],
                        ],
                    ], JSON_THROW_ON_ERROR));
                });

                return resolve([
                    'send' => static function (string $text): void {
                    },
                    'close' => static function () use ($onClose): void {
                        $onClose(null);
                    },
                ]);
            }
        };

        $client = new FahBastetClient('ws://127.0.0.1:7396/api/websocket', loop: $loop, transport: $transport);

        $status = null;
        $client->status()->then(static function (array $s) use (&$status, $loop): void {
            $status = $s;
            $loop->stop();
        });
        $loop->run();

        self::assertIsArray($status);
        self::assertTrue($status['connected']);
        self::assertCount(2, $status['units']);

        self::assertSame('unit-0', $status['units'][0]['unit_id']);
        self::assertSame('UNKNOWN', $status['units'][0]['state']);
        self::assertNull($status['units'][0]['project']);
        self::assertSame(0.0, $status['units'][0]['ppd']);
        self::assertNull($status['units'][0]['progress_pct']);
        self::assertNull($status['units'][0]['eta_seconds']);
        self::assertFalse($status['units'][0]['stalled']);

        self::assertSame('42', $status['units'][1]['unit_id']);
        self::assertSame('RUN', $status['units'][1]['state']);
        self::assertSame(1000.0, $status['units'][1]['ppd']);
        self::assertSame(50.0, $status['units'][1]['progress_pct']);
    }

    public function testConcurrentConnectCallsResolveAndRejectTogether(): void
    {
        $loop = new StreamSelectLoop();
        $connectCalls = 0;
        /** @var ?Deferred<array{send: Closure(string): void, close: Closure(): void}> $pendingDeferred */
        $pendingDeferred = null;

        $transport = new class ($connectCalls, $pendingDeferred) implements FahWsTransportInterface {
            /**
             * @param ?Deferred<array{send: Closure(string): void, close: Closure(): void}> $pendingRef
             */
            public function __construct(
                private int &$callsRef,
                private ?Deferred &$pendingRef,
            ) {
            }

            public function connect(string $normalizedUri, float $timeoutSeconds, callable $onMessage, callable $onClose): PromiseInterface
            {
                $this->callsRef++;
                /** @var Deferred<array{send: Closure(string): void, close: Closure(): void}> $d */
                $d = new Deferred();
                $this->pendingRef = $d;

                return $d->promise();
            }
        };

        $client = new FahBastetClient('ws://127.0.0.1:7396/api/websocket', loop: $loop, transport: $transport);

        // Case 1: Two concurrent connect() calls both resolve when handshake completes.
        $resolved1 = false;
        $resolved2 = false;
        $client->connect()->then(static function () use (&$resolved1): void {
            $resolved1 = true;
        });
        $client->connect()->then(static function () use (&$resolved2): void {
            $resolved2 = true;
        });

        self::assertSame(1, $connectCalls);
        self::assertNotNull($pendingDeferred);
        $pendingDeferred->resolve([
            'send' => static function (string $text): void {
            },
            'close' => static function (): void {
            },
        ]);

        self::assertTrue($resolved1);
        self::assertTrue($resolved2);

        $client->close();

        // Case 2: Two concurrent connect() calls both reject when handshake fails.
        $err1 = null;
        $err2 = null;
        $client->connect()->then(null, static function (Throwable $e) use (&$err1): void {
            $err1 = $e->getMessage();
        });
        $client->connect()->then(null, static function (Throwable $e) use (&$err2): void {
            $err2 = $e->getMessage();
        });

        self::assertSame(2, $connectCalls);
        $pendingDeferred->reject(new RuntimeException('handshake refused'));

        self::assertSame('handshake refused', $err1);
        self::assertSame('handshake refused', $err2);

        // Case 3: close() while connect() is in-flight rejects both waiters and closes late handle.
        $aborted1 = null;
        $aborted2 = null;
        $lateClosed = false;
        $client->connect()->then(null, static function (Throwable $e) use (&$aborted1): void {
            $aborted1 = $e->getMessage();
        });
        $client->connect()->then(null, static function (Throwable $e) use (&$aborted2): void {
            $aborted2 = $e->getMessage();
        });

        self::assertSame(3, $connectCalls);
        $client->close();

        self::assertIsString($aborted1);
        self::assertIsString($aborted2);

        $pendingDeferred->resolve([
            'send' => static function (string $text): void {
            },
            'close' => static function () use (&$lateClosed): void {
                $lateClosed = true;
            },
        ]);
        self::assertTrue($lateClosed);
    }

    private static function encodeServerFrame(int $opcode, string $payload = '', bool $fin = true): string
    {
        $len = strlen($payload);
        $b0 = ($fin ? 0x80 : 0x00) | ($opcode & 0x0F);
        $header = chr($b0);
        if ($len <= 125) {
            $header .= chr($len);
        } elseif ($len <= 65535) {
            $header .= chr(126) . pack('n', $len);
        } else {
            $header .= chr(127) . pack('J', $len);
        }

        return $header . $payload;
    }

    /**
     * @return list<array{fin: bool, opcode: int, masked: bool, payload: string}>
     */
    private static function decodeServerSideFrames(string &$buf): array
    {
        $frames = [];
        while (strlen($buf) >= 2) {
            $b0 = ord($buf[0]);
            $b1 = ord($buf[1]);
            $fin = ($b0 & 0x80) !== 0;
            $opcode = $b0 & 0x0F;
            $masked = ($b1 & 0x80) !== 0;
            $len7 = $b1 & 0x7F;
            $offset = 2;

            if ($len7 === 126) {
                if (strlen($buf) < $offset + 2) {
                    break;
                }
                /** @var array{1: int} $u */
                $u = unpack('n', substr($buf, $offset, 2));
                $len = $u[1];
                $offset += 2;
            } elseif ($len7 === 127) {
                if (strlen($buf) < $offset + 8) {
                    break;
                }
                /** @var array{1: int} $u */
                $u = unpack('J', substr($buf, $offset, 8));
                $len = $u[1];
                $offset += 8;
            } else {
                $len = $len7;
            }

            $maskKey = null;
            if ($masked) {
                if (strlen($buf) < $offset + 4) {
                    break;
                }
                $maskKey = substr($buf, $offset, 4);
                $offset += 4;
            }

            if (strlen($buf) < $offset + $len) {
                break;
            }

            $payload = $len === 0 ? '' : substr($buf, $offset, $len);
            $buf = substr($buf, $offset + $len);

            if ($maskKey !== null && $len > 0) {
                $payload ^= substr(str_repeat($maskKey, intdiv($len, 4) + 1), 0, $len);
            }

            $frames[] = [
                'fin' => $fin,
                'opcode' => $opcode,
                'masked' => $masked,
                'payload' => $payload,
            ];
        }

        return $frames;
    }
}
