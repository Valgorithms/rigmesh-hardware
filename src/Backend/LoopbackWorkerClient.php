<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Hardware\Backend;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Hardware\BackendInterface;
use Valgorithms\Rigmesh\Protocol\Dto\DeviceInfo;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;

/**
 * Non-blocking loopback TCP (127.0.0.1) RM01 client for out-of-process ML backends (e.g., Python OpenVINO/ONNX).
 * Avoids non-blocking anonymous pipe incompatibilities on Windows while remaining identical on Linux/WSL2.
 */
final class LoopbackWorkerClient implements BackendInterface
{
    private readonly LoopInterface $loop;
    private readonly ConnectorInterface $connector;
    private readonly FrameCodec $codec;

    public function __construct(
        private readonly string $uri,
        private readonly string $authToken,
        private readonly string $backendName = 'python-worker',
        private readonly float $timeoutSeconds = 5.0,
        ?LoopInterface $loop = null,
        ?ConnectorInterface $connector = null,
        ?FrameCodec $codec = null,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->connector = $connector ?? new Connector(['dns' => false, 'timeout' => $this->timeoutSeconds], $this->loop);
        $this->codec = $codec ?? new FrameCodec();
    }

    public function name(): string
    {
        return $this->backendName;
    }

    public function discover(): PromiseInterface
    {
        return $this->request(['op' => 'inventory'])->then(static function (Frame $frame): array {
            $rawDevices = $frame->header['devices'] ?? [];
            if (!is_array($rawDevices)) {
                throw new RuntimeException('Worker returned invalid device list.');
            }

            $out = [];
            foreach ($rawDevices as $row) {
                if (is_array($row)) {
                    $out[] = DeviceInfo::fromArray($row);
                }
            }

            return $out;
        });
    }

    /**
     * @param array<string, mixed> $header
     * @return PromiseInterface<Frame>
     */
    public function request(array $header, string $payload = ''): PromiseInterface
    {
        $deferred = new Deferred();
        $settled = false;

        $timer = $this->loop->addTimer($this->timeoutSeconds, static function () use ($deferred, &$settled): void {
            if (!$settled) {
                $settled = true;
                $deferred->reject(new RuntimeException('Loopback worker request timed out.'));
            }
        });

        $this->connector->connect($this->uri)->then(
            function (ConnectionInterface $conn) use ($header, $payload, $deferred, $timer, &$settled): void {
                if ($settled) {
                    $conn->close();

                    return;
                }

                $buffer = '';
                $conn->on('data', function (string $chunk) use ($conn, &$buffer, $deferred, $timer, &$settled): void {
                    if ($settled) {
                        return;
                    }
                    $buffer .= $chunk;
                    try {
                        $frames = $this->codec->drain($buffer);
                    } catch (\Throwable $e) {
                        $settled = true;
                        $this->loop->cancelTimer($timer);
                        $conn->close();
                        $deferred->reject($e);

                        return;
                    }

                    if ($frames !== []) {
                        $settled = true;
                        $this->loop->cancelTimer($timer);
                        $conn->close();
                        $reply = $frames[0];
                        if (isset($reply->header['error'])) {
                            $deferred->reject(new RuntimeException((string) $reply->header['error']));

                            return;
                        }
                        $deferred->resolve($reply);
                    }
                });

                $conn->on('error', function (\Throwable $e) use ($deferred, $timer, &$settled): void {
                    if (!$settled) {
                        $settled = true;
                        $this->loop->cancelTimer($timer);
                        $deferred->reject($e);
                    }
                });

                $conn->on('close', function () use ($deferred, $timer, &$settled): void {
                    if (!$settled) {
                        $settled = true;
                        $this->loop->cancelTimer($timer);
                        $deferred->reject(new RuntimeException('Worker closed connection before replying.'));
                    }
                });

                $wire = $this->codec->encode(new Frame(
                    header: [...$header, 'token' => $this->authToken],
                    payload: $payload,
                ));
                $conn->write($wire);
            },
            function (\Throwable $e) use ($deferred, $timer, &$settled): void {
                if (!$settled) {
                    $settled = true;
                    $this->loop->cancelTimer($timer);
                    $deferred->reject($e);
                }
            }
        );

        return $deferred->promise();
    }
}
