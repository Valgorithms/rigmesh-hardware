<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Hardware\Fah;

use Closure;
use InvalidArgumentException;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Hardware\Telemetry\HostTelemetryCollector;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * Non-blocking RFC 6455 WebSocket adapter for Folding@home (fah-client-bastet v8).
 *
 * Enforces strict loopback-only endpoints (127.0.0.1, localhost -> 127.0.0.1, ::1 -> [::1]),
 * disables DNS lookups via ReactPHP Connector(['dns' => false]), merges Bastet v8 snapshots
 * and incremental JSON delta patches across RUN/PAUSE/FINISH/WAIT/DUMP unit states, and
 * emits strictly sanitized rigmesh.fah.status.v1 payloads.
 */
final class FahBastetClient implements FahClientInterface
{
    public const string DEFAULT_URI = 'ws://127.0.0.1:7396/api/websocket';
    public const int DEFAULT_PORT = 7396;
    public const int MAX_FRAME_BYTES = 4_194_304; // 4 MiB

    private const int MAX_HANDSHAKE_BYTES = 65_536;
    private const string WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

    private const int OPCODE_CONTINUATION = 0x0;
    private const int OPCODE_TEXT = 0x1;
    private const int OPCODE_BINARY = 0x2;
    private const int OPCODE_CLOSE = 0x8;
    private const int OPCODE_PING = 0x9;
    private const int OPCODE_PONG = 0xA;

    private readonly LoopInterface $loop;
    private readonly ConnectorInterface $connector;
    private readonly ?FahWsTransportInterface $transport;
    private readonly OsEnvironment $resolvedOsEnv;

    private readonly string $normalizedUri;
    private readonly string $dialHost;
    private readonly int $port;
    private readonly string $requestTarget;
    private readonly string $hostHeader;

    /** @var array<string, mixed> */
    private array $rawState = [];
    private bool $hasSnapshot = false;

    /** @var ?array{send: Closure(string): void, close: Closure(): void} */
    private ?array $persistentHandle = null;
    private bool $persistentConnecting = false;

    /** @var list<Closure(string): void> */
    private array $messageListeners = [];

    /** @var list<Closure(?Throwable): void> */
    private array $closeListeners = [];

    /** @var list<Deferred<null>> */
    private array $connectWaiters = [];

    public function __construct(
        string $uri = self::DEFAULT_URI,
        private readonly float $timeoutSeconds = 3.0,
        ?LoopInterface $loop = null,
        ?ConnectorInterface $connector = null,
        ?FahWsTransportInterface $transport = null,
        private readonly ?Provenance $provenance = null,
        ?OsEnvironment $osEnv = null,
        private readonly float $commandAckWaitSeconds = 0.05,
    ) {
        if (!is_finite($timeoutSeconds) || $timeoutSeconds <= 0.0) {
            throw new InvalidArgumentException('Timeout seconds must be a positive finite number.');
        }
        if (!is_finite($commandAckWaitSeconds) || $commandAckWaitSeconds < 0.0) {
            throw new InvalidArgumentException('Command ack wait seconds must be non-negative.');
        }

        $parsed = self::validateAndNormalizeUri($uri);
        $this->normalizedUri = $parsed['normalized_uri'];
        $this->dialHost = $parsed['dial_host'];
        $this->port = $parsed['port'];
        $this->requestTarget = $parsed['request_target'];
        $this->hostHeader = $parsed['host_header'];

        $this->loop = $loop ?? Loop::get();
        $this->connector = $connector ?? new Connector(
            ['dns' => false, 'timeout' => $this->timeoutSeconds],
            $this->loop,
        );
        $this->transport = $transport;
        $this->resolvedOsEnv = $osEnv ?? HostTelemetryCollector::detectOsEnvironment();
    }

    public function normalizedUri(): string
    {
        return $this->normalizedUri;
    }

    public function dialTarget(): string
    {
        return $this->dialHost . ':' . $this->port;
    }

    /**
     * Validate that a FAH WebSocket URI targets loopback only and normalize localhost/IPv6.
     *
     * @return array{
     *     normalized_uri: string,
     *     host: string,
     *     dial_host: string,
     *     port: int,
     *     request_target: string,
     *     host_header: string
     * }
     */
    public static function validateAndNormalizeUri(string $uri): array
    {
        if ($uri === '' || preg_match('/[\x00-\x1F\x7F\s]/', $uri) === 1) {
            throw new InvalidArgumentException('FAH WebSocket URI must be a non-empty URI without whitespace or control characters.');
        }

        $parts = parse_url($uri);
        if (!is_array($parts)) {
            throw new InvalidArgumentException('Invalid FAH WebSocket URI.');
        }

        if (preg_match('/^[^:]+:\/\/(?:\[[^\]]+\]|[^:\/?#]+):(?:\/|\?|$)/', $uri) === 1) {
            throw new InvalidArgumentException('FAH WebSocket URI has an empty port.');
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme !== 'ws') {
            throw new InvalidArgumentException('FAH WebSocket URI must use ws:// on loopback.');
        }

        if (isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment'])) {
            throw new InvalidArgumentException('FAH WebSocket URI must not include credentials or fragments.');
        }

        $rawHost = (string) ($parts['host'] ?? '');
        if ($rawHost === '') {
            throw new InvalidArgumentException('FAH WebSocket URI is missing a host.');
        }

        $unbracketed = $rawHost;
        if (str_starts_with($rawHost, '[') && str_ends_with($rawHost, ']')) {
            $unbracketed = substr($rawHost, 1, -1);
        }

        $lowerHost = strtolower($unbracketed);
        if ($lowerHost === '127.0.0.1' || $lowerHost === 'localhost') {
            $normalizedHost = '127.0.0.1';
            $dialHost = '127.0.0.1';
        } elseif ($lowerHost === '::1') {
            $normalizedHost = '::1';
            $dialHost = '[::1]';
        } else {
            throw new InvalidArgumentException('FAH WebSocket URI host must strictly be loopback (127.0.0.1, localhost, or ::1).');
        }

        $port = self::DEFAULT_PORT;
        if (array_key_exists('port', $parts)) {
            $port = (int) $parts['port'];
        }
        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException('FAH WebSocket URI port must be within 1..65535.');
        }

        $path = (string) ($parts['path'] ?? '/');
        if ($path === '') {
            $path = '/';
        }
        $requestTarget = $path;
        if (isset($parts['query']) && $parts['query'] !== '') {
            $requestTarget .= '?' . $parts['query'];
        }

        $hostHeader = $dialHost . ':' . $port;

        return [
            'normalized_uri' => 'ws://' . $hostHeader . $requestTarget,
            'host' => $normalizedHost,
            'dial_host' => $dialHost,
            'port' => $port,
            'request_target' => $requestTarget,
            'host_header' => $hostHeader,
        ];
    }

    /**
     * Open and retain a persistent WebSocket session that continuously merges Bastet deltas.
     *
     * @return PromiseInterface<void>
     */
    public function connect(): PromiseInterface
    {
        if ($this->persistentHandle !== null) {
            return resolve(null);
        }

        /** @var Deferred<null> $waiter */
        $waiter = new Deferred();
        $this->connectWaiters[] = $waiter;

        if ($this->persistentConnecting) {
            return $waiter->promise();
        }

        $this->persistentConnecting = true;
        $this->rawState = [];
        $this->hasSnapshot = false;

        $this->openSession(
            function (string $message): void {
                $this->handlePersistentMessage($message);
            },
            function (?Throwable $error): void {
                $this->persistentHandle = null;
                $this->persistentConnecting = false;
                $this->rejectConnectWaiters($error ?? new RuntimeException('FAH WebSocket connection closed.'));
                $listeners = $this->closeListeners;
                $this->closeListeners = [];
                foreach ($listeners as $listener) {
                    $listener($error);
                }
            },
        )->then(
            function (array $handle): void {
                if (!$this->persistentConnecting) {
                    ($handle['close'])();
                    $this->rejectConnectWaiters(new RuntimeException('FAH WebSocket connection closed before handshake completed.'));

                    return;
                }
                $this->persistentHandle = $handle;
                $this->persistentConnecting = false;
                $waiters = $this->connectWaiters;
                $this->connectWaiters = [];
                foreach ($waiters as $w) {
                    $w->resolve(null);
                }
            },
            function (Throwable $e): void {
                $this->persistentHandle = null;
                $this->persistentConnecting = false;
                $this->rejectConnectWaiters($e);
            },
        );

        return $waiter->promise();
    }

    public function close(): void
    {
        $handle = $this->persistentHandle;
        $this->persistentHandle = null;
        $this->persistentConnecting = false;
        $this->rejectConnectWaiters(new RuntimeException('FAH WebSocket connection closed.'));
        if ($handle !== null) {
            ($handle['close'])();
        }
    }

    private function rejectConnectWaiters(Throwable $error): void
    {
        $waiters = $this->connectWaiters;
        $this->connectWaiters = [];
        foreach ($waiters as $waiter) {
            $waiter->reject($error);
        }
    }

    public function status(): PromiseInterface
    {
        if ($this->persistentHandle !== null || $this->persistentConnecting) {
            if ($this->hasSnapshot) {
                return resolve($this->buildStatusSnapshot(connected: true));
            }

            return $this->awaitPersistentSnapshot();
        }

        $deferred = new Deferred();
        $settled = false;
        $resolveScheduled = false;
        $handle = null;
        $localState = [];
        $localHasSnapshot = false;
        $timer = null;

        $finishConnected = function () use ($deferred, &$settled, &$handle, &$timer, &$localState): void {
            if ($settled) {
                return;
            }
            $settled = true;
            if ($timer !== null) {
                $this->loop->cancelTimer($timer);
                $timer = null;
            }
            if ($handle !== null) {
                ($handle['close'])();
            }
            $this->rawState = $localState;
            $this->hasSnapshot = true;
            $deferred->resolve($this->buildStatusSnapshotFromState($localState, connected: true));
        };

        $finishDisconnected = function () use ($deferred, &$settled, &$handle, &$timer): void {
            if ($settled) {
                return;
            }
            $settled = true;
            if ($timer !== null) {
                $this->loop->cancelTimer($timer);
                $timer = null;
            }
            if ($handle !== null) {
                ($handle['close'])();
            }
            $deferred->resolve($this->buildDisconnectedStatus());
        };

        $timer = $this->loop->addTimer($this->timeoutSeconds, $finishDisconnected);

        $this->openSession(
            function (string $message) use (&$settled, &$resolveScheduled, &$localState, &$localHasSnapshot, $finishConnected): void {
                if ($settled) {
                    return;
                }

                $decoded = json_decode($message, true);
                if (!is_array($decoded)) {
                    return;
                }
                if (isset($decoded['error'])) {
                    return;
                }

                self::mergeMessageIntoState($localState, $decoded);
                $localHasSnapshot = true;

                if (!$resolveScheduled) {
                    $resolveScheduled = true;
                    $this->loop->futureTick($finishConnected);
                }
            },
            function (?Throwable $err) use (&$settled, &$localHasSnapshot, $finishConnected, $finishDisconnected): void {
                if ($settled) {
                    return;
                }
                if ($localHasSnapshot) {
                    $finishConnected();

                    return;
                }

                $finishDisconnected();
            },
        )->then(
            static function (array $openedHandle) use (&$handle, &$settled): void {
                if ($settled) {
                    ($openedHandle['close'])();

                    return;
                }
                $handle = $openedHandle;
            },
            static function (Throwable $e) use ($finishDisconnected): void {
                $finishDisconnected();
            },
        );

        return $deferred->promise();
    }

    public function pause(?string $group = null): PromiseInterface
    {
        return $this->sendStateCommand('pause', $group);
    }

    public function resume(?string $group = null): PromiseInterface
    {
        return $this->sendStateCommand('fold', $group);
    }

    /**
     * Encode an RFC 6455 masked client-to-server WebSocket frame.
     */
    public static function encodeClientFrame(int $opcode, string $payload = '', bool $fin = true, ?string $maskKey = null): string
    {
        $len = strlen($payload);
        if ($len > self::MAX_FRAME_BYTES) {
            throw new InvalidArgumentException('WebSocket frame payload exceeds 4 MiB limit.');
        }

        if ($maskKey === null) {
            $maskKey = random_bytes(4);
        } elseif (strlen($maskKey) !== 4) {
            throw new InvalidArgumentException('WebSocket client mask key must be exactly 4 bytes.');
        }

        $b0 = ($fin ? 0x80 : 0x00) | ($opcode & 0x0F);
        $header = chr($b0);

        if ($len <= 125) {
            $header .= chr(0x80 | $len);
        } elseif ($len <= 65535) {
            $header .= chr(0x80 | 126) . pack('n', $len);
        } else {
            $header .= chr(0x80 | 127) . pack('J', $len);
        }

        $maskedPayload = $len === 0
            ? ''
            : ($payload ^ substr(str_repeat($maskKey, intdiv($len, 4) + 1), 0, $len));

        return $header . $maskKey . $maskedPayload;
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    private function sendStateCommand(string $targetState, ?string $group): PromiseInterface
    {
        $normalizedGroup = self::validateGroup($group);
        $cmdPayload = ['cmd' => 'state', 'state' => $targetState];
        if ($normalizedGroup !== null) {
            $cmdPayload['group'] = $normalizedGroup;
        }
        $encodedCmd = json_encode($cmdPayload, JSON_THROW_ON_ERROR);

        if ($this->persistentHandle !== null) {
            return $this->sendStateCommandOnPersistent($encodedCmd, $targetState, $normalizedGroup);
        }

        $deferred = new Deferred();
        $settled = false;
        $handle = null;
        $localState = [];
        $localHasSnapshot = false;
        $ackTimer = null;
        $connectTimer = null;

        $resolveSuccess = function () use ($deferred, &$settled, &$handle, &$ackTimer, &$connectTimer, &$localState, &$localHasSnapshot, $targetState, $normalizedGroup): void {
            if ($settled) {
                return;
            }
            $settled = true;
            if ($ackTimer !== null) {
                $this->loop->cancelTimer($ackTimer);
                $ackTimer = null;
            }
            if ($connectTimer !== null) {
                $this->loop->cancelTimer($connectTimer);
                $connectTimer = null;
            }
            if ($handle !== null) {
                ($handle['close'])();
            }

            if ($localHasSnapshot) {
                $this->rawState = $localState;
                $this->hasSnapshot = true;
                $status = $this->buildStatusSnapshotFromState($localState, connected: true);
            } else {
                $status = $this->buildStatusSnapshotFromState([
                    'groups' => [
                        '' => ['paused' => $targetState === 'pause'],
                    ],
                ], connected: true);
            }

            $status['ok'] = true;
            $status['action'] = $targetState === 'pause' ? 'pause' : 'resume';
            $status['state'] = $targetState;
            if ($normalizedGroup !== null) {
                $status['group'] = $normalizedGroup;
            }

            /** @var array<string, mixed> $sanitized */
            $sanitized = PrivacySanitizer::sanitizeArray($status);
            $deferred->resolve($sanitized);
        };

        $rejectError = function (string $message) use ($deferred, &$settled, &$handle, &$ackTimer, &$connectTimer): void {
            if ($settled) {
                return;
            }
            $settled = true;
            if ($ackTimer !== null) {
                $this->loop->cancelTimer($ackTimer);
                $ackTimer = null;
            }
            if ($connectTimer !== null) {
                $this->loop->cancelTimer($connectTimer);
                $connectTimer = null;
            }
            if ($handle !== null) {
                ($handle['close'])();
            }
            $deferred->reject(new RuntimeException(PrivacySanitizer::sanitizeString($message)));
        };

        $connectTimer = $this->loop->addTimer($this->timeoutSeconds, static function () use ($rejectError): void {
            $rejectError('FAH WebSocket command timed out.');
        });

        $this->openSession(
            function (string $message) use (&$settled, &$localState, &$localHasSnapshot, $targetState, $resolveSuccess, $rejectError): void {
                if ($settled) {
                    return;
                }

                $decoded = json_decode($message, true);
                if (!is_array($decoded)) {
                    return;
                }

                if (isset($decoded['error'])) {
                    $errText = is_string($decoded['error']) ? $decoded['error'] : 'FAH command rejected.';
                    $rejectError($errText);

                    return;
                }

                if (($decoded['ok'] ?? null) === true && count($decoded) <= 3 && !isset($decoded['units']) && !isset($decoded['groups'])) {
                    $resolveSuccess();

                    return;
                }

                self::mergeMessageIntoState($localState, $decoded);
                $localHasSnapshot = true;

                $snapshot = $this->buildStatusSnapshotFromState($localState, connected: true);
                if ($targetState === 'pause' && $snapshot['paused'] === true && $snapshot['folding'] === false) {
                    $resolveSuccess();
                } elseif ($targetState === 'fold' && $snapshot['paused'] === false) {
                    $resolveSuccess();
                }
            },
            function (?Throwable $err) use (&$settled, &$handle, $resolveSuccess, $rejectError): void {
                if ($settled) {
                    return;
                }
                if ($handle === null || $err !== null) {
                    $msg = $err !== null ? $err->getMessage() : 'FAH WebSocket connection closed before command completed.';
                    $rejectError($msg);

                    return;
                }

                $resolveSuccess();
            },
        )->then(
            function (array $openedHandle) use (&$handle, &$settled, &$ackTimer, &$connectTimer, $encodedCmd, $resolveSuccess): void {
                if ($settled) {
                    ($openedHandle['close'])();

                    return;
                }
                $handle = $openedHandle;
                if ($connectTimer !== null) {
                    $this->loop->cancelTimer($connectTimer);
                    $connectTimer = null;
                }

                ($handle['send'])($encodedCmd);

                $ackTimer = $this->loop->addTimer($this->commandAckWaitSeconds, static function () use ($resolveSuccess): void {
                    $resolveSuccess();
                });
            },
            static function (Throwable $e) use ($rejectError): void {
                $rejectError($e->getMessage());
            },
        );

        return $deferred->promise();
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    private function sendStateCommandOnPersistent(string $encodedCmd, string $targetState, ?string $normalizedGroup): PromiseInterface
    {
        $handle = $this->persistentHandle;
        if ($handle === null) {
            return reject(new RuntimeException('FAH WebSocket session is not connected.'));
        }

        $deferred = new Deferred();
        $settled = false;
        $timer = null;

        $cleanup = function () use (&$timer): void {
            if ($timer !== null) {
                $this->loop->cancelTimer($timer);
                $timer = null;
            }
        };

        $listener = null;
        $closeListener = null;

        $resolveSuccess = function () use ($deferred, &$settled, $cleanup, $targetState, $normalizedGroup, &$listener, &$closeListener): void {
            if ($settled) {
                return;
            }
            $settled = true;
            $cleanup();
            $this->removeListener($this->messageListeners, $listener);
            $this->removeListener($this->closeListeners, $closeListener);

            $status = $this->hasSnapshot
                ? $this->buildStatusSnapshot(connected: true)
                : $this->buildStatusSnapshotFromState([
                    'groups' => ['' => ['paused' => $targetState === 'pause']],
                ], connected: true);

            $status['ok'] = true;
            $status['action'] = $targetState === 'pause' ? 'pause' : 'resume';
            $status['state'] = $targetState;
            if ($normalizedGroup !== null) {
                $status['group'] = $normalizedGroup;
            }

            /** @var array<string, mixed> $sanitized */
            $sanitized = PrivacySanitizer::sanitizeArray($status);
            $deferred->resolve($sanitized);
        };

        $rejectError = function (string $message) use ($deferred, &$settled, $cleanup, &$listener, &$closeListener): void {
            if ($settled) {
                return;
            }
            $settled = true;
            $cleanup();
            $this->removeListener($this->messageListeners, $listener);
            $this->removeListener($this->closeListeners, $closeListener);
            $deferred->reject(new RuntimeException(PrivacySanitizer::sanitizeString($message)));
        };

        $listener = function (string $message) use ($targetState, $resolveSuccess, $rejectError): void {
            $decoded = json_decode($message, true);
            if (!is_array($decoded)) {
                return;
            }
            if (isset($decoded['error'])) {
                $rejectError(is_string($decoded['error']) ? $decoded['error'] : 'FAH command rejected.');

                return;
            }
            if (($decoded['ok'] ?? null) === true && count($decoded) <= 3 && !isset($decoded['units']) && !isset($decoded['groups'])) {
                $resolveSuccess();

                return;
            }

            $snapshot = $this->buildStatusSnapshot(connected: true);
            if ($targetState === 'pause' && $snapshot['paused'] === true && $snapshot['folding'] === false) {
                $resolveSuccess();
            } elseif ($targetState === 'fold' && $snapshot['paused'] === false) {
                $resolveSuccess();
            }
        };

        $closeListener = static function (?Throwable $err) use ($rejectError): void {
            $rejectError($err !== null ? $err->getMessage() : 'FAH WebSocket connection closed before command completed.');
        };

        $this->messageListeners[] = $listener;
        $this->closeListeners[] = $closeListener;

        $timer = $this->loop->addTimer($this->commandAckWaitSeconds, static function () use ($resolveSuccess): void {
            $resolveSuccess();
        });

        ($handle['send'])($encodedCmd);

        return $deferred->promise();
    }

    /**
     * @return PromiseInterface<array<string, mixed>>
     */
    private function awaitPersistentSnapshot(): PromiseInterface
    {
        $deferred = new Deferred();
        $settled = false;
        $listener = null;
        $closeListener = null;

        $timer = $this->loop->addTimer($this->timeoutSeconds, function () use ($deferred, &$settled, &$listener, &$closeListener): void {
            if ($settled) {
                return;
            }
            $settled = true;
            $this->removeListener($this->messageListeners, $listener);
            $this->removeListener($this->closeListeners, $closeListener);
            $deferred->resolve($this->buildDisconnectedStatus());
        });

        $listener = function () use ($deferred, &$settled, $timer, &$listener, &$closeListener): void {
            if ($settled || !$this->hasSnapshot) {
                return;
            }
            $settled = true;
            $this->loop->cancelTimer($timer);
            $this->removeListener($this->messageListeners, $listener);
            $this->removeListener($this->closeListeners, $closeListener);
            $deferred->resolve($this->buildStatusSnapshot(connected: true));
        };

        $closeListener = function () use ($deferred, &$settled, $timer, &$listener, &$closeListener): void {
            if ($settled) {
                return;
            }
            $settled = true;
            $this->loop->cancelTimer($timer);
            $this->removeListener($this->messageListeners, $listener);
            $this->removeListener($this->closeListeners, $closeListener);
            $deferred->resolve($this->buildDisconnectedStatus());
        };

        $this->messageListeners[] = $listener;
        $this->closeListeners[] = $closeListener;

        return $deferred->promise();
    }

    private function handlePersistentMessage(string $message): void
    {
        $decoded = json_decode($message, true);
        if (is_array($decoded) && !isset($decoded['error'])) {
            if (!(($decoded['ok'] ?? null) === true && count($decoded) <= 3 && !isset($decoded['units']) && !isset($decoded['groups']))) {
                self::mergeMessageIntoState($this->rawState, $decoded);
                $this->hasSnapshot = true;
            }
        }

        $listeners = $this->messageListeners;
        foreach ($listeners as $listener) {
            $listener($message);
        }
    }

    /**
     * @template T of Closure
     * @param list<T> $list
     */
    private function removeListener(array &$list, ?Closure $target): void
    {
        if ($target === null) {
            return;
        }
        $list = array_values(array_filter(
            $list,
            static fn (Closure $item): bool => $item !== $target,
        ));
    }

    /**
     * Open a WebSocket transport session (using injected transport or RFC 6455 over loopback TCP).
     *
     * @param callable(string): void $onMessage
     * @param callable(?Throwable): void $onClose
     * @return PromiseInterface<array{send: Closure(string): void, close: Closure(): void}>
     */
    private function openSession(callable $onMessage, callable $onClose): PromiseInterface
    {
        if ($this->transport !== null) {
            return $this->transport->connect(
                $this->normalizedUri,
                $this->timeoutSeconds,
                $onMessage,
                $onClose,
            );
        }

        return $this->connectNativeWebSocket($onMessage, $onClose);
    }

    /**
     * Native RFC 6455 WebSocket client over ReactPHP Connector(['dns' => false, ...]).
     *
     * @param callable(string): void $onMessage
     * @param callable(?Throwable): void $onClose
     * @return PromiseInterface<array{send: Closure(string): void, close: Closure(): void}>
     */
    private function connectNativeWebSocket(callable $onMessage, callable $onClose): PromiseInterface
    {
        $deferred = new Deferred();
        $handshakeDone = false;
        $closed = false;
        $closeFrameSent = false;
        $secKey = base64_encode(random_bytes(16));
        $expectedAccept = base64_encode(sha1($secKey . self::WS_GUID, true));

        $handshakeTimer = $this->loop->addTimer($this->timeoutSeconds, static function () use ($deferred, &$handshakeDone, &$closed): void {
            if (!$handshakeDone && !$closed) {
                $closed = true;
                $deferred->reject(new RuntimeException('WebSocket handshake timed out.'));
            }
        });

        $this->connector->connect('tcp://' . $this->dialHost . ':' . $this->port)->then(
            function (ConnectionInterface $conn) use (
                $deferred,
                $handshakeTimer,
                $secKey,
                $expectedAccept,
                $onMessage,
                $onClose,
                &$handshakeDone,
                &$closed,
                &$closeFrameSent,
            ): void {
                if ($closed) {
                    $conn->close();

                    return;
                }

                $readBuffer = '';
                $fragmentBuffer = null;
                $fragmentOpcode = null;

                $closeConn = function (?Throwable $err = null) use ($conn, $handshakeTimer, $onClose, $deferred, &$handshakeDone, &$closed, &$closeFrameSent): void {
                    if ($closed) {
                        return;
                    }
                    $closed = true;
                    $this->loop->cancelTimer($handshakeTimer);

                    if ($handshakeDone && !$closeFrameSent) {
                        $closeFrameSent = true;
                        $conn->write(self::encodeClientFrame(self::OPCODE_CLOSE, pack('n', 1000)));
                    }
                    $conn->end();

                    if (!$handshakeDone) {
                        $deferred->reject($err ?? new RuntimeException('WebSocket connection closed during handshake.'));

                        return;
                    }

                    $onClose($err);
                };

                $handle = [
                    'send' => static function (string $text) use ($conn, &$closed): void {
                        if ($closed) {
                            return;
                        }
                        $conn->write(self::encodeClientFrame(self::OPCODE_TEXT, $text, true));
                    },
                    'close' => static function () use ($closeConn): void {
                        $closeConn(null);
                    },
                ];

                $processWsFrames = static function () use (
                    &$readBuffer,
                    &$fragmentBuffer,
                    &$fragmentOpcode,
                    &$closed,
                    &$closeFrameSent,
                    $conn,
                    $onMessage,
                    $closeConn,
                ): void {
                    while (!$closed) {
                        $bufLen = strlen($readBuffer);
                        if ($bufLen < 2) {
                            return;
                        }

                        $b0 = ord($readBuffer[0]);
                        $b1 = ord($readBuffer[1]);
                        $fin = ($b0 & 0x80) !== 0;
                        $rsv = $b0 & 0x70;
                        $opcode = $b0 & 0x0F;
                        $masked = ($b1 & 0x80) !== 0;
                        $len7 = $b1 & 0x7F;

                        if ($rsv !== 0) {
                            $closeConn(new RuntimeException('Unsupported WebSocket RSV bits.'));

                            return;
                        }

                        $offset = 2;
                        if ($len7 === 126) {
                            if ($bufLen < $offset + 2) {
                                return;
                            }
                            /** @var array{1: int} $unpacked */
                            $unpacked = unpack('n', substr($readBuffer, $offset, 2));
                            $payloadLen = $unpacked[1];
                            $offset += 2;
                        } elseif ($len7 === 127) {
                            if ($bufLen < $offset + 8) {
                                return;
                            }
                            $lenBytes = substr($readBuffer, $offset, 8);
                            if ((ord($lenBytes[0]) & 0x80) !== 0) {
                                $closeConn(new RuntimeException('Invalid WebSocket 64-bit frame length.'));

                                return;
                            }
                            /** @var array{1: int} $unpacked */
                            $unpacked = unpack('J', $lenBytes);
                            $payloadLen = $unpacked[1];
                            $offset += 8;
                        } else {
                            $payloadLen = $len7;
                        }

                        if ($payloadLen > self::MAX_FRAME_BYTES || $payloadLen < 0) {
                            $closeConn(new RuntimeException('WebSocket frame exceeds 4 MiB maximum size.'));

                            return;
                        }

                        if (($opcode & 0x08) !== 0) {
                            if (!$fin || $payloadLen > 125) {
                                $closeConn(new RuntimeException('Invalid WebSocket control frame.'));

                                return;
                            }
                        }

                        $maskKey = null;
                        if ($masked) {
                            if ($bufLen < $offset + 4) {
                                return;
                            }
                            $maskKey = substr($readBuffer, $offset, 4);
                            $offset += 4;
                        }

                        if ($bufLen < $offset + $payloadLen) {
                            return;
                        }

                        $payload = $payloadLen === 0 ? '' : substr($readBuffer, $offset, $payloadLen);
                        $readBuffer = substr($readBuffer, $offset + $payloadLen);

                        if ($maskKey !== null && $payloadLen > 0) {
                            $payload ^= substr(str_repeat($maskKey, intdiv($payloadLen, 4) + 1), 0, $payloadLen);
                        }

                        if ($opcode === self::OPCODE_PING) {
                            $conn->write(self::encodeClientFrame(self::OPCODE_PONG, $payload, true));
                            continue;
                        }

                        if ($opcode === self::OPCODE_PONG) {
                            continue;
                        }

                        if ($opcode === self::OPCODE_CLOSE) {
                            if (!$closeFrameSent) {
                                $closeFrameSent = true;
                                $replyPayload = strlen($payload) >= 2 ? substr($payload, 0, 2) : pack('n', 1000);
                                $conn->write(self::encodeClientFrame(self::OPCODE_CLOSE, $replyPayload, true));
                            }
                            $closeConn(null);

                            return;
                        }

                        if ($opcode === self::OPCODE_TEXT || $opcode === self::OPCODE_BINARY) {
                            if ($fragmentBuffer !== null) {
                                $closeConn(new RuntimeException('Unexpected new data frame inside fragmented message.'));

                                return;
                            }

                            if ($fin) {
                                if ($opcode === self::OPCODE_TEXT) {
                                    $onMessage($payload);
                                }
                            } else {
                                $fragmentBuffer = $payload;
                                $fragmentOpcode = $opcode;
                            }
                            continue;
                        }

                        if ($opcode === self::OPCODE_CONTINUATION) {
                            if ($fragmentBuffer === null) {
                                $closeConn(new RuntimeException('Unexpected WebSocket continuation frame.'));

                                return;
                            }

                            if (strlen($fragmentBuffer) + strlen($payload) > self::MAX_FRAME_BYTES) {
                                $closeConn(new RuntimeException('Reassembled WebSocket message exceeds 4 MiB limit.'));

                                return;
                            }

                            $fragmentBuffer .= $payload;
                            if ($fin) {
                                $full = $fragmentBuffer;
                                $fullOpcode = $fragmentOpcode;
                                $fragmentBuffer = null;
                                $fragmentOpcode = null;
                                if ($fullOpcode === self::OPCODE_TEXT) {
                                    $onMessage($full);
                                }
                            }
                            continue;
                        }

                        $closeConn(new RuntimeException('Unsupported WebSocket opcode.'));

                        return;
                    }
                };

                $conn->on('data', function (string $chunk) use (
                    &$readBuffer,
                    &$handshakeDone,
                    &$closed,
                    $expectedAccept,
                    $handshakeTimer,
                    $deferred,
                    $handle,
                    $closeConn,
                    $processWsFrames,
                ): void {
                    if ($closed) {
                        return;
                    }

                    $readBuffer .= $chunk;

                    if (!$handshakeDone) {
                        $headerEnd = strpos($readBuffer, "\r\n\r\n");
                        if ($headerEnd === false) {
                            if (strlen($readBuffer) > self::MAX_HANDSHAKE_BYTES) {
                                $closeConn(new RuntimeException('WebSocket handshake headers exceeded maximum size.'));
                            }

                            return;
                        }

                        $rawHeaders = substr($readBuffer, 0, $headerEnd);
                        $readBuffer = substr($readBuffer, $headerEnd + 4);

                        if (!self::validateHandshakeResponse($rawHeaders, $expectedAccept)) {
                            $closeConn(new RuntimeException('Invalid WebSocket handshake response from FAH client.'));

                            return;
                        }

                        $handshakeDone = true;
                        $this->loop->cancelTimer($handshakeTimer);
                        $deferred->resolve($handle);
                    }

                    if ($readBuffer !== '') {
                        $processWsFrames();
                    }
                });

                $conn->on('error', static function (Throwable $e) use ($closeConn): void {
                    $closeConn($e);
                });

                $conn->on('close', static function () use ($closeConn): void {
                    $closeConn(null);
                });

                $upgradeRequest = implode("\r\n", [
                    'GET ' . $this->requestTarget . ' HTTP/1.1',
                    'Host: ' . $this->hostHeader,
                    'Upgrade: websocket',
                    'Connection: Upgrade',
                    'Sec-WebSocket-Key: ' . $secKey,
                    'Sec-WebSocket-Version: 13',
                    '',
                    '',
                ]);
                $conn->write($upgradeRequest);
            },
            function (Throwable $e) use ($deferred, $handshakeTimer, &$handshakeDone, &$closed): void {
                if (!$closed) {
                    $closed = true;
                    $this->loop->cancelTimer($handshakeTimer);
                    if (!$handshakeDone) {
                        $deferred->reject($e);
                    }
                }
            },
        );

        return $deferred->promise();
    }

    private static function validateHandshakeResponse(string $rawHeaders, string $expectedAccept): bool
    {
        $lines = preg_split('/\r?\n/', $rawHeaders);
        if (!is_array($lines) || $lines === []) {
            return false;
        }

        $statusLine = trim((string) $lines[0]);
        if (preg_match('/^HTTP\/1\.[01]\s+101(?:\s|$)/i', $statusLine) !== 1) {
            return false;
        }

        $headers = [];
        $count = count($lines);
        for ($i = 1; $i < $count; $i++) {
            $line = trim((string) $lines[$i]);
            if ($line === '') {
                continue;
            }
            $colon = strpos($line, ':');
            if ($colon === false) {
                continue;
            }
            $name = strtolower(trim(substr($line, 0, $colon)));
            $val = trim(substr($line, $colon + 1));
            $headers[$name] = $val;
        }

        if (!isset($headers['upgrade']) || strtolower($headers['upgrade']) !== 'websocket') {
            return false;
        }

        if (!isset($headers['connection']) || stripos($headers['connection'], 'upgrade') === false) {
            return false;
        }

        if (!isset($headers['sec-websocket-accept'])) {
            return false;
        }

        return hash_equals($expectedAccept, $headers['sec-websocket-accept']);
    }

    /**
     * Merge a Bastet v8 snapshot, JSON merge-patch object, or path-array delta(s) into state.
     *
     * @param array<string, mixed> $state
     * @param array<array-key, mixed> $message
     */
    public static function mergeMessageIntoState(array &$state, array $message): void
    {
        if (array_is_list($message)) {
            if ($message === []) {
                return;
            }

            if (is_array($message[0])) {
                foreach ($message as $patch) {
                    if (is_array($patch) && array_is_list($patch)) {
                        self::applyPathPatch($state, $patch);
                    }
                }

                return;
            }

            self::applyPathPatch($state, $message);

            return;
        }

        self::mergeAssocObject($state, $message);
    }

    /**
     * @param array<array-key, mixed> $target
     * @param list<mixed> $patch
     */
    private static function applyPathPatch(array &$target, array $patch): void
    {
        $len = count($patch);
        if ($len < 2) {
            return;
        }

        $value = $patch[$len - 1];
        $path = array_slice($patch, 0, $len - 1);

        $cursor = &$target;
        $lastIdx = count($path) - 1;
        for ($i = 0; $i < $lastIdx; $i++) {
            $segment = $path[$i];
            if (!is_string($segment) && !is_int($segment)) {
                return;
            }
            if (!isset($cursor[$segment]) || !is_array($cursor[$segment])) {
                if ($value === null) {
                    return;
                }
                $cursor[$segment] = [];
            }
            $cursor = &$cursor[$segment];
        }

        $leafKey = $path[$lastIdx];
        if (!is_string($leafKey) && !is_int($leafKey)) {
            return;
        }

        if ($value === null) {
            unset($cursor[$leafKey]);
            if (is_int($leafKey) && $cursor !== [] && self::hasOnlyIntKeys($cursor)) {
                $cursor = array_values($cursor);
            }

            return;
        }

        if (is_array($value) && !array_is_list($value) && isset($cursor[$leafKey]) && is_array($cursor[$leafKey])) {
            self::mergeAssocObject($cursor[$leafKey], $value);

            return;
        }

        $cursor[$leafKey] = $value;
    }

    /**
     * @param array<array-key, mixed> $target
     * @param array<array-key, mixed> $patch
     */
    private static function mergeAssocObject(array &$target, array $patch): void
    {
        foreach ($patch as $key => $value) {
            if ($value === null) {
                unset($target[$key]);
                continue;
            }

            if (is_array($value)) {
                if (array_is_list($value)) {
                    $target[$key] = $value;
                } elseif (isset($target[$key]) && is_array($target[$key])) {
                    self::mergeAssocObject($target[$key], $value);
                } else {
                    $target[$key] = $value;
                }
                continue;
            }

            $target[$key] = $value;
        }
    }

    /**
     * @param array<array-key, mixed> $arr
     */
    private static function hasOnlyIntKeys(array $arr): bool
    {
        foreach ($arr as $k => $_) {
            if (!is_int($k)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @return array<string, mixed>
     */
    private function buildDisconnectedStatus(): array
    {
        $status = [
            'schema' => self::STATUS_SCHEMA,
            'connected' => false,
            'paused' => false,
            'folding' => false,
            'total_ppd' => 0.0,
            'active_units' => 0,
            'completed_wus' => 0,
            'stalled_units' => 0,
            'units' => [],
            'provenance' => Provenance::Untested->value,
            'os_env' => $this->resolvedOsEnv->value,
        ];

        /** @var array<string, mixed> */
        return PrivacySanitizer::sanitizeArray($status);
    }

    /**
     * @return array<string, mixed>
     */
    private function buildStatusSnapshot(bool $connected): array
    {
        return $this->buildStatusSnapshotFromState($this->rawState, $connected);
    }

    /**
     * @param array<string, mixed> $state
     * @return array<string, mixed>
     */
    private function buildStatusSnapshotFromState(array $state, bool $connected): array
    {
        $rawUnits = is_array($state['units'] ?? null) ? $state['units'] : [];
        $units = [];
        $activeUnits = 0;
        $completedWus = 0;
        $stalledUnits = 0;
        $totalPpd = 0.0;
        $anyUnitPaused = false;

        $idx = 0;
        foreach ($rawUnits as $key => $rawUnit) {
            if (!is_array($rawUnit)) {
                $idx++;
                continue;
            }

            $rawStateField = $rawUnit['state'] ?? null;
            $unitState = self::normalizeUnitState(is_string($rawStateField) ? $rawStateField : '');
            if ($unitState === 'PAUSE' || ($rawUnit['paused'] ?? false) === true) {
                $anyUnitPaused = true;
            }

            $ppd = self::sanitizeNonNegativeFloat($rawUnit['ppd'] ?? null) ?? 0.0;
            $progressPct = self::extractProgressPct($rawUnit, $unitState);
            $etaSeconds = self::extractEtaSeconds($rawUnit);
            $stalled = self::isUnitStalled($rawUnit, $unitState);

            if ($unitState === 'RUN') {
                $activeUnits++;
                $totalPpd += $ppd;
            } elseif ($unitState === 'FINISH') {
                $completedWus++;
            }

            if ($stalled) {
                $stalledUnits++;
            }

            $rawId = null;
            foreach (['id', 'unit_id', 'wu'] as $idKey) {
                $candidate = $rawUnit[$idKey] ?? null;
                if (is_string($candidate) && trim($candidate) !== '') {
                    $rawId = $candidate;
                    break;
                }
                if (is_int($candidate) || is_float($candidate)) {
                    $rawId = (string) $candidate;
                    break;
                }
            }
            if ($rawId === null) {
                $rawId = is_string($key) && trim($key) !== '' ? $key : ('unit-' . $idx);
            }

            $unitId = PrivacySanitizer::sanitizeString($rawId);
            if ($unitId === '') {
                $unitId = 'unit-' . $idx;
            }

            $project = self::extractProjectId($rawUnit);

            $units[] = [
                'unit_id' => $unitId,
                'project' => $project,
                'state' => $unitState,
                'ppd' => round($ppd, 2),
                'progress_pct' => $progressPct,
                'eta_seconds' => $etaSeconds,
                'stalled' => $stalled,
            ];

            $idx++;
        }

        $groups = is_array($state['groups'] ?? null) ? $state['groups'] : [];
        $allGroupsPaused = $groups !== [];
        foreach ($groups as $group) {
            if (!is_array($group) || ($group['paused'] ?? false) !== true) {
                $allGroupsPaused = false;
                break;
            }
        }

        $configPaused = is_array($state['config'] ?? null) && ($state['config']['paused'] ?? false) === true;
        $topPaused = ($state['paused'] ?? false) === true;

        $folding = $connected && $activeUnits > 0 && !$allGroupsPaused && !$configPaused && !$topPaused;
        $paused = $connected && !$folding && ($allGroupsPaused || $configPaused || $topPaused || $anyUnitPaused);

        if (!$connected) {
            $provenance = Provenance::Untested->value;
        } elseif ($this->provenance !== null) {
            $provenance = $this->provenance->value;
        } elseif ($this->transport !== null) {
            $provenance = Provenance::Simulated->value;
        } else {
            $provenance = Provenance::Measured->value;
        }

        $snapshot = [
            'schema' => self::STATUS_SCHEMA,
            'connected' => $connected,
            'paused' => $paused,
            'folding' => $folding,
            'total_ppd' => round($totalPpd, 2),
            'active_units' => $activeUnits,
            'completed_wus' => $completedWus,
            'stalled_units' => $stalledUnits,
            'units' => $units,
            'provenance' => $provenance,
            'os_env' => $this->resolvedOsEnv->value,
        ];

        /** @var array<string, mixed> */
        return PrivacySanitizer::sanitizeArray($snapshot);
    }

    private static function normalizeUnitState(string $rawState): string
    {
        return match (strtoupper(trim($rawState))) {
            'RUN', 'RUNNING' => 'RUN',
            'PAUSE', 'PAUSED' => 'PAUSE',
            'FINISH', 'FINISHED' => 'FINISH',
            'WAIT', 'WAITING' => 'WAIT',
            'DUMP', 'DUMPED' => 'DUMP',
            '' => 'UNKNOWN',
            default => strtoupper(trim($rawState)),
        };
    }

    /**
     * @param array<string, mixed> $unit
     */
    private static function extractProjectId(array $unit): ?int
    {
        $candidate = null;
        if (is_array($unit['assignment'] ?? null) && isset($unit['assignment']['project'])) {
            $candidate = $unit['assignment']['project'];
        } elseif (isset($unit['project'])) {
            $candidate = $unit['project'];
        }

        if (is_int($candidate) && $candidate > 0) {
            return $candidate;
        }
        if (is_string($candidate) && ctype_digit($candidate) && (int) $candidate > 0) {
            return (int) $candidate;
        }

        return null;
    }

    /**
     * @param array<string, mixed> $unit
     */
    private static function extractProgressPct(array $unit, string $unitState): ?float
    {
        if (isset($unit['progress_pct']) && (is_int($unit['progress_pct']) || is_float($unit['progress_pct']))) {
            $val = (float) $unit['progress_pct'];
            if (is_finite($val)) {
                return round(max(0.0, min(100.0, $val)), 2);
            }
        }

        if (isset($unit['progress']) && (is_int($unit['progress']) || is_float($unit['progress']))) {
            $val = (float) $unit['progress'];
            if (is_finite($val) && $val >= 0.0) {
                $pct = $val <= 1.0 ? $val * 100.0 : $val;

                return round(max(0.0, min(100.0, $pct)), 2);
            }
        }

        if ($unitState === 'FINISH') {
            return 100.0;
        }

        return null;
    }

    /**
     * @param array<string, mixed> $unit
     */
    private static function extractEtaSeconds(array $unit): ?int
    {
        if (isset($unit['eta_seconds']) && (is_int($unit['eta_seconds']) || is_float($unit['eta_seconds']))) {
            $val = (float) $unit['eta_seconds'];
            if (is_finite($val) && $val >= 0.0) {
                return (int) round($val);
            }
        }

        $eta = $unit['eta'] ?? null;
        if (is_int($eta) || is_float($eta)) {
            $val = (float) $eta;

            return is_finite($val) && $val >= 0.0 ? (int) round($val) : null;
        }

        if (!is_string($eta)) {
            return null;
        }

        $trimmed = trim($eta);
        if ($trimmed === '') {
            return null;
        }

        if (ctype_digit($trimmed)) {
            return (int) $trimmed;
        }

        if (preg_match('/^(\d+):(\d{1,2}):(\d{1,2})$/', $trimmed, $m) === 1) {
            return ((int) $m[1] * 3600) + ((int) $m[2] * 60) + (int) $m[3];
        }

        if (preg_match('/^(\d+):(\d{1,2})$/', $trimmed, $m) === 1) {
            return ((int) $m[1] * 60) + (int) $m[2];
        }

        $seconds = 0;
        $matched = false;
        if (preg_match_all('/(\d+)\s*([dhms])/i', $trimmed, $matches, PREG_SET_ORDER) > 0) {
            foreach ($matches as $part) {
                $matched = true;
                $num = (int) $part[1];
                $seconds += match (strtolower($part[2])) {
                    'd' => $num * 86400,
                    'h' => $num * 3600,
                    'm' => $num * 60,
                    's' => $num,
                };
            }
        }

        return $matched ? $seconds : null;
    }

    /**
     * @param array<string, mixed> $unit
     */
    private static function isUnitStalled(array $unit, string $unitState): bool
    {
        if (isset($unit['stalled']) && is_bool($unit['stalled'])) {
            return $unit['stalled'];
        }

        if (isset($unit['error']) && is_string($unit['error'])) {
            $err = strtolower(trim($unit['error']));
            if ($err !== '' && $err !== 'ok' && $err !== 'none') {
                return true;
            }
        }

        if ($unitState === 'WAIT' && isset($unit['retry']) && is_numeric($unit['retry']) && (int) $unit['retry'] > 0) {
            return true;
        }

        return false;
    }

    private static function sanitizeNonNegativeFloat(mixed $val): ?float
    {
        if (!is_int($val) && !is_float($val)) {
            return null;
        }
        $f = (float) $val;
        if (!is_finite($f) || $f < 0.0) {
            return null;
        }

        return $f;
    }

    private static function validateGroup(?string $group): ?string
    {
        if ($group === null) {
            return null;
        }

        $trimmed = trim($group);
        if ($trimmed === '') {
            return null;
        }

        if (strlen($trimmed) > 64 || preg_match('/[\x00-\x1F\x7F]/', $trimmed) === 1) {
            throw new InvalidArgumentException('FAH group name must be 1..64 printable characters.');
        }

        return $trimmed;
    }
}
