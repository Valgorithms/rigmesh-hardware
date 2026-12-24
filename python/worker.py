"""Loopback TCP RM01 hardware discovery worker (OpenVINO NPU/iGPU/dGPU/CPU + fallback CPU)."""
from __future__ import annotations

import hmac
import os
import platform
import socket
import sys
from pathlib import Path
from typing import Any

# Allow running directly when rigmesh-protocol is a sibling repo or submodule.
for candidate in (
    Path(__file__).resolve().parents[2] / "rigmesh-protocol" / "python" / "src",
    Path(__file__).resolve().parents[1] / ".." / "rigmesh-protocol" / "python" / "src",
):
    if candidate.is_dir() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from rigmesh_protocol import Frame, FrameCodec


def detect_os_env() -> str:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "windows"
    if sys_name == "darwin":
        return "macos"
    if sys_name == "linux":
        try:
            if "microsoft" in Path("/proc/version").read_text(encoding="utf-8", errors="ignore").lower():
                return "wsl2"
        except OSError:
            pass
        return "linux-native"
    return "unknown"


def discover_devices() -> list[dict[str, Any]]:
    os_env = detect_os_env()
    devices: list[dict[str, Any]] = []
    try:
        import openvino as ov  # type: ignore

        core = ov.Core()
        for dev_id in core.available_devices:
            try:
                name = str(core.get_property(dev_id, "FULL_DEVICE_NAME"))
            except Exception:
                name = str(dev_id)
            prefix = str(dev_id).split(".")[0].upper()
            if prefix == "NPU":
                kind = "npu"
            elif prefix == "CPU":
                kind = "cpu"
            elif prefix == "GPU":
                try:
                    dev_type = str(core.get_property(dev_id, "DEVICE_TYPE")).upper()
                    kind = "igpu" if "INTEGRATED" in dev_type else "dgpu"
                except Exception:
                    kind = "dgpu"
            else:
                kind = "unknown"
            devices.append(
                {
                    "id": str(dev_id),
                    "kind": kind,
                    "name": name,
                    "backend": "openvino",
                    "vendor": "openvino",
                    "driver_version": getattr(ov, "__version__", None),
                    "memory_bytes": None,
                    "provenance": "measured",
                    "os_env": os_env,
                    "metadata": {},
                }
            )
    except Exception:
        devices.append(
            {
                "id": "CPU.0",
                "kind": "cpu",
                "name": platform.processor() or f"CPU ({platform.machine()})",
                "backend": "python-cpu",
                "vendor": "host",
                "driver_version": platform.python_version(),
                "memory_bytes": None,
                "provenance": "measured",
                "os_env": os_env,
                "metadata": {"logical_cores": os.cpu_count()},
            }
        )
    return devices


def serve(host: str, port: int, auth_token: str) -> None:
    codec = FrameCodec()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(8)
        actual_port = server.getsockname()[1]
        print(f"READY {host}:{actual_port}", flush=True)

        running = True
        while running:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(5.0)
                buf = bytearray()
                try:
                    while True:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        frames = codec.drain(buf)
                        if not frames:
                            continue
                        req = frames[0]
                        token = str(req.header.get("token", ""))
                        if not hmac.compare_digest(token, auth_token):
                            conn.sendall(codec.encode(Frame({"error": "unauthorized"})))
                            break
                        op = req.header.get("op")
                        if op == "inventory":
                            conn.sendall(codec.encode(Frame({"ok": True, "devices": discover_devices()})))
                        elif op == "shutdown":
                            conn.sendall(codec.encode(Frame({"ok": True, "stopping": True})))
                            running = False
                        else:
                            conn.sendall(codec.encode(Frame({"error": f"unknown op: {op}"})))
                        break
                except (OSError, ValueError):
                    pass


if __name__ == "__main__":
    token = os.environ.get("RIGMESH_WORKER_TOKEN", "")
    if not token:
        sys.exit("RIGMESH_WORKER_TOKEN is required.")
    port = int(os.environ.get("RIGMESH_WORKER_PORT", "0"))
    serve("127.0.0.1", port, token)
