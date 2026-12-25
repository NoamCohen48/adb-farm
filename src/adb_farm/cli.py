"""Use network devices that need different adb keys from one normal adb server.

adb-farm connect --key ~/.android/farm-a.key HOST:PORT
adb-farm list
adb-farm disconnect HOST:PORT

`connect` starts a small local relay that answers the device's key check with
the given key, then runs `adb connect` on the relay. After the check it only
copies bytes. HOST:PORT is what you would normally give to `adb connect`.
KEY.pub must sit next to KEY.
"""

import argparse
import asyncio
import hashlib
import json
import os
import signal
import struct
import subprocess
import sys
import time
from importlib.metadata import version
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, utils

CNXN, AUTH, STLS = (int.from_bytes(c, "little") for c in (b"CNXN", b"AUTH", b"STLS"))
TOKEN, SIGNATURE, RSAPUBLICKEY = 1, 2, 3
MAX_HANDSHAKE_PAYLOAD = 1024 * 1024
STATE = Path(os.environ.get("XDG_RUNTIME_DIR") or Path.home() / ".cache") / "adb-farm"


def log(*args):
    print(time.strftime("%H:%M:%S"), *args, file=sys.stderr, flush=True)


async def read_packet(reader):
    header = await reader.readexactly(24)
    cmd, arg0, arg1, length, _, magic = struct.unpack("<6I", header)
    if magic != cmd ^ 0xFFFFFFFF or length > MAX_HANDSHAKE_PAYLOAD:
        raise ValueError("not an adb connection")
    return cmd, arg0, arg1, header + await reader.readexactly(length)


def packet(cmd, arg0, arg1, data):
    return struct.pack("<6I", cmd, arg0, arg1, len(data), sum(data) & 0xFFFFFFFF, cmd ^ 0xFFFFFFFF) + data


async def pump(reader, writer):
    while data := await reader.read(256 * 1024):
        writer.write(data)
        await writer.drain()


async def authenticate(reader, writer, key, public):
    """Answer the device's key check; return its CNXN packet."""
    attempts = 0
    while True:
        cmd, arg0, _, raw = await read_packet(reader)
        if cmd == CNXN:
            return raw
        if cmd == STLS:
            raise ValueError("device uses TLS wireless debugging, which this relay does not support")
        if cmd != AUTH or arg0 != TOKEN:
            raise ValueError(f"unexpected packet {cmd:#x} during key check")
        attempts += 1
        if attempts == 1:
            # adb signs the token as if it were already a SHA-1 digest.
            sig = key.sign(raw[24:], padding.PKCS1v15(), utils.Prehashed(hashes.SHA1()))
            writer.write(packet(AUTH, SIGNATURE, 0, sig))
        elif attempts == 2:
            log("signature not enough, offering public key")
            writer.write(packet(AUTH, RSAPUBLICKEY, 0, public))
        else:
            raise ValueError("device rejected this key")
        await writer.drain()


async def relay(port, target, key_path):
    key = serialization.load_pem_private_key(key_path.read_bytes(), None)
    public = Path(f"{key_path}.pub").read_bytes().strip() + b"\0"
    host, _, device_port = target.rpartition(":")

    async def handle(local_r, local_w):
        remote_w = None
        try:
            _, _, _, hello = await read_packet(local_r)
            remote_r, remote_w = await asyncio.wait_for(asyncio.open_connection(host.strip("[]"), int(device_port)), 10)
            remote_w.write(hello)
            await remote_w.drain()
            local_w.write(await authenticate(remote_r, remote_w, key, public))
            log("connected to", target)
            pumps = [asyncio.create_task(pump(local_r, remote_w)), asyncio.create_task(pump(remote_r, local_w))]
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            for task in pumps:
                task.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
            log("disconnected from", target)
        except asyncio.IncompleteReadError:
            log(target, "closed the connection during the key check (key not accepted?)")
            await asyncio.sleep(2)  # adb retries at once; do not hammer the farm
        except (OSError, ValueError, asyncio.TimeoutError) as error:
            log(target, "failed:", error or type(error).__name__)
            await asyncio.sleep(2)
        finally:
            for writer in (local_w, remote_w):
                if writer:
                    writer.close()

    # Loopback only: anyone who reaches this port can use the device.
    server = await asyncio.start_server(handle, "127.0.0.1", port)
    log(f"relay 127.0.0.1:{port} -> {target}")
    async with server:
        await server.serve_forever()


def port_for(target):
    """Same device, same local port, so its serial stays stable."""
    return 20000 + int(hashlib.sha256(target.encode()).hexdigest(), 16) % 10000


def state_file(target):
    return STATE / f"{port_for(target)}.json"


def alive(info):
    try:
        return b"adb_farm\0_relay" in Path(f"/proc/{info['pid']}/cmdline").read_bytes()
    except OSError:
        return False


def load(target):
    try:
        info = json.loads(state_file(target).read_text())
    except (OSError, ValueError):
        return None
    if info["target"] != target:
        sys.exit(f"local port {port_for(target)} is already used for {info['target']}")
    return info


def stop(target):
    if not (info := load(target)):
        return False
    subprocess.run(["adb", "disconnect", f"127.0.0.1:{port_for(target)}"], check=False, capture_output=True)
    if alive(info):
        os.kill(info["pid"], signal.SIGTERM)
        while alive(info):
            time.sleep(0.05)
    state_file(target).unlink(missing_ok=True)
    return True


def connect(target, key_path):
    if not target.rpartition(":")[2].isdigit() or ":" not in target:
        sys.exit("target must be HOST:PORT")
    for path in (key_path, Path(f"{key_path}.pub")):
        if not path.is_file():
            sys.exit(f"missing {path}")
    stop(target)
    STATE.mkdir(parents=True, exist_ok=True)
    port, serial = port_for(target), f"127.0.0.1:{port_for(target)}"
    log_path = STATE / f"{port}.log"
    with log_path.open("w") as out:
        process = subprocess.Popen(
            [sys.executable, "-m", "adb_farm", "_relay", str(port), target, str(key_path)],
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=out,
            start_new_session=True,
        )
    state_file(target).write_text(json.dumps({"pid": process.pid, "target": target, "key": str(key_path)}))
    while "relay 127" not in log_path.read_text():
        if process.poll() is not None:
            state_file(target).unlink()
            sys.exit(log_path.read_text())
        time.sleep(0.05)
    result = subprocess.run(["adb", "connect", serial], check=False, capture_output=True, text=True)
    if "connected to" not in result.stdout or "failed" in result.stdout:
        print(*log_path.read_text().splitlines()[-1:], file=sys.stderr)
        stop(target)
        sys.exit((result.stdout + result.stderr).strip())
    print(f"{serial}  ->  {target}")


def main():
    parser = argparse.ArgumentParser(
        prog="adb-farm", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {version('adb-farm')}")
    commands = parser.add_subparsers(dest="command", required=True)
    add = commands.add_parser("connect")
    add.add_argument("--key", required=True, type=lambda p: Path(p).expanduser().absolute())
    add.add_argument("target")
    commands.add_parser("disconnect").add_argument("target")
    commands.add_parser("list")
    if sys.argv[1:2] == ["_relay"]:
        asyncio.run(relay(int(sys.argv[2]), sys.argv[3], Path(sys.argv[4])))
        return
    args = parser.parse_args()
    if args.command == "connect":
        connect(args.target, args.key)
    elif args.command == "disconnect":
        if not stop(args.target):
            sys.exit("not connected")
    else:
        for path in sorted(STATE.glob("*.json")):
            info = json.loads(path.read_text())
            print(
                f"127.0.0.1:{path.stem}  ->  {info['target']}  key={info['key']}"
                + ("" if alive(info) else "  (stopped)")
            )
