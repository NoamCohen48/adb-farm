"""Run the CLI against a fake farm that checks keys the way DeviceFarmer/STF does."""

import os
import socket
import struct
import subprocess
import sys
import threading

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from adb_farm.cli import AUTH, CNXN, RSAPUBLICKEY, SIGNATURE, STLS, TOKEN, packet, port_for

BANNER = packet(CNXN, 0x01000001, 4096, b"device::fake")
HELLO = packet(CNXN, 0x01000001, 4096, b"host::")

# Stands in for adb: "connect" does the handshake a real adb server would do.
FAKE_ADB = f"""#!{sys.executable}
import socket, sys
if sys.argv[1] == "connect":
    host, port = sys.argv[2].split(":")
    with socket.create_connection((host, int(port)), 10) as s:
        s.sendall({HELLO!r})
        ok = s.recv(4) == b"CNXN"
    print("connected to" if ok else "failed to connect to", sys.argv[2])
"""


def read_packet(stream):
    header = stream.read(24)
    if len(header) < 24:
        raise EOFError
    cmd, arg0, _, length, _, _ = struct.unpack("<6I", header)
    return cmd, arg0, stream.read(length)


class Farm:
    def __init__(self, key, name, tls=False):
        self.key, self.name, self.tls = key, name, tls
        self.server = socket.create_server(("127.0.0.1", 0))
        self.target = f"127.0.0.1:{self.server.getsockname()[1]}"
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, conn):
        with conn, conn.makefile("rb") as stream:
            try:
                assert read_packet(stream)[0] == CNXN
                if self.tls:
                    conn.sendall(packet(STLS, 0x01000000, 0, b""))
                    stream.read()
                    return
                token, signature = os.urandom(20), None
                while True:
                    conn.sendall(packet(AUTH, TOKEN, 0, token))
                    cmd, kind, data = read_packet(stream)
                    assert cmd == AUTH
                    if kind == SIGNATURE:
                        signature = signature or data
                    elif kind == RSAPUBLICKEY:
                        break
                assert data == self.name.encode() + b"\0"
                self.key.public_key().verify(signature, token, padding.PKCS1v15(), utils.Prehashed(hashes.SHA1()))
                conn.sendall(BANNER)
                while data := conn.recv(65536):
                    conn.sendall(data)
            except (EOFError, OSError, AssertionError, InvalidSignature):
                pass


@pytest.fixture
def env(tmp_path):
    adb = tmp_path / "bin" / "adb"
    adb.parent.mkdir()
    adb.write_text(FAKE_ADB)
    adb.chmod(0o755)
    (tmp_path / "run").mkdir()
    return {**os.environ, "PATH": f"{adb.parent}:{os.environ['PATH']}", "XDG_RUNTIME_DIR": str(tmp_path / "run")}


@pytest.fixture
def cli(env):
    def run(*args):
        return subprocess.run(
            [sys.executable, "-m", "adb_farm", *map(str, args)],
            env=env,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )

    yield run
    for line in run("list").stdout.splitlines():
        run("disconnect", line.split()[2])


@pytest.fixture
def make_farm(tmp_path):
    farms = []

    def make(name, **options):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        path = tmp_path / name
        path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        (tmp_path / f"{name}.pub").write_text(f"{name}\n")
        farms.append(Farm(key, name, **options))
        return farms[-1], path

    yield make
    for farm in farms:
        farm.server.close()


def test_two_farms_with_different_keys(cli, make_farm):
    farms = [make_farm("a"), make_farm("b")]
    for farm, key in farms:
        result = cli("connect", "--key", key, farm.target)
        assert result.returncode == 0, result.stderr
    assert len(cli("list").stdout.splitlines()) == 2

    payload = os.urandom(3_000_000)
    for farm, _ in farms:
        with socket.create_connection(("127.0.0.1", port_for(farm.target)), 10) as conn:
            conn.sendall(HELLO)
            with conn.makefile("rb") as stream:
                assert stream.read(len(BANNER)) == BANNER
                threading.Thread(target=conn.sendall, args=(payload,), daemon=True).start()
                assert stream.read(len(payload)) == payload

    for farm, _ in farms:
        assert cli("disconnect", farm.target).returncode == 0
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", port_for(farm.target)), 1)
    assert cli("list").stdout == ""


def test_wrong_key_fails_and_cleans_up(cli, make_farm):
    farm, _ = make_farm("a")
    _, wrong_key = make_farm("b")
    result = cli("connect", "--key", wrong_key, farm.target)
    assert result.returncode != 0
    assert "key not accepted" in result.stderr
    assert cli("list").stdout == ""


def test_tls_device_is_reported(cli, make_farm):
    farm, key = make_farm("a", tls=True)
    result = cli("connect", "--key", key, farm.target)
    assert result.returncode != 0
    assert "TLS wireless debugging" in result.stderr


def test_missing_public_key(cli, make_farm):
    farm, key = make_farm("a")
    key.with_name("a.pub").unlink()
    result = cli("connect", "--key", key, farm.target)
    assert result.returncode != 0
    assert "a.pub" in result.stderr
