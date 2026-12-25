# adb-farm

Use network Android devices that need **different adb keys** from one normal adb server. USB phones and devices from several farms all show up in `adb devices`, Android Studio and any other adb tool.

## Why

adb has one default key. `ADB_VENDOR_KEYS` can add more, but some farm software (such as [DeviceFarmer/STF](https://github.com/DeviceFarmer/adbkit/blob/HEAD/src/adb/tcpusb/socket.ts)) checks only the first signature and the default public key, so extra keys are rejected.

If every farm lets you register your own public key, register the same `~/.android/adbkey.pub` in all of them. You don't need this tool.

## Install

Needs Linux, Python 3.10+, `adb`, and [uv](https://docs.astral.sh/uv/).

```bash
uv tool install git+ssh://git@github.com/NoamCohen48/adb-farm@v0.1.0
```

Wheels are also attached to each [release](https://github.com/NoamCohen48/adb-farm/releases).

## Use

```bash
adb-farm connect --key ~/.android/farm-a.key HOST:PORT   # instead of: adb connect HOST:PORT
adb-farm connect --key ~/.android/farm-b.key HOST:PORT
adb devices
adb-farm list
adb-farm disconnect HOST:PORT
```

The public key must sit next to the private one, as `farm-a.key.pub`.

Each device appears as `127.0.0.1:2xxxx`. The port is derived from `HOST:PORT`, so it stays the same between connections. After `adb kill-server`, run `adb connect 127.0.0.1:2xxxx`. After a reboot, run `adb-farm connect` again.

## How it works

```text
                         ┌─ relay (key A) ── farm A device
Android Studio ─┐        │
adb CLI ────────┼─ adb ──┼─ relay (key B) ── farm B device
other tools ────┘ server │
                         └─ USB device (direct, default key)
```

`connect` starts a background relay on a local port and runs `adb connect` on it. The relay answers the device's key check with the given key, then only copies bytes.

## Limits

- While a device is connected, any program or user on your machine can use it through the local port. The relay listens only on `127.0.0.1`.
- Android 11+ wireless debugging with pairing codes (TLS) is not supported.
- The farm must give you an address that works with `adb connect`.

## Develop

```bash
uv run pytest
uv run ruff check && uv run ruff format
```

To release, set the version with `uv version X.Y.Z`, commit, then push a matching tag: `git tag vX.Y.Z && git push origin main vX.Y.Z`. CI tests it, builds it and publishes the GitHub release.
