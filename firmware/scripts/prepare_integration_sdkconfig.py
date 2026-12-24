#!/usr/bin/env python3
"""Apply runtime buffer/build settings without modifying a board identity kit."""

import argparse
import os
from pathlib import Path
import re
import tempfile


RUNTIME_MEMORY_KEYS = ("CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM",)
OPTIMIZATION_CHOICES = (
    "CONFIG_COMPILER_OPTIMIZATION_DEBUG", "CONFIG_COMPILER_OPTIMIZATION_SIZE",
    "CONFIG_COMPILER_OPTIMIZATION_PERF", "CONFIG_COMPILER_OPTIMIZATION_NONE",
    "CONFIG_COMPILER_OPTIMIZATION_LEVEL_DEBUG", "CONFIG_COMPILER_OPTIMIZATION_DEFAULT",
    "CONFIG_COMPILER_OPTIMIZATION_LEVEL_RELEASE", "CONFIG_OPTIMIZATION_LEVEL_DEBUG",
    "CONFIG_OPTIMIZATION_LEVEL_RELEASE",
)


def prepare_config(kit_defaults: str, runtime_defaults: str) -> str:
    output = kit_defaults
    for key in RUNTIME_MEMORY_KEYS:
        pattern = rf"^{re.escape(key)}=([0-9]+)$"
        values = re.findall(pattern, runtime_defaults, re.MULTILINE)
        if len(values) != 1 or not 1 <= int(values[0]) <= 64:
            raise ValueError(f"invalid runtime buffer setting: {key}")
        if len(re.findall(pattern, output, re.MULTILINE)) != 1:
            raise ValueError(f"missing or duplicate kit buffer setting: {key}")
        output = re.sub(pattern, f"{key}={values[0]}", output, flags=re.MULTILINE)
    if re.findall(r"^CONFIG_COMPILER_OPTIMIZATION_SIZE=(.+)$", runtime_defaults,
                  re.MULTILINE) != ["y"] or re.search(
                      r"^CONFIG_COMPILER_OPTIMIZATION_(?:DEBUG|PERF|NONE)=y$",
                      runtime_defaults, re.MULTILINE):
        raise ValueError("runtime framework must select size optimization")
    # Strip only the compiler choice and its legacy aliases. In particular,
    # assertion, security, identity and partition settings are untouched.
    keys = "(?:" + "|".join(map(re.escape, OPTIMIZATION_CHOICES)) + ")"
    output = re.sub(rf"^(?:{keys}=.*|# {keys} is not set)\n?", "", output,
                    flags=re.MULTILINE)
    output += ("" if output.endswith("\n") else "\n") + "CONFIG_COMPILER_OPTIMIZATION_SIZE=y\n"
    # Existing identity kits predate the TLS/BLE/UWB peak-memory fix. Apply
    # the same public-curve table policy as production without editing a kit.
    key = "CONFIG_MBEDTLS_ECP_FIXED_POINT_OPTIM"
    pattern = rf"^(?:{key}=.*|# {key} is not set)\n?"
    if (re.findall(rf"^{key}=(.+)$", runtime_defaults, re.MULTILINE) != ["y"]
            or len(re.findall(pattern, runtime_defaults, re.MULTILINE)) != 1):
        raise ValueError("runtime elliptic-curve tables must use flash")
    if len(re.findall(pattern, output, re.MULTILINE)) > 1:
        raise ValueError("ambiguous kit elliptic-curve table setting")
    output = re.sub(pattern, "", output, flags=re.MULTILINE)
    output += f"{key}=y\n"
    key = "CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN"
    pattern = rf"^(?:{key}=.*|# {key} is not set)\n?"
    if (re.findall(rf"^{key}=(.+)$", runtime_defaults, re.MULTILINE) != ["2048"]
            or len(re.findall(pattern, runtime_defaults, re.MULTILINE)) != 1):
        raise ValueError("runtime TLS writes must use 2048-byte records")
    if len(re.findall(pattern, output, re.MULTILINE)) > 1:
        raise ValueError("ambiguous kit TLS output buffer setting")
    output = re.sub(pattern, "", output, flags=re.MULTILINE)
    output += f"{key}=2048\n"
    # Identity kits can predate the LAN timing settings. Apply both together
    # so the generated build uses the same slow-timer units as the board.
    for key, expected in (("CONFIG_LWIP_TCP_TMR_INTERVAL", "50"), ("CONFIG_LWIP_TCP_RTO_TIME", "500")):
        pattern = rf"^(?:{key}=.*|# {key} is not set)\n?"
        if (re.findall(rf"^{key}=(.+)$", runtime_defaults, re.MULTILINE) != [expected]
                or len(re.findall(pattern, runtime_defaults, re.MULTILINE)) != 1):
            raise ValueError(f"invalid runtime TCP timing: {key}")
        if len(re.findall(pattern, output, re.MULTILINE)) > 1:
            raise ValueError(f"ambiguous kit TCP timing: {key}")
        output = re.sub(pattern, "", output, flags=re.MULTILINE)
        output += f"{key}={expected}\n"
    # Older identity kits used the ESP32 framework's 160 MHz default.
    frequency = "CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ_240=y"
    if runtime_defaults.splitlines().count(frequency) != 1:
        raise ValueError("missing runtime radio CPU frequency")
    output = re.sub(r"^(?:# )?CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ(?:_\d+)?(?:=.*| is not set)\n?",
                    "", output, flags=re.MULTILINE)
    return output + frequency + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kit-defaults", type=Path, required=True)
    parser.add_argument("--runtime-defaults", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve() in {args.kit_defaults.resolve(), args.runtime_defaults.resolve()}:
        parser.error("output must not overwrite kit or runtime defaults")
    value = prepare_config(args.kit_defaults.read_text(), args.runtime_defaults.read_text())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.output.is_symlink():
        parser.error("output must not be a symlink")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=args.output.parent,
                                         prefix=".sdkconfig-", delete=False) as output:
            temporary = Path(output.name)
            output.write(value)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, args.output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
