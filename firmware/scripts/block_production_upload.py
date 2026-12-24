"""Fail before any local production upload/erase target can touch hardware.

The production image enables release Flash Encryption and Secure Boot v2.  A
normal PlatformIO upload could irreversibly consume eFuses on first boot, while
the repository intentionally contains neither signing keys nor a factory flash
authorization.  Factory provisioning therefore uses a separately reviewed,
signed artifact flow; this environment remains build-only.
"""

Import("env")  # type: ignore[name-defined]  # Provided by PlatformIO/SCons.

from SCons.Script import COMMAND_LINE_TARGETS


_MUTATING_TARGETS = {
    "erase",
    "erase_flash",
    "program",
    "upload",
    "uploadfs",
    "uploadfsota",
}

requested = {str(target).lower() for target in COMMAND_LINE_TARGETS}
blocked = sorted(requested & _MUTATING_TARGETS)
if blocked:
    print(
        "ERROR: rangelink_production is build-only; blocked hardware target(s): "
        + ", ".join(blocked)
    )
    print(
        "Use the separately approved factory signing/provisioning flow; "
        "PlatformIO is not authorized to burn or alter eFuses."
    )
    env.Exit(1)
