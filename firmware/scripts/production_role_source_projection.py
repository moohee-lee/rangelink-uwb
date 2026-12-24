#!/usr/bin/env python3
"""Apply the production-library source projection before dependency build.

PlatformIO's library manifest is intentionally role-neutral.  The Role-3
artifact, however, must not even compile the dedicated Role-1 migration or
Role-2 rescue translation units.  This pre-SCons hook narrows the source
filter on the original ``rangelink_production`` library builder; the build
contract independently checks the resulting compile-command source paths.

The hook must bind to the *live* library-builder class.  SCons loads builder
tools listed in ``toolpath`` with
``importlib.util.spec_from_file_location(<bare tool name>, path)`` and registers
them in ``sys.modules`` under that bare name, so the class the build actually
instantiates lives in ``sys.modules["piolib"]``.  Importing the same file as
``platformio.builder.tools.piolib`` executes it a second time and yields an
independent class object: patching that copy leaves the build completely
unprojected while every local check still looks correct.  That is exactly how a
Role-1 image silently compiled the Role-3 v5 operational units.  Resolution is
therefore restricted to modules already loaded from PlatformIO's own
``piolib.py``, and the hook fails closed when no such module is present.

``platformio/builder/main.py`` creates the default environment with the
``piolib`` tool before it evaluates ``pre:`` extra scripts, so the live module is
always loaded by the time this hook runs.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any


class ProductionRoleSourceProjectionError(RuntimeError):
    """Raised when the audited PlatformIO library seam is not exact."""


ROLE1_ONLY_LIBRARY_SOURCES = (
    "platform_role1_migration_boot_reconciler.cpp",
    "platform_role1_migration_continuation.cpp",
    "platform_role1_migration_journal.cpp",
    "platform_role1_migration_subsystem.cpp",
    "platform_role1_migration_transport.cpp",
    "platform_role1_cutover_parking_adapter.cpp",
    "platform_role1_rescue_installer.cpp",
    "role1_cutover_parking_orchestrator.cpp",
    "role1_cutover_parking_request_store.cpp",
    "role1_migration_exact_write_pump.cpp",
    "role1_migration_frames.cpp",
    "role1_migration_runtime.cpp",
    "role1_migration_transport_journal.cpp",
    "role1_migration_transport_service.cpp",
    "role1_replay_floor_catchup.cpp",
    "trusted_role1_migration_plan.cpp",
)

ROLE2_ONLY_LIBRARY_SOURCES = (
    "platform_rescue_ota.cpp",
    "platform_rescue_service.cpp",
    "platform_rescue_transport.cpp",
    "rescue_discovery_scope.cpp",
    "rescue_ota_session.cpp",
    "rescue_transport_binding.cpp",
)

ROLE3_ONLY_LIBRARY_SOURCES = (
    "platform_v5_operational_boot.cpp",
    "platform_v5_operational_owner.cpp",
    "v5_active_publication.cpp",
)

ROLE3_FORBIDDEN_LIBRARY_SOURCES = (
    *ROLE1_ONLY_LIBRARY_SOURCES,
    *ROLE2_ONLY_LIBRARY_SOURCES,
)

PRODUCTION_ENVIRONMENTS = frozenset(
    {
        "rangelink_production",
        "rangelink_production_rescue",
        "rangelink_production_v5",
    }
)


def source_filter_for_environment(environment: str) -> str:
    if environment not in PRODUCTION_ENVIRONMENTS:
        raise ProductionRoleSourceProjectionError(
            f"unsupported production environment: {environment}"
        )
    role3_exclusions = (
        "-<platform_v5_*.cpp>",
        "-<v5_active_publication.cpp>",
    )
    if environment == "rangelink_production":
        return " ".join(("+<*>", *role3_exclusions))
    exclusions = (
        "-<role1_*.cpp>",
        "-<platform_role1_*.cpp>",
        "-<trusted_role1_migration_plan.cpp>",
    )
    if environment == "rangelink_production_rescue":
        return " ".join(("+<*>", *exclusions, *role3_exclusions))
    return " ".join(
        (
            "+<*>",
            *exclusions,
            "-<platform_rescue_*.cpp>",
            "-<rescue_*.cpp>",
        )
    )


def install_source_projection(env: Any, library_builder_class: type) -> None:
    environment = str(env.subst("$PIOENV"))
    selected_filter = source_filter_for_environment(environment)
    project_directory = Path(str(env.subst("$PROJECT_DIR")))
    expected_library = os.path.realpath(
        project_directory / "lib" / "rangelink_production"
    )
    if not os.path.isdir(expected_library):
        raise ProductionRoleSourceProjectionError(
            "rangelink_production library directory is unavailable"
        )

    existing = getattr(
        library_builder_class, "_rangelink_role_source_projection", None
    )
    identity = (expected_library, selected_filter)
    if existing is not None:
        if existing != identity:
            raise ProductionRoleSourceProjectionError(
                "conflicting production source projection is already installed"
            )
        return

    original_property = getattr(library_builder_class, "src_filter", None)
    if not isinstance(original_property, property) or original_property.fget is None:
        raise ProductionRoleSourceProjectionError(
            "pinned PlatformIO library src_filter seam is unavailable"
        )
    original_getter = original_property.fget

    def projected_src_filter(builder: Any) -> Any:
        original = original_getter(builder)
        if os.path.realpath(str(builder.path)) != expected_library:
            return original
        manifest = getattr(builder, "_manifest", None)
        if not isinstance(manifest, dict) or manifest.get("name") != (
            "rangelink_production"
        ):
            raise ProductionRoleSourceProjectionError(
                "production library manifest identity is invalid"
            )
        build = manifest.get("build")
        if not isinstance(build, dict) or build.get("srcFilter") != "+<*>":
            raise ProductionRoleSourceProjectionError(
                "production library baseline source filter is not exact"
            )
        return selected_filter

    library_builder_class.src_filter = property(
        projected_src_filter,
        original_property.fset,
        original_property.fdel,
        original_property.__doc__,
    )
    setattr(
        library_builder_class,
        "_rangelink_role_source_projection",
        identity,
    )


PIOLIB_TOOL_RELATIVE_PATH = ("builder", "tools", "piolib.py")
LIBRARY_BUILDER_CLASS_NAME = "PlatformIOLibBuilder"


def piolib_source_path() -> str:
    """Return the real path of the running PlatformIO installation's piolib."""

    # Imported lazily so the pure unit tests never require PlatformIO.
    import platformio

    package_root = os.path.dirname(os.path.abspath(platformio.__file__))
    return os.path.realpath(os.path.join(package_root, *PIOLIB_TOOL_RELATIVE_PATH))


def live_library_builder_classes(
    modules: Any = None, expected_source: str | None = None
) -> tuple[type, ...]:
    """Return every already-loaded PlatformIO library-builder class object.

    Only modules present in ``sys.modules`` are considered and each must have
    been loaded from the exact ``piolib.py`` of the running PlatformIO install.
    Nothing is imported here: importing would create the very duplicate class
    object that made this projection ineffective.
    """

    if expected_source is None:
        expected_source = piolib_source_path()
    if modules is None:
        modules = sys.modules
    resolved: list[type] = []
    for module in list(modules.values()):
        if module is None:
            continue
        origin = getattr(module, "__file__", None)
        if not isinstance(origin, str) or not origin:
            continue
        try:
            if os.path.realpath(origin) != expected_source:
                continue
        except OSError:
            continue
        candidate = getattr(module, LIBRARY_BUILDER_CLASS_NAME, None)
        if not isinstance(candidate, type):
            continue
        if not any(candidate is seen for seen in resolved):
            resolved.append(candidate)
    return tuple(resolved)


def _projection_probe(library_builder_class: type, library_path: str) -> Any:
    """Build a bounded stand-in used only to read back the installed filter."""

    probe = object.__new__(library_builder_class)
    # These are the exact attributes PlatformIO's own getter reads.  If the
    # upstream seam ever changes, the read-back below fails closed instead of
    # reporting an unverified projection.
    probe.path = library_path
    probe._manifest = {
        "name": "rangelink_production",
        "build": {"srcFilter": "+<*>"},
    }
    probe.env = {"SRC_FILTER": None}
    return probe


def verify_source_projection(env: Any, library_builder_classes: tuple[type, ...]) -> None:
    """Prove the projection is observable on every class the build can use."""

    if not library_builder_classes:
        raise ProductionRoleSourceProjectionError(
            "no live PlatformIO library builder class was projected"
        )
    environment = str(env.subst("$PIOENV"))
    expected_filter = source_filter_for_environment(environment)
    project_directory = Path(str(env.subst("$PROJECT_DIR")))
    expected_library = os.path.realpath(
        project_directory / "lib" / "rangelink_production"
    )
    for library_builder_class in library_builder_classes:
        installed = library_builder_class.__dict__.get("src_filter")
        if not isinstance(installed, property) or installed.fget is None:
            raise ProductionRoleSourceProjectionError(
                "projected source filter is not installed on the live class"
            )
        observed = installed.fget(
            _projection_probe(library_builder_class, expected_library)
        )
        if observed != expected_filter:
            raise ProductionRoleSourceProjectionError(
                "live library builder does not report the projected source filter"
            )


def _install_from_scons(env: Any) -> None:
    # Bind to the class SCons already loaded.  A fresh import would create a
    # second module object whose class the build never instantiates, which is
    # the silent no-op this hook must never reintroduce.
    library_builder_classes = live_library_builder_classes()
    if not library_builder_classes:
        raise ProductionRoleSourceProjectionError(
            "PlatformIO library builder module is not loaded; the role source "
            "projection cannot bind to the class the build will instantiate"
        )
    for library_builder_class in library_builder_classes:
        install_source_projection(env, library_builder_class)
    verify_source_projection(env, library_builder_classes)


if "Import" in globals():  # pragma: no cover - executed by PlatformIO/SCons
    Import("env")  # type: ignore[name-defined]
    _install_from_scons(env)  # type: ignore[name-defined]
