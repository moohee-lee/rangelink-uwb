from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
import zlib
from pathlib import Path
from unittest import mock


SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
TEST_DIR = Path(__file__).resolve().parent
if str(TEST_DIR) not in sys.path:
    sys.path.insert(0, str(TEST_DIR))

import production_build_contract as build_contract  # noqa: E402
from scons_execution_trace_consumer import (  # noqa: E402
    ValidatedStaticProjectionAuthority,
)
import check_build_flash_layout as flash_layout  # noqa: E402
import create_production_scons_phase_contract as phase_contract  # noqa: E402
import factory_release_binding as factory_binding  # noqa: E402
import ota_release_common as ota_common  # noqa: E402
from ota_release_common import (  # noqa: E402
    OtaReleaseError,
    canonical_json,
    factory_policy_record,
    load_build_evidence,
    parse_release_spec,
)
from production_build_contract import (  # noqa: E402
    BUILD_NINJA_MAX_BYTES,
    BUILD_OUTPUT_FILES,
    BOOTSTRAP_SOURCE_FILES,
    FORBIDDEN_PRODUCTION_MACROS,
    ProductionBuildContractError,
    TOOLCHAIN_PACKAGES,
    audit_build_root_digest,
    audit_build_root_checkpoint,
    capture_build_context,
    configure_build_inputs,
    validate_build_artifact,
    verify_bootstrap_sources,
)
from trust_anchor_fixture import (  # noqa: E402
    TEST_FACTORY_IDENTITY_AUTHORITY,
    TEST_PRODUCT_TRUST_ANCHOR,
)


PRODUCT = bytes.fromhex("524c320045535033325752564457334b")
PRODUCTION_PUBLICATION_AUTHORITY_ENVIRONMENT = (
    "RANGELINK_ROLE1_RELEASE_SPEC",
    "RANGELINK_ROLE2_RELEASE_SPEC",
    "RANGELINK_ROLE3_RELEASE_SPEC",
    "RANGELINK_ROLE1_OUTPUT_DIR",
    "RANGELINK_ROLE2_OUTPUT_DIR",
    "RANGELINK_ROLE3_OUTPUT_DIR",
    "RANGELINK_TRIAD_RECEIPT_OUTPUT",
)


def _environment_without_publication_authority() -> dict[str, str]:
    environment = os.environ.copy()
    for name in PRODUCTION_PUBLICATION_AUTHORITY_ENVIRONMENT:
        environment.pop(name, None)
    return environment


def _write(path: Path, value: bytes | str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(value, str):
        value = value.encode("utf-8")
    path.write_bytes(value)
    os.chmod(path, mode)


def _git(repository: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repository), *arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(completed.stderr.decode("utf-8", "replace"))
    return completed.stdout.decode("utf-8").strip()


def rlic(*, software: int = 9, secure: int = 3, role: int = 1) -> bytes:
    value = bytearray(64)
    value[:4] = b"RLIC"
    struct.pack_into(">H", value, 4, 1)
    struct.pack_into(">H", value, 6, 64)
    value[8] = role
    struct.pack_into(">H", value, 10, 5)
    struct.pack_into(">H", value, 12, 4)
    struct.pack_into(">H", value, 14, 1)
    struct.pack_into(">H", value, 16, 1)
    struct.pack_into(">I", value, 18, 0)
    struct.pack_into(">I", value, 22, 0x18 if role == 1 else 0x38)
    struct.pack_into(">Q", value, 26, software)
    struct.pack_into(">I", value, 34, secure)
    value[38:54] = PRODUCT
    return bytes(value)


def canonical_boot_app0() -> bytes:
    value = bytearray(b"\xff" * 0x2000)
    for index, sequence in enumerate((1, 0)):
        crc = zlib.crc32(struct.pack("<I", sequence), 0xFFFFFFFF) & 0xFFFFFFFF
        build_contract.OTA_SELECT_ENTRY.pack_into(
            value,
            index * 0x1000,
            sequence,
            b"\xff" * 20,
            0xFFFFFFFF,
            crc,
        )
    return bytes(value)


def canonical_partition_table() -> bytes:
    entries = b"".join(
        build_contract.PARTITION_ENTRY.pack(
            build_contract.PARTITION_MAGIC,
            entry_type,
            subtype,
            offset,
            size,
            label.encode("ascii").ljust(16, b"\x00"),
            flags,
        )
        for entry_type, subtype, offset, size, label, flags in
        build_contract.CANONICAL_PARTITIONS
    )
    return (
        entries
        + build_contract.PARTITION_MD5_MAGIC
        + hashlib.md5(entries, usedforsecurity=False).digest()
    ).ljust(build_contract.PARTITION_TABLE_SIZE, b"\xff")


def esp_image(*, app_secure: int = 3, contract: bytes | None = None) -> bytes:
    contract = contract if contract is not None else rlic(secure=app_secure)
    header = bytearray(24)
    header[0] = 0xE9
    header[1] = 1
    struct.pack_into("<H", header, 12, 0)
    header[23] = 1
    segment = bytearray(1280)
    struct.pack_into("<I", segment, 0, 0xABCD5432)
    struct.pack_into("<I", segment, 4, app_secure)
    segment[320 : 320 + len(contract)] = contract
    trust_descriptor = TEST_PRODUCT_TRUST_ANCHOR.descriptor()
    segment[640 : 640 + len(trust_descriptor)] = trust_descriptor
    value = bytearray(header + struct.pack("<II", 0x3F400020, len(segment)) + segment)
    checksum = 0xEF
    for byte in segment:
        checksum ^= byte
    checksum_offset = ((len(value) + 1 + 15) // 16) * 16 - 1
    value.extend(b"\x00" * (checksum_offset + 1 - len(value)))
    value[checksum_offset] = checksum
    value.extend(hashlib.sha256(value).digest())
    return bytes(value)


def tampered_valid_esp_image() -> bytes:
    value = bytearray(esp_image())
    segment_offset = 24 + 8
    value[segment_offset + 100] ^= 0x01
    segment_length = struct.unpack_from("<I", value, 28)[0]
    checksum_offset = ((segment_offset + segment_length + 1 + 15) // 16) * 16 - 1
    checksum = 0xEF
    for byte in value[segment_offset : segment_offset + segment_length]:
        checksum ^= byte
    value[checksum_offset] = checksum
    value[checksum_offset + 1 : checksum_offset + 33] = hashlib.sha256(
        value[: checksum_offset + 1]
    ).digest()
    return bytes(value)


def encode_loop_stack_body(value: int, shift: int | None = None) -> bytes:
    """Encode `entry a1,32; movi.n a2,imm; slli a2,a2,sa; retw.n`.

    GCC emits whichever (imm, sa) pair is cheapest for the requested constant,
    which for a power of two is the largest encodable shift.  The fixture
    mirrors that choice by default and lets a test pin the other pair, so the
    gate has to decode both operands instead of matching one byte string.

    MOVI.N is RI7 with op0=0xC: byte 3 is 0x0C (imm7[6:4]=0) and byte 4 is
    `imm7[3:0] << 4 | target-AR`.  SLLI is RRR with op0=0/op1=1/op2=0b000x:
    byte 5 is `t << 4 | op0`, byte 6 is `r << 4 | s`, byte 7 is
    `op2 << 4 | op1`, and the shift amount is `32 - (op2[0]:t)`.
    """

    if shift is None:
        shift = max(
            (
                candidate
                for candidate in range(1, 32)
                if (value >> candidate) <= 0x0F
                and (value >> candidate) << candidate == value
            ),
            default=None,
        )
    if (
        shift is None
        or not 1 <= shift <= 31
        or value < 0
        or (value >> shift) > 0x0F
        or (value >> shift) << shift != value
    ):
        raise ValueError("fixture loop stack return value is not encodable")
    immediate = value >> shift
    shift_encoding = 32 - shift
    return (
        bytes.fromhex("3641000c")
        + bytes(
            [
                (immediate << 4) | 0x02,
                (shift_encoding & 0x0F) << 4,
                0x22,
                (((shift_encoding >> 4) & 0x01) << 4) | 0x01,
            ]
        )
        + bytes.fromhex("1df0")
    )


def elf_image(
    contract: bytes | None = None,
    extra: bytes = b"",
    *,
    debug_extra: bytes = b"",
    defined_symbols: tuple[str, ...] = ("app_main",),
    include_loop_stack_symbol: bool = True,
    loop_stack_return_value: int = 16384,
    loop_stack_shift: int | None = None,
    loop_stack_body_override: bytes | None = None,
    symbol_overrides: dict[str, tuple[int, int]] | None = None,
    dram_data_size: int = 0x6088,
    dram_bss_size: int = 0x14618,
    dram_alignment_padding: int = 0,
    iram_data_type: int = build_contract.SHT_PROGBITS,
    iram_data_address: int = 0x40099F98,
    iram_data_size: int = 0,
    iram_data_flags: int = build_contract.SHF_WRITE,
    unknown_allocated_section: bool = False,
) -> bytes:
    loop_stack_symbol = "_Z27getArduinoLoopTaskStackSizev"
    if include_loop_stack_symbol and loop_stack_symbol not in defined_symbols:
        defined_symbols = (*defined_symbols, loop_stack_symbol)
    symbol_overrides = symbol_overrides or {}
    dram_data_end = 0x3FFBDB5C + 4 + dram_data_size
    dram_bss_address = dram_data_end + dram_alignment_padding
    dram_end = dram_bss_address + dram_bss_size
    contract = contract if contract is not None else rlic()
    memory_sections = {
        ".iram0.vectors": (
            build_contract.SHT_PROGBITS, 0x40080000, 0x404,
            build_contract.SHF_ALLOC,
        ),
        ".iram0.text": (
            build_contract.SHT_PROGBITS, 0x40080404, 0x19B93,
            build_contract.SHF_ALLOC | build_contract.SHF_EXECINSTR,
        ),
        ".dram0.data": (
            build_contract.SHT_PROGBITS, 0x3FFBDB60, dram_data_size,
            build_contract.SHF_ALLOC,
        ),
        ".noinit": (
            build_contract.SHT_NOBITS, dram_data_end, 0,
            build_contract.SHF_ALLOC,
        ),
        ".dram0.bss": (
            build_contract.SHT_NOBITS, dram_bss_address, dram_bss_size,
            build_contract.SHF_ALLOC,
        ),
        ".iram0.text_end": (
            build_contract.SHT_NOBITS, 0x40099F97, 1,
            build_contract.SHF_ALLOC,
        ),
        ".iram0.data": (
            iram_data_type, iram_data_address, iram_data_size, iram_data_flags,
        ),
        ".iram0.bss": (
            build_contract.SHT_PROGBITS, 0x40099F98, 0,
            build_contract.SHF_WRITE,
        ),
        ".dram0.heap_start": (
            build_contract.SHT_PROGBITS, dram_end, 0,
            build_contract.SHF_WRITE,
        ),
    }
    if unknown_allocated_section:
        memory_sections[".rangelink.unknown_dram"] = (
            build_contract.SHT_PROGBITS,
            0x3FFD7000,
            4,
            build_contract.SHF_ALLOC | build_contract.SHF_WRITE,
        )
    strings = (
        b"\x00.shstrtab\x00.flash.appdesc\x00.flash.rodata\x00.flash.text\x00"
        b".debug_info\x00.symtab\x00.strtab\x00"
        + b"".join(name.encode("ascii") + b"\x00" for name in memory_sections)
    )
    name_offsets = {
        name: strings.index(name.encode("ascii"))
        for name in (
            ".shstrtab",
            ".flash.appdesc",
            ".flash.rodata",
            ".flash.text",
            ".debug_info",
            ".symtab",
            ".strtab",
            *memory_sections,
        )
    }
    header_size = build_contract.ELF32_HEADER.size
    program_count = 2
    strings_offset = header_size + program_count * build_contract.ELF32_PROGRAM.size
    appdesc_offset = strings_offset + len(strings)
    appdesc = b"A" * 16
    rodata_offset = appdesc_offset + len(appdesc)
    rodata = contract + TEST_PRODUCT_TRUST_ANCHOR.descriptor() + extra
    text_offset = rodata_offset + len(rodata)
    text = b"T" * 16
    debug_offset = text_offset + len(text)
    loop_stack_body = (
        loop_stack_body_override
        if loop_stack_body_override is not None
        else encode_loop_stack_body(
            loop_stack_return_value, loop_stack_shift
        )
    )
    loop_stack_section_index = 2 + tuple(memory_sections).index(
        ".iram0.text"
    )
    loop_stack_address = memory_sections[".iram0.text"][1]
    symbol_strings = bytearray(b"\x00")
    symbol_table = bytearray(
        build_contract.ELF32_SYMBOL.pack(0, 0, 0, 0, 0, 0)
    )
    for index, name in enumerate(defined_symbols):
        symbol_info, symbol_size = symbol_overrides.get(
            name, (0x12, 10 if name == loop_stack_symbol else 4)
        )
        name_offset = len(symbol_strings)
        symbol_strings.extend(name.encode("ascii") + b"\x00")
        symbol_address = (
            loop_stack_address
            if name == loop_stack_symbol
            else 0x40000000 + index * 4
        )
        symbol_section = (
            loop_stack_section_index if name == loop_stack_symbol else 4
        )
        symbol_table.extend(
            build_contract.ELF32_SYMBOL.pack(
                name_offset,
                symbol_address,
                symbol_size,
                symbol_info,
                0,
                symbol_section,
            )
        )
    symbol_strings = bytes(symbol_strings)
    symbol_table = bytes(symbol_table)
    symbol_offset = (debug_offset + len(debug_extra) + 3) & ~3
    symbol_strings_offset = symbol_offset + len(symbol_table)
    runtime_blob_offset = (symbol_strings_offset + len(symbol_strings) + 3) & ~3
    dram_load_size = dram_end - 0x3FFBDB60
    iram_load_size = 0x40099F98 - 0x40080000
    runtime_blob = bytearray(b"\x00" * max(
        dram_load_size,
        iram_load_size,
        max(size for _, _, size, _ in memory_sections.values()),
    ))
    loop_stack_offset = loop_stack_address - 0x40080000
    runtime_blob[
        loop_stack_offset : loop_stack_offset + len(loop_stack_body)
    ] = loop_stack_body
    section_offset = (runtime_blob_offset + len(runtime_blob) + 3) & ~3
    ident = bytearray(16)
    ident[:4] = b"\x7fELF"
    ident[4] = 1
    ident[5] = 1
    ident[6] = 1
    header = build_contract.ELF32_HEADER.pack(
        bytes(ident), 2, 94, 1, 0x40000000, header_size, section_offset, 0,
        header_size, build_contract.ELF32_PROGRAM.size, program_count,
        build_contract.ELF32_SECTION.size,
        8 + len(memory_sections), 1,
    )
    programs = b"".join(
        (
            build_contract.ELF32_PROGRAM.pack(
                build_contract.PT_LOAD,
                runtime_blob_offset,
                0x3FFBDB60,
                0x3FFBDB60,
                dram_data_size,
                dram_load_size,
                build_contract.PF_R | build_contract.PF_W,
                0x1000,
            ),
            build_contract.ELF32_PROGRAM.pack(
                build_contract.PT_LOAD,
                runtime_blob_offset,
                0x40080000,
                0x40080000,
                iram_load_size,
                iram_load_size,
                build_contract.PF_R | build_contract.PF_W | build_contract.PF_X,
                0x1000,
            ),
        )
    )
    sections = [build_contract.ELF32_SECTION.pack(*([0] * 10))]
    sections.append(
        build_contract.ELF32_SECTION.pack(
            name_offsets[".shstrtab"], 3, 0, 0, strings_offset, len(strings), 0, 0, 1, 0
        )
    )
    for name, (section_type, address, size, flags) in memory_sections.items():
        data_offset = runtime_blob_offset
        if (
            section_type != build_contract.SHT_NOBITS
            and 0x40080000 <= address < 0x400A0000
        ):
            data_offset += address - 0x40080000
        sections.append(
            build_contract.ELF32_SECTION.pack(
                name_offsets[name], section_type, flags,
                address, data_offset, size, 0, 0, 4, 0,
            )
        )
    for name, offset, data in (
        (".flash.appdesc", appdesc_offset, appdesc),
        (".flash.rodata", rodata_offset, rodata),
        (".flash.text", text_offset, text),
    ):
        sections.append(
            build_contract.ELF32_SECTION.pack(
                name_offsets[name], 1, build_contract.SHF_ALLOC, 0,
                offset, len(data), 0, 0, 4, 0,
            )
        )
    sections.append(
        build_contract.ELF32_SECTION.pack(
            name_offsets[".debug_info"], 1, 0, 0, debug_offset,
            len(debug_extra), 0, 0, 1, 0,
        )
    )
    sections.append(
        build_contract.ELF32_SECTION.pack(
            name_offsets[".symtab"], build_contract.SHT_SYMTAB, 0, 0,
            symbol_offset, len(symbol_table), 7 + len(memory_sections), 1, 4,
            build_contract.ELF32_SYMBOL.size,
        )
    )
    sections.append(
        build_contract.ELF32_SECTION.pack(
            name_offsets[".strtab"], build_contract.SHT_STRTAB, 0, 0,
            symbol_strings_offset, len(symbol_strings), 0, 0, 1, 0,
        )
    )
    value = bytearray(header + programs + strings + appdesc + rodata + text + debug_extra)
    value.extend(b"\x00" * (symbol_offset - len(value)))
    value.extend(symbol_table)
    value.extend(symbol_strings)
    value.extend(b"\x00" * (runtime_blob_offset - len(value)))
    value.extend(runtime_blob)
    value.extend(b"\x00" * (section_offset - len(value)))
    value.extend(b"".join(sections))
    return bytes(value)


def platformio_text() -> str:
    return """[platformio]
default_envs = rangelink_production

[rangelink_production_contract]
build_flags =
    ${env.build_flags}
    -DRANGELINK_OTA_READER_ABI=5
    -DRANGELINK_OTA_JOURNAL_ABI=1
    -DRANGELINK_OTA_AUTHORITY_ABI=1
    -DRANGELINK_OTA_SOFTWARE_VERSION=1ULL
    -DRANGELINK_OTA_SECURE_VERSION=1

[env:rangelink_production]
board_build.esp-idf.sdkconfig_path = sdkconfig.rangelink_production
extra_scripts =
    pre:scripts/production_role_source_projection.py
    pre:scripts/production_scons_phase.py
build_flags =
    -DRANGELINK_OTA_IMAGE_ROLE=1
    -DRANGELINK_OTA_WRITER_SCHEMA=4
    -DRANGELINK_OTA_READABLE_SCHEMA_MASK=0x18
    -DRANGELINK_OTA_FEATURE_MASK=0

[env:rangelink_production_rescue]
board_build.esp-idf.sdkconfig_path = sdkconfig.rangelink_production
extra_scripts =
    pre:scripts/production_role_source_projection.py
    pre:scripts/production_scons_phase.py
build_flags =
    -DRANGELINK_OTA_IMAGE_ROLE=2
    -DRANGELINK_OTA_WRITER_SCHEMA=4
    -DRANGELINK_OTA_READABLE_SCHEMA_MASK=0x38
    -DRANGELINK_OTA_FEATURE_MASK=0

[env:rangelink_production_v5]
board_build.esp-idf.sdkconfig_path = sdkconfig.rangelink_production
extra_scripts =
    pre:scripts/production_role_source_projection.py
    pre:scripts/production_scons_phase.py
build_flags =
    -DRANGELINK_OTA_IMAGE_ROLE=3
    -DRANGELINK_OTA_WRITER_SCHEMA=5
    -DRANGELINK_OTA_READABLE_SCHEMA_MASK=0x30
    -DRANGELINK_OTA_FEATURE_MASK=0
"""


def sdkconfig_text() -> str:
    return """CONFIG_ARDUINO_LOOP_STACK_SIZE=16384
CONFIG_APP_PROJECT_VER_FROM_CONFIG=y
CONFIG_APP_PROJECT_VER="1"
CONFIG_BOOTLOADER_PROJECT_VER=1
CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y
CONFIG_BOOTLOADER_APP_SECURE_VERSION=1
CONFIG_SECURE_SIGNED_APPS=y
# CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES is not set
# CONFIG_SECURE_DISABLE_ROM_DL_MODE is not set
CONFIG_SECURE_INSECURE_ALLOW_DL_MODE=y
CONFIG_MBEDTLS_SSL_KEYING_MATERIAL_EXPORT=y
CONFIG_MBEDTLS_DYNAMIC_BUFFER=y
CONFIG_MBEDTLS_INTERNAL_MEM_ALLOC=y
CONFIG_SPIRAM=y
CONFIG_SPIRAM_MODE_QUAD=y
CONFIG_SPIRAM_TYPE_AUTO=y
CONFIG_SPIRAM_SPEED_40M=y
CONFIG_SPIRAM_BOOT_INIT=y
CONFIG_SPIRAM_MEMTEST=y
CONFIG_SPIRAM_USE_CAPS_ALLOC=y
CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP=y
# CONFIG_SPIRAM_IGNORE_NOTFOUND is not set
# CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY is not set
# CONFIG_SPIRAM_ALLOW_NOINIT_SEG_EXTERNAL_MEMORY is not set
CONFIG_ESP_WIFI_STATIC_TX_BUFFER=y
# CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER is not set
CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4
CONFIG_ESP_WIFI_CACHE_TX_BUFFER_NUM=8
CONFIG_BT_ACL_CONNECTIONS=2
CONFIG_BT_SMP_MAX_BONDS=8
CONFIG_BT_ALARM_MAX_NUM=16
CONFIG_BT_BLE_DYNAMIC_ENV_MEMORY=y
CONFIG_MDNS_TASK_STACK_SIZE=3072
CONFIG_APP_ANTI_ROLLBACK=y
CONFIG_APP_SECURE_VERSION=1
    """


def linker_map_text(
    *,
    dram_data_size: int = 0x6088,
    dram_bss_size: int = 0x14618,
    dram_alignment_padding: int = 0,
) -> str:
    dram_origin = 0x3FFBDB5C
    dram_data_address = dram_origin + 4
    dram_noinit_address = dram_data_address + dram_data_size
    dram_bss_address = dram_noinit_address + dram_alignment_padding
    dram_end = dram_bss_address + dram_bss_size
    return f"""Memory Configuration

Name             Origin             Length             Attributes
iram0_0_seg      0x40080000         0x00020000         xr
dram0_0_seg      0x3ffbdb5c         0x0001e6a4         rw

.iram0.vectors  0x40080000      0x404
.iram0.text     0x40080404    0x19b93
.dram0.data     0x{dram_data_address:08x}     0x{dram_data_size:x}
.noinit         0x{dram_noinit_address:08x}        0x0
.dram0.bss      0x{dram_bss_address:08x}    0x{dram_bss_size:x}
.iram0.text_end
                0x40099f97        0x1
.iram0.data     0x40099f98        0x0
.iram0.bss      0x40099f98        0x0
                0x40099f98                        _iram_end = ABSOLUTE (.)
                0x{dram_end:08x}                        _heap_low_start = ABSOLUTE (.)
.rodata.rangelink_ota_contract
ota_image_descriptor_embedded
.rangelink.product_trust_anchor
kCompiledProductTrustAnchorDescriptor
kCompiledFactoryIdentityAuthorityPublicKey
production_main.cpp.o
manager.c.o
_Z27getArduinoLoopTaskStackSizev /build/src/production_main.cpp.o
"""


class ProductionBuildContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="rangelink-build-contract-")
        self.root = Path(self.temporary.name)
        os.chmod(self.root, 0o700)
        self.repository = self.root / "repository"
        self.repository.mkdir(mode=0o700)
        self.work = self.root / "work"
        self.work.mkdir(mode=0o700)
        self.core = self.root / "platformio-core"
        self._create_source_repository()
        self._create_toolchain()
        self.revision_patch = mock.patch.object(
            build_contract, "MAKERFABS_REVISION", self.nested_revision
        )
        self.revision_patch.start()
        self.spec_value = {
            "schema": 2,
            "environment": "rangelink_production",
            "productIdHex": PRODUCT.hex(),
            "imageRole": 1,
            "readerAbi": 5,
            "writerSchema": 4,
            "readableSchemaMask": 0x18,
            "journalAbi": 1,
            "authorityAbi": 1,
            "featureMask": 0,
            "softwareVersion": 9,
            "factoryIdentityAuthority": TEST_FACTORY_IDENTITY_AUTHORITY.record(),
            "productTrustAnchor": TEST_PRODUCT_TRUST_ANCHOR.record(),
            "sourceSecureVersion": 3,
            "secureVersion": 3,
            "targetPartition": "ota_1",
        }
        self.spec = self.work / "release-spec.json"
        _write(self.spec, canonical_json(self.spec_value))

    def tearDown(self) -> None:
        self.revision_patch.stop()
        for directory, names, files in os.walk(self.root, topdown=False):
            for name in files:
                try:
                    path = Path(directory) / name
                    if not path.is_symlink():
                        os.chmod(path, 0o600)
                except OSError:
                    pass
            for name in names:
                try:
                    os.chmod(Path(directory) / name, 0o700)
                except OSError:
                    pass
        os.chmod(self.root, 0o700)
        self.temporary.cleanup()

    def test_build_ninja_ceiling_has_one_shared_finite_boundary(self) -> None:
        self.assertEqual(BUILD_NINJA_MAX_BYTES, 128 * 1024 * 1024)
        self.assertEqual(
            flash_layout.PUBLISHED_OUTPUT_LIMITS["build.ninja"],
            BUILD_NINJA_MAX_BYTES,
        )
        self.assertEqual(
            factory_binding.APPROVED_BUILD_OUTPUT_LIMITS["build.ninja"],
            BUILD_NINJA_MAX_BYTES,
        )
        self.assertEqual(
            frozenset(factory_binding.APPROVED_BUILD_OUTPUT_LIMITS),
            BUILD_OUTPUT_FILES,
        )

        # A sparse file exercises the real descriptor/stat boundary without
        # allocating or reading 128 MiB into the test process.
        boundary = self.work / "build.ninja.boundary"
        _write(boundary, b"x")
        os.truncate(boundary, BUILD_NINJA_MAX_BYTES)
        descriptor, resolved, status = ota_common._open_regular_file(
            boundary,
            "boundary build.ninja",
            maximum=BUILD_NINJA_MAX_BYTES,
        )
        try:
            self.assertEqual(resolved, boundary.resolve(strict=True))
            self.assertEqual(status.st_size, BUILD_NINJA_MAX_BYTES)
            self.assertTrue(stat.S_ISREG(status.st_mode))
        finally:
            os.close(descriptor)

        os.truncate(boundary, BUILD_NINJA_MAX_BYTES + 1)
        with self.assertRaisesRegex(
            OtaReleaseError,
            rf"no larger than {BUILD_NINJA_MAX_BYTES} bytes",
        ):
            ota_common._open_regular_file(
                boundary,
                "oversize build.ninja",
                maximum=BUILD_NINJA_MAX_BYTES,
            )

    def _create_source_repository(self) -> None:
        _git(self.repository, "init", "-q")
        _git(self.repository, "config", "user.email", "tests@rangelink.invalid")
        _git(self.repository, "config", "user.name", "RangeLink Tests")
        _write(
            self.repository / ".gitignore",
            "firmware/.deps/\nfirmware/managed_components/\n",
        )
        _write(self.repository / "firmware/platformio.ini", platformio_text())
        _write(self.repository / "firmware/sdkconfig.defaults", sdkconfig_text())
        _write(
            self.repository / "firmware/src/production_main.cpp",
            "int rangelink_production_main = 1;\n",
        )
        for relative in build_contract.ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS:
            _write(
                self.repository / "firmware" / relative,
                f"// sealed role-1 compile fixture: {relative}\n",
            )
        for relative in build_contract.ROLE3_REQUIRED_COMPILED_TRANSLATION_UNITS:
            _write(
                self.repository / "firmware" / relative,
                f"// sealed role-3 compile fixture: {relative}\n",
            )
        _write(
            self.repository / "firmware/scripts/block_production_upload.py",
            "raise RuntimeError('test fixture only')\n",
        )
        _write(
            self.repository
            / "firmware/scripts/production_role_source_projection.py",
            "# sealed fixture: production_role_source_projection.py\n",
        )
        for name in BOOTSTRAP_SOURCE_FILES:
            _write(
                self.repository / "firmware/scripts" / name,
                f"# sealed fixture: {name}\n",
            )
        _write(
            self.repository / "firmware/scripts/check_build_flash_layout.py",
            "# sealed fixture: check_build_flash_layout.py\n",
        )
        _write(
            self.repository / "firmware/partitions_rangelink_16mb.csv",
            "ota_0,app,ota_0,0x30000,0x400000\n",
        )
        _write(
            self.repository / "protocol/generated/cpp/protocol_contract.hpp",
            "#pragma once\n",
        )

        def create_managed_component(
            directory_name: str, files: dict[str, bytes]
        ) -> str:
            component = self.repository / "firmware/managed_components" / directory_name
            checksum_records = []
            for relative, value in sorted(files.items()):
                _write(component / relative, value)
                checksum_records.append(
                    {
                        "path": relative,
                        "size": len(value),
                        "hash": hashlib.sha256(value).hexdigest(),
                    }
                )
            component_digest = hashlib.sha256()
            for record in checksum_records:
                component_digest.update(record["path"].encode("utf-8"))
                component_digest.update(record["hash"].encode("ascii"))
            component_hash = component_digest.hexdigest()
            _write(
                component / "CHECKSUMS.json",
                json.dumps(
                    {
                        "version": "1.0",
                        "algorithm": "sha256",
                        "created_at": "2026-08-27T00:00:00Z",
                        "files": checksum_records,
                    },
                    separators=(",", ":"),
                ),
            )
            _write(component / ".component_hash", component_hash)
            return component_hash

        network_hash = create_managed_component(
            "espressif__network_provisioning",
            {
                "CMakeLists.txt": b"idf_component_register(SRCS src/manager.c)\n",
                "src/manager.c": b"int managed_component = 1;\n",
            },
        )
        mdns_hash = create_managed_component(
            "espressif__mdns",
            {
                "CMakeLists.txt": b"idf_component_register(SRCS mdns.c)\n",
                "mdns.c": b"int managed_mdns = 1;\n",
            },
        )
        _write(
            self.repository / "firmware/dependencies.lock",
            "dependencies:\n"
            "  espressif/mdns:\n"
            f"    component_hash: {mdns_hash}\n"
            "    version: 1.0.0\n"
            "  espressif/network_provisioning:\n"
            f"    component_hash: {network_hash}\n"
            "    version: 1.0.0\n"
            "  idf:\n"
            "    version: '>=5.5'\n"
            "target: esp32\n"
            "version: 2.0.0\n",
        )

        nested = self.repository / "firmware/.deps/Makerfabs-ESP32-UWB-DW3000"
        nested.mkdir(parents=True)
        _git(nested, "init", "-q")
        _git(nested, "config", "user.email", "tests@rangelink.invalid")
        _git(nested, "config", "user.name", "RangeLink Tests")
        _write(nested / "Dw3000/src/dw3000.c", "int dw3000_fixture = 1;\n")
        _write(nested / "Dw3000/library.json", "{}\n")
        _git(nested, "add", ".")
        _git(nested, "commit", "-q", "-m", "pinned Makerfabs fixture")
        self.nested_revision = _git(nested, "rev-parse", "HEAD")

        _git(self.repository, "add", ".")
        _git(self.repository, "commit", "-q", "-m", "production fixture")

    def _create_toolchain(self) -> None:
        canonical_image_hex = esp_image().hex()
        _write(
            self.core / "penv/bin/pio",
            "#!/bin/sh\nprintf '%s\\n' 'PlatformIO Core 6.1-test'\n",
            0o500,
        )
        _write(
            self.core / "penv/bin/esptool",
            "#!/usr/bin/env python3\n"
            "import pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "if args == ['version']:\n"
            "    print('esptool.py v5.3.0')\n"
            "elif 'elf2image' in args:\n"
            "    output = pathlib.Path(args[args.index('-o') + 1])\n"
            f"    app = bytes.fromhex('{canonical_image_hex}')\n"
            "    output.write_bytes(app if '--elf-sha256-offset' in args "
            "else b'synthetic-bootloader')\n"
            "    print('ELF converted')\n"
            "else:\n"
            "    print('image verified')\n",
            0o500,
        )
        _write(
            self.core / "penv/bin/python",
            "#!/bin/sh\nexec /usr/bin/python3 \"$@\"\n",
            0o500,
        )
        _write(
            self.core / "packages/tool-cmake/bin/cmake",
            "#!/bin/sh\nexit 0\n",
            0o500,
        )
        compiler_fixture = (
            "#!/bin/sh\n"
            "output=''\n"
            "while [ \"$#\" -gt 0 ]; do\n"
            "  case \"$1\" in\n"
            "    -o) shift; output=\"$1\" ;;\n"
            "    -o*) output=\"${1#-o}\" ;;\n"
            "  esac\n"
            "  shift\n"
            "done\n"
            "if [ -n \"$output\" ]; then printf '%s' 'synthetic-object' >\"$output\"; fi\n"
            "exit 0\n"
        )
        _write(
            self.core / "packages/toolchain-xtensa-esp-elf/bin/xtensa-esp-elf-g++",
            compiler_fixture,
            0o500,
        )
        _write(
            self.core / "packages/toolchain-xtensa-esp-elf/bin/xtensa-esp-elf-gcc",
            compiler_fixture,
            0o500,
        )
        _write(self.core / "penv/lib/platformio/core.py", "VERSION = 'test'\n")
        _write(self.core / "platforms/espressif32/platform.py", "# fixture\n")
        for package in TOOLCHAIN_PACKAGES:
            _write(self.core / f"packages/{package}/package.json", "{}\n")
        _write(
            self.core
            / "packages/framework-espidf/tools/cmake/project.cmake",
            b"# pinned test generator\n"
            + build_contract.PINNED_EMPTY_PROJECT_ELF_GENERATOR,
        )
        _write(
            self.core
            / "packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin",
            canonical_boot_app0(),
        )
        for directory, _, _ in os.walk(self.core):
            os.chmod(directory, 0o500)

    def _new_roots(self) -> tuple[Path, Path, Path]:
        build_root = Path(
            tempfile.mkdtemp(prefix="build-", dir=self.work)
        ).resolve(strict=True)
        snapshot_root = Path(
            tempfile.mkdtemp(prefix="snapshot-", dir=self.work)
        ).resolve(strict=True)
        workspace_root = Path(
            tempfile.mkdtemp(prefix="workspace-", dir=self.work)
        ).resolve(strict=True)
        os.chmod(build_root, 0o700)
        os.chmod(snapshot_root, 0o700)
        os.chmod(workspace_root, 0o700)
        return build_root, snapshot_root, workspace_root

    def capture(self) -> dict[str, object]:
        self.build_root, self.snapshot_root, self.workspace_root = self._new_roots()
        serial = len(list(self.work.iterdir()))
        self.source_manifest = self.work / f"source-{serial}.json"
        self.toolchain_manifest = self.work / f"toolchain-{serial}.json"
        self.context = self.work / f"context-{serial}.json"
        return capture_build_context(
            self.repository,
            self.build_root,
            self.snapshot_root,
            self.workspace_root,
            self.core / "penv/bin/pio",
            self.core,
            self.repository / "firmware/dependencies.lock",
            self.source_manifest,
            self.toolchain_manifest,
            self.context,
        )

    def configure(self) -> tuple[Path, Path]:
        serial = len(list(self.work.iterdir()))
        self.generated_platformio = self.work / f"generated-{serial}.ini"
        self.generated_sdkconfig = self.work / f"generated-{serial}.sdkconfig"
        self.generated_product_trust_anchor = (
            self.work / f"generated-{serial}-product-trust-anchor.h"
        )
        values = configure_build_inputs(
            self.spec,
            "rangelink_production",
            self.snapshot_root / "firmware/platformio.ini",
            self.snapshot_root / "firmware/sdkconfig.defaults",
            self.build_root,
            self.generated_platformio,
            self.generated_sdkconfig,
            self.generated_product_trust_anchor,
        )
        self.assertEqual(values, ("rangelink_production", 9, 3))
        return self.generated_platformio, self.generated_sdkconfig

    def create_artifacts(
        self,
        *,
        compile_macro: str | None = None,
        elf_extra: bytes = b"",
        elf_debug_extra: bytes = b"",
        elf_defined_symbols: tuple[str, ...] = (
            "app_main",
            *build_contract.ROLE1_ALLOWED_EXACT_SYMBOLS,
            *build_contract.ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
        ),
        dram_bss_size: int = 0x14618,
        image: bytes | None = None,
        include_empty_project_elf_source: bool = True,
        project_elf_object_value: bytes = b"synthetic-object",
    ) -> None:
        environment = self.build_root / "rangelink_production"
        environment.mkdir(mode=0o700)
        environment = environment.resolve(strict=True)
        _write(environment / "bootloader.bin", b"synthetic-bootloader")
        _write(environment / "bootloader.elf", b"synthetic-bootloader-elf")
        _write(
            environment / "bootloader/bootloader.map",
            "synthetic bootloader linker map\n",
        )
        _write(environment / "firmware.bin", image or esp_image())
        _write(
            environment / "firmware.elf",
            elf_image(
                extra=elf_extra,
                debug_extra=elf_debug_extra,
                defined_symbols=elf_defined_symbols,
                dram_bss_size=dram_bss_size,
            ),
        )
        map_value = linker_map_text(dram_bss_size=dram_bss_size)
        _write(
            environment / "build.ninja",
            "  COMMAND = cd "
            f"{environment} && esptool.py "
            + " ".join(build_contract.PINNED_APP_ELF2IMAGE_ARGUMENTS)
            + f" -o {environment / 'firmware.bin'} {environment / 'firmware.elf'}"
            + " && echo generated\n",
        )

        _write(environment / "partitions.bin", canonical_partition_table())
        main = self.workspace_root / "firmware/src/production_main.cpp"
        network_manager = (
            self.workspace_root
            / "firmware/managed_components/espressif__network_provisioning/src/manager.c"
        )
        cxx = (
            self.core
            / "packages/toolchain-xtensa-esp-elf/bin/xtensa-esp-elf-g++"
        )
        cc = (
            self.core
            / "packages/toolchain-xtensa-esp-elf/bin/xtensa-esp-elf-gcc"
        )
        macro = f" -D{compile_macro}=1" if compile_macro else ""
        main_object = environment / "src/production_main.cpp.o"
        main_depfile = environment / "src/production_main.cpp.o.d"
        manager_object = environment / "managed/manager.c.o"
        manager_depfile = environment / "managed/manager.c.o.d"
        for path in (main_object, manager_object):
            _write(path, b"synthetic-object")
        _write(main_depfile, f"{main_object}: {main}\n")
        _write(manager_depfile, f"{manager_object}: {network_manager}\n")
        role_flags = " -DRANGELINK_PRODUCTION=1 -DRANGELINK_OTA_IMAGE_ROLE=1"
        compile_records = [
            {
                "directory": str(environment),
                "file": str(main),
                "output": str(main_object),
                "command": (
                    f"{cxx}{role_flags}{macro} -MD -MF {main_depfile} "
                    f"-o {main_object} -c {main}"
                ),
            },
            {
                "directory": str(environment),
                "file": str(network_manager),
                "output": str(manager_object),
                "command": (
                    f"{cc}{role_flags} -MD -MF {manager_depfile} "
                    f"-o {manager_object} -c {network_manager}"
                ),
            },
        ]
        linked_objects = [main_object, manager_object]
        ninja_compile_edges = [
            f"build {main_object}: CXX_COMPILER {main}",
            f"build {manager_object}: C_COMPILER {network_manager}",
        ]
        for role1_index, relative in enumerate(
            build_contract.ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS
        ):
            source = self.workspace_root / "firmware" / relative
            source_object = (
                environment / "role1-migration" / f"source-{role1_index}.cpp.o"
            )
            source_depfile = Path(str(source_object) + ".d")
            _write(source_object, b"synthetic-role1-object")
            _write(source_depfile, f"{source_object}: {source}\n")
            compile_records.append(
                {
                    "directory": str(environment),
                    "file": str(source),
                    "output": str(source_object),
                    "command": (
                        f"{cxx}{role_flags} -MD -MF {source_depfile} "
                        f"-o {source_object} -c {source}"
                    ),
                }
            )
            linked_objects.append(source_object)
            ninja_compile_edges.append(
                f"build {source_object}: CXX_COMPILER {source}"
            )
        if include_empty_project_elf_source:
            project_source = environment / "project_elf_src_esp32.c"
            project_object = environment / build_contract.PINNED_EMPTY_PROJECT_ELF_OBJECT
            project_depfile = Path(str(project_object) + ".d")
            _write(project_source, b"")
            _write(project_object, project_elf_object_value)
            _write(project_depfile, f"{project_object}: {project_source}\n")
            compile_records.append(
                {
                    "directory": str(environment),
                    "file": str(project_source),
                    "output": str(project_object),
                    "command": (
                        f"{cc} -MD -MF {project_depfile} -o {project_object} "
                        f"-c {project_source}"
                    ),
                }
            )
            linked_objects.append(project_object)
            ninja_compile_edges.append(
                "build project_elf_src_esp32.c | "
                "${cmake_ninja_workdir}project_elf_src_esp32.c: CUSTOM_COMMAND\n"
                f"  COMMAND = cd {environment} && "
                f"{self.core.resolve() / 'packages/tool-cmake/bin/cmake'} -E touch "
                f"{project_source}\n"
                "  DESC = Generating project_elf_src_esp32.c\n"
                "  restat = 1\n"
                f"build {project_object}: "
                f"C_COMPILER__firmware.2eelf_unscanned_ {project_source}\n"
                "  DEFINES = -DFIXTURE=1\n"
                f"  DEP_FILE = {project_object.relative_to(environment)}.d\n"
                "  FLAGS = -ffunction-sections\n"
                f"  INCLUDES = -I{environment / 'config'}\n"
                "  OBJECT_DIR = CMakeFiles/firmware.elf.dir\n"
                "  OBJECT_FILE_DIR = CMakeFiles/firmware.elf.dir\n"
                "  TARGET_COMPILE_PDB = CMakeFiles/firmware.elf.dir/\n"
                "  TARGET_PDB = firmware.elf.pdb"
            )
        map_value += "".join(f"LOAD {path}\n" for path in linked_objects)
        _write(environment / "firmware.map", map_value)
        _write(
            environment / "compile_commands.json",
            json.dumps(compile_records),
        )
        _write(
            environment / "build.ninja",
            "\n".join(ninja_compile_edges)
            + "\n"
            + "build firmware.elf: CXX_EXECUTABLE_LINKER__firmware.2eelf_ "
            + " ".join(str(path) for path in linked_objects)
            + "\n"
            "  COMMAND = cd "
            f"{environment} && esptool.py "
            + " ".join(build_contract.PINNED_APP_ELF2IMAGE_ARGUMENTS)
            + f" -o {environment / 'firmware.bin'} {environment / 'firmware.elf'}"
            + " && echo generated\n",
        )

    def validate(
        self,
        output_name: str = "output",
        *,
        phase_flash_mutation: tuple[int, str, object] | None = None,
    ) -> dict[str, object]:
        serial = len(list(self.work.iterdir()))
        self.phase_evidence_dir = self.work / f"phase-evidence-{serial}"
        self.phase_evidence_dir.mkdir(mode=0o700)
        build_environment_sha256 = "ab" * 32
        _write(
            self.phase_evidence_dir / "production-scons-terminal.json",
            canonical_json({"buildEnvironmentSha256": build_environment_sha256}),
        )
        environment = self.build_root / "rangelink_production"
        flash_plan = []
        for offset, name in (
            ("0x1000", "bootloader.bin"),
            ("0x10000", "partitions.bin"),
            ("0x18000", "boot_app0.bin"),
            ("0x30000", "firmware.bin"),
        ):
            path = (
                self.core
                / "packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin"
                if name == "boot_app0.bin"
                else environment / name
            )
            value = path.read_bytes()
            flash_plan.append(
                {
                    "offset": offset,
                    "image": {
                        "path": str(path),
                        "sha256": hashlib.sha256(value).hexdigest(),
                        "size": len(value),
                    },
                }
            )
        if phase_flash_mutation is not None:
            index, field, value = phase_flash_mutation
            if field == "offset":
                flash_plan[index][field] = value
            else:
                flash_plan[index]["image"][field] = value
        phase_summary = SimpleNamespace(
            action_plan_sha256="10" * 32,
            build_inventory_sha256="20" * 32,
            flash_plan=tuple(flash_plan),
            graph_sha256="30" * 32,
            output_manifest_sha256="40" * 32,
            phase_chain_sha256="50" * 32,
            phase_receipt_sha256="60" * 32,
            phase_receipt_size=4096,
            phase_record_count=3,
            static_projection=self.static_projection_authority(),
            terminal_marker_sha256="70" * 32,
            trace=SimpleNamespace(
                action_plan_set_sha256="80" * 32,
                display_count=4,
                executed_workspace_translation_unit_count=len(
                    ota_common.role_project_owned_translation_unit_allowlist(1)
                ),
                executed_workspace_translation_unit_set_sha256="81" * 32,
                forbidden_role_translation_unit_count=len(
                    build_contract.ROLE1_FORBIDDEN_COMPILED_TRANSLATION_UNITS
                ),
                forbidden_role_translation_unit_set_sha256=(
                    ota_common.role_compiled_translation_unit_set_sha256(
                        build_contract.ROLE1_FORBIDDEN_COMPILED_TRANSLATION_UNITS
                    )
                ),
                output_count=4,
                post_count=4,
                production_library_translation_unit_count=len(
                    ota_common.role_compiled_translation_unit_allowlist(1)
                ),
                production_library_translation_unit_set_sha256=(
                    ota_common.role_compiled_translation_unit_set_sha256(
                        ota_common.role_compiled_translation_unit_allowlist(1)
                    )
                ),
                project_owned_translation_unit_count=len(
                    ota_common.role_project_owned_translation_unit_allowlist(1)
                ),
                project_owned_translation_unit_set_sha256=(
                    ota_common.role_compiled_translation_unit_set_sha256(
                        ota_common.role_project_owned_translation_unit_allowlist(1)
                    )
                ),
                required_role_translation_unit_count=len(
                    build_contract.ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS
                ),
                required_role_translation_unit_set_sha256=(
                    ota_common.role_compiled_translation_unit_set_sha256(
                        build_contract.ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS
                    )
                ),
                response_count=0,
                spawn_count=len(
                    ota_common.role_project_owned_translation_unit_allowlist(1)
                ) + 4,
                chain_sha256="90" * 32,
                record_count=200,
                trace_sha256="a0" * 32,
                trace_size=8192,
            ),
        )
        phase_authority = {
            "binding": {
                "buildContextSha256": "01" * 32,
                "buildEnvironmentSha256": build_environment_sha256,
                "imageRole": 1,
                "invocationNonce": "02" * 32,
                "releaseSpecSha256": "03" * 32,
                "sourceManifestSha256": "04" * 32,
                "toolchainManifestSha256": "05" * 32,
            },
            "environmentKeys": ("LANG",),
            "environmentSha256": build_environment_sha256,
            "executableRoots": (Path("/usr/bin"), Path("/bin")),
            "immutableRoots": (),
            "inputRoots": (self.work,),
            "spawnDelegates": {
                ("SCons.Platform.posix", "escape"): "06" * 32,
                ("SCons.Platform.posix", "subprocess_spawn"): "07" * 32,
            },
            "temporaryDirectory": self.work,
        }
        phase_authority_loader = mock.Mock(return_value=phase_authority)
        phase_validator = mock.Mock(return_value=phase_summary)
        with mock.patch.object(
            build_contract,
            "_load_phase_authority",
            phase_authority_loader,
        ), mock.patch(
            "scons_execution_trace_consumer.validate_production_scons_phase",
            phase_validator,
        ):
            evidence = validate_build_artifact(
                self.spec,
                "rangelink_production",
                self.build_root,
                self.generated_platformio,
                self.generated_sdkconfig,
                self.generated_product_trust_anchor,
                self.context,
                self.source_manifest,
                self.toolchain_manifest,
                self.snapshot_root,
                self.workspace_root,
                self.core / "penv/bin/pio",
                self.core,
                self.repository / "firmware/dependencies.lock",
                self.core / "penv/bin/esptool",
                self.phase_evidence_dir,
                self.root / output_name,
            )
        self.phase_authority = phase_authority
        self.phase_authority_call = phase_authority_loader.call_args
        self.phase_validation_call = phase_validator.call_args
        return evidence

    def prepare(self) -> None:
        self.capture()
        self.configure()
        self.create_artifacts()

    def static_projection_authority(
        self,
        *,
        build_ninja_sha256: str | None = None,
        build_ninja_size: int | None = None,
        compile_commands_sha256: str | None = None,
        compile_commands_size: int | None = None,
        pinned_project_elf_trace_reference_count: int = 0,
    ) -> ValidatedStaticProjectionAuthority:
        environment = self.build_root / "rangelink_production"
        build_ninja = (environment / "build.ninja").read_bytes()
        compile_commands = (environment / "compile_commands.json").read_bytes()
        return ValidatedStaticProjectionAuthority(
            build_ninja_sha256=(
                build_ninja_sha256
                if build_ninja_sha256 is not None
                else hashlib.sha256(build_ninja).hexdigest()
            ),
            build_ninja_size=(
                build_ninja_size
                if build_ninja_size is not None
                else len(build_ninja)
            ),
            compile_commands_sha256=(
                compile_commands_sha256
                if compile_commands_sha256 is not None
                else hashlib.sha256(compile_commands).hexdigest()
            ),
            compile_commands_size=(
                compile_commands_size
                if compile_commands_size is not None
                else len(compile_commands)
            ),
            pinned_project_elf_trace_reference_count=(
                pinned_project_elf_trace_reference_count
            ),
        )

    def prepend_compile_arguments(
        self, *arguments: str, record_index: int = 0
    ) -> None:
        environment = self.build_root / "rangelink_production"
        commands_path = environment / "compile_commands.json"
        commands = json.loads(commands_path.read_text(encoding="utf-8"))
        record = commands[record_index]
        parsed = shlex.split(record.pop("command"))
        record["arguments"] = [parsed[0], *arguments, *parsed[1:]]
        _write(commands_path, json.dumps(commands))

    def replace_compile_output(self, record_index: int, replacement: str) -> None:
        environment = self.build_root / "rangelink_production"
        commands_path = environment / "compile_commands.json"
        commands = json.loads(commands_path.read_text(encoding="utf-8"))
        record = commands[record_index]
        arguments = record.get("arguments")
        if arguments is None:
            arguments = shlex.split(record.pop("command"))
        self.assertIsInstance(arguments, list)
        positions = [
            index for index, argument in enumerate(arguments) if argument == "-o"
        ]
        self.assertEqual(len(positions), 1)
        position = positions[0]
        self.assertLess(position + 1, len(arguments))
        arguments[position + 1] = replacement
        record["arguments"] = arguments
        record["output"] = replacement
        _write(commands_path, json.dumps(commands))

    def validate_static_compile_projection(
        self,
        *,
        projection_authority: object = ...,
    ) -> tuple[set[str], dict[str, object]]:
        environment = self.build_root / "rangelink_production"
        if projection_authority is ...:
            projection_authority = self.static_projection_authority()
        return build_contract._validate_compile_commands(
            (environment / "compile_commands.json").read_bytes(),
            (environment / "build.ninja").read_bytes(),
            (environment / "firmware.map").read_bytes(),
            self.snapshot_root,
            self.workspace_root,
            self.build_root,
            self.core,
            1,
            "rangelink_production",
            projection_authority=projection_authority,
        )

    def test_schema3_phase_evidence_is_exactly_bound_and_preproduction_gated(
        self,
    ) -> None:
        context = self.capture()
        self.configure()
        self.create_artifacts()
        evidence = self.validate()
        self.assertEqual(evidence["schema"], 4)
        self.assertEqual(context["buildRootPolicy"], "clean-git")
        self.assertEqual(
            context["source"]["sourceDateEpoch"],
            _git(self.repository, "show", "-s", "--format=%ct", context["source"]["gitHead"]),
        )
        self.assertEqual(evidence["buildContext"], context)
        context_bytes = canonical_json(context)
        self.assertEqual(
            evidence["artifacts"]["buildContext"],
            {
                "sha256": hashlib.sha256(context_bytes).hexdigest(),
                "size": len(context_bytes),
            },
        )
        self.assertEqual(evidence["factoryPolicy"], factory_policy_record())
        self.assertIn("resolvedPackagesSha256", evidence["toolchain"])
        self.assertIn("compileCommands", evidence["artifacts"])
        self.assertNotIn("compileGraph", evidence)
        self.assertNotIn("idedata", evidence["artifacts"])
        execution = evidence["executionEvidence"]
        self.assertEqual(
            set(execution),
            {
                "actionPlanSha256",
                "actionPlanSetSha256",
                "buildInventorySha256",
                "displayCount",
                "executedWorkspaceTranslationUnitCount",
                "executedWorkspaceTranslationUnitSetSha256",
                "flashPlan",
                "forbiddenRoleTranslationUnitCount",
                "forbiddenRoleTranslationUnitSetSha256",
                "graphSha256",
                "localEvidencePolicy",
                "outputCount",
                "outputManifestSha256",
                "phaseChainSha256",
                "phaseReceiptSha256",
                "phaseReceiptSize",
                "phaseRecordCount",
                "postCount",
                "productionLibraryTranslationUnitCount",
                "productionLibraryTranslationUnitSetSha256",
                "projectOwnedTranslationUnitCount",
                "projectOwnedTranslationUnitSetSha256",
                "productionSignable",
                "responseCount",
                "requiredRoleTranslationUnitCount",
                "requiredRoleTranslationUnitSetSha256",
                "schema",
                "spawnCount",
                "terminalMarkerSha256",
                "traceChainSha256",
                "traceRecordCount",
                "traceSha256",
                "traceSize",
            },
        )
        self.assertEqual(execution["schema"], 3)
        self.assertFalse(execution["productionSignable"])
        self.assertEqual(
            [entry["offset"] for entry in execution["flashPlan"]],
            ["0x1000", "0x10000", "0x18000", "0x30000"],
        )
        self.assertEqual(
            [entry["image"]["name"] for entry in execution["flashPlan"]],
            [
                "bootloader.bin",
                "partitions.bin",
                "boot_app0.bin",
                "firmware.bin",
            ],
        )
        for entry in execution["flashPlan"]:
            image = entry["image"]
            exported = self.root / "output" / image["name"]
            value = exported.read_bytes()
            self.assertEqual(image["size"], len(value))
            self.assertEqual(image["sha256"], hashlib.sha256(value).hexdigest())
            self.assertNotIn("path", image)
        self.assertEqual(
            {path.name for path in (self.root / "output").iterdir()},
            BUILD_OUTPUT_FILES,
        )
        self.assertNotIn("idedata.json", BUILD_OUTPUT_FILES)
        self.assertFalse(
            (self.build_root / "rangelink_production/idedata.json").exists()
        )
        spec, digest = parse_release_spec(self.spec)
        with self.assertRaisesRegex(OtaReleaseError, "preproduction-only"):
            load_build_evidence(
                self.root / "output/production-build-contract.json", spec, digest
            )
        parsed = load_build_evidence(
            self.root / "output/production-build-contract.json",
            spec,
            digest,
            allow_preproduction=True,
        )
        self.assertEqual(parsed.build_root_policy, "clean-git")

    def test_published_schema3_layout_cli_accepts_exact_output_and_rejects_tamper(
        self,
    ) -> None:
        self.prepare()
        output_name = "published-layout-output"
        self.validate(output_name)
        output = (self.root / output_name).resolve(strict=True)

        def invoke(environment: str) -> subprocess.CompletedProcess[bytes]:
            return subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_DIR / "check_build_flash_layout.py"),
                    "--environment",
                    environment,
                    "--release-spec",
                    str(self.spec),
                    "--published-build-output",
                    str(output),
                ],
                cwd=SCRIPT_DIR.parents[1],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )

        accepted = invoke("rangelink_production")
        self.assertEqual(
            accepted.returncode,
            0,
            accepted.stderr.decode("utf-8", "replace"),
        )
        self.assertIn(b"published Schema-3 layout: PASS", accepted.stdout)

        firmware_size = (output / "firmware.bin").stat().st_size
        with mock.patch.object(
            flash_layout,
            "PRODUCTION_WARNING_APP_BYTES",
            firmware_size - 1,
        ):
            with self.assertRaisesRegex(flash_layout.LayoutError, "90%"):
                flash_layout.check_published_production_output(
                    "rangelink_production",
                    release_spec_path=self.spec,
                    build_output=output,
                )

        wrong_role = invoke("rangelink_production_rescue")
        self.assertEqual(wrong_role.returncode, 1)
        self.assertIn(b"role/environment", wrong_role.stderr)

        legacy_cli = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_DIR / "check_build_flash_layout.py"),
                "rangelink_production",
                "--release-spec",
                str(self.spec),
                "--published-build-output",
                str(output),
            ],
            cwd=SCRIPT_DIR.parents[1],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(legacy_cli.returncode, 2)
        self.assertIn(b"published output mode", legacy_cli.stderr)

        contract_path = output / "production-build-contract.json"
        contract_original = contract_path.read_bytes()
        partitions_path = output / "partitions.bin"
        partitions_original = partitions_path.read_bytes()
        partitions = bytearray(partitions_original)
        for cursor in range(
            0,
            len(partitions) - flash_layout.PARTITION_ENTRY.size + 1,
            flash_layout.PARTITION_ENTRY.size,
        ):
            fields = list(flash_layout.PARTITION_ENTRY.unpack_from(partitions, cursor))
            if fields[0] != flash_layout.PARTITION_MAGIC:
                break
            if fields[1] == flash_layout.APP_TYPE and fields[2] == flash_layout.OTA_0_SUBTYPE:
                fields[4] = flash_layout.PRODUCTION_APP_PARTITION_BYTES // 2
                flash_layout.PARTITION_ENTRY.pack_into(partitions, cursor, *fields)
                break
        else:
            self.fail("fixture lacks ota_0 partition")
        changed_partitions = bytes(partitions)
        changed_digest = hashlib.sha256(changed_partitions).hexdigest()
        resealed = json.loads(contract_original)
        resealed["artifacts"]["partitions"] = {
            "sha256": changed_digest,
            "size": len(changed_partitions),
        }
        resealed["executionEvidence"]["flashPlan"][1]["image"] = {
            "name": "partitions.bin",
            "sha256": changed_digest,
            "size": len(changed_partitions),
        }
        _write(partitions_path, changed_partitions)
        _write(contract_path, canonical_json(resealed))
        shrunk_partition = invoke("rangelink_production")
        self.assertEqual(shrunk_partition.returncode, 1)
        self.assertIn(b"ota_0 size differs", shrunk_partition.stderr)
        _write(partitions_path, partitions_original)
        _write(contract_path, contract_original)

        for name in sorted(BUILD_OUTPUT_FILES):
            with self.subTest(mutated=name):
                path = output / name
                original = path.read_bytes()
                _write(path, original + b"changed-after-publication")
                rejected = invoke("rangelink_production")
                self.assertEqual(rejected.returncode, 1, name)
                _write(path, original)

    def test_firmware_size_gate_requires_all_role_specs_and_uses_wrappers(self) -> None:
        gate = SCRIPT_DIR / "check_firmware_sizes.sh"
        environment = _environment_without_publication_authority()
        completed = subprocess.run(
            ["bash", str(gate)],
            cwd=SCRIPT_DIR.parents[1],
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn(b"--role1-release-spec", completed.stderr)
        self.assertIn(b"--role2-release-spec", completed.stderr)
        self.assertIn(b"--role3-release-spec", completed.stderr)

        # Role 3 is not an optional extension to the legacy pair.  Supplying an
        # otherwise complete Role-1/Role-2 pair must still stop before any build
        # tool or temporary release workspace is reached.
        environment["RANGELINK_ROLE1_RELEASE_SPEC"] = "/spec/role1.json"
        environment["RANGELINK_ROLE2_RELEASE_SPEC"] = "/spec/role2.json"
        role3_missing = subprocess.run(
            ["bash", str(gate)],
            cwd=SCRIPT_DIR.parents[1],
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(role3_missing.returncode, 2)
        self.assertIn(b"--role3-release-spec", role3_missing.stderr)

        source = gate.read_text(encoding="utf-8")
        self.assertEqual(source.count("-t idedata"), 1)
        self.assertIn('"${script_dir}/build_production.sh"', source)
        self.assertIn('"${script_dir}/build_production_rescue.sh"', source)
        self.assertIn('"${script_dir}/build_production_v5.sh"', source)
        self.assertIn('"${script_dir}/verify_production_role_triad.py"', source)
        self.assertIn('--receipt-output "${triad_receipt_output}"', source)
        self.assertNotIn('"${script_dir}/verify_production_role_pair.py"', source)
        final_cleanup = "cleanup_release_temp\ntrap - EXIT"
        self.assertIn(final_cleanup, source)
        self.assertLess(
            source.rfind(final_cleanup),
            source.rfind(
                "Firmware size and Schema-3 production publication gates"
            ),
        )
        self.assertEqual(source.count("--published-build-output"), 1)
        self.assertNotIn('.pio/build/${environment}', source)

    def test_root_make_routes_the_exact_phase2_host_and_triad_gates(self) -> None:
        repository = SCRIPT_DIR.parents[1]
        environment = _environment_without_publication_authority()
        completed = subprocess.run(
            [
                "make",
                "-n",
                "--no-print-directory",
                "firmware-production",
                "PLATFORMIO=/opt/rangelink/pio",
                "PYTHON=/opt/rangelink/python",
                "RANGELINK_ROLE1_RELEASE_SPEC=/spec/role1.json",
                "RANGELINK_ROLE2_RELEASE_SPEC=/spec/role2.json",
                "RANGELINK_ROLE3_RELEASE_SPEC=/spec/role3.json",
            ],
            cwd=repository,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr.decode("utf-8", "replace"),
        )
        output = completed.stdout.decode("utf-8")
        expected_security_suites = (
            "run_factory_migration_seed_tests.sh",
            "run_migration_operational_intent_tests.sh",
            "run_platform_migration_release_tests.sh",
            "run_trusted_role1_migration_plan_tests.sh",
            "run_role1_migration_boot_resources_tests.sh",
            "run_role1_cutover_parking_orchestrator_tests.sh",
            "run_role1_migration_transport_journal_tests.sh",
            "run_role1_migration_exact_write_pump_tests.sh",
            "run_role1_migration_client_tests.sh",
            "run_rescue_ota_session_tests.sh",
            "run_rescue_ota_client_tests.sh",
            "run_platform_rescue_ota_tests.sh",
            "run_platform_rescue_transport_tests.sh",
            "run_platform_v5_operational_boot_tests.sh",
            "run_phase2_c3_tests.sh",
            "run_power_cut_campaign_tests.sh",
            "run_ota_release_tests.sh",
            "run_factory_runtime_receipt_tests.sh",
            "run_factory_runtime_receipt_producer_tests.sh",
            "run_factory_ceremony_executor_tests.sh",
            "run_device_production_readback_tests.sh",
            "run_factory_provisioning_tests.sh",
            "run_production_build_contract_tests.sh",
        )
        previous = -1
        for script in expected_security_suites:
            with self.subTest(script=script):
                self.assertEqual(output.count(script), 1)
                position = output.index(script)
                self.assertGreater(position, previous)
                previous = position
        self.assertIn("--role1-release-spec '/spec/role1.json'", output)
        self.assertIn("--role2-release-spec '/spec/role2.json'", output)
        self.assertIn("--role3-release-spec '/spec/role3.json'", output)
        self.assertNotIn("tools.tests.test_factory_provisioning", output)
        self.assertIn(
            "MAKEOVERRIDES= ./scripts/run_production_build_contract_tests.sh",
            output,
        )
        self.assertNotIn("--role1-output-dir", output)
        self.assertNotIn("--role2-output-dir", output)
        self.assertNotIn("--role3-output-dir", output)
        self.assertNotIn("--triad-receipt-output", output)

        explicit = subprocess.run(
            [
                "make",
                "-n",
                "--no-print-directory",
                "firmware-production",
                "PLATFORMIO=/opt/rangelink/pio",
                "PYTHON=/opt/rangelink/python",
                "RANGELINK_ROLE1_RELEASE_SPEC=/spec/role1.json",
                "RANGELINK_ROLE2_RELEASE_SPEC=/spec/role2.json",
                "RANGELINK_ROLE3_RELEASE_SPEC=/spec/role3.json",
                "RANGELINK_ROLE1_OUTPUT_DIR=/secure/role1",
                "RANGELINK_ROLE2_OUTPUT_DIR=/secure/role2",
                "RANGELINK_ROLE3_OUTPUT_DIR=/secure/role3",
                "RANGELINK_TRIAD_RECEIPT_OUTPUT=/secure/triad.json",
            ],
            cwd=repository,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(explicit.returncode, 0)
        explicit_output = explicit.stdout.decode("utf-8")
        for expected_argument in (
            "--role1-output-dir '/secure/role1'",
            "--role2-output-dir '/secure/role2'",
            "--role3-output-dir '/secure/role3'",
            "--triad-receipt-output '/secure/triad.json'",
        ):
            with self.subTest(expected_argument=expected_argument):
                self.assertEqual(explicit_output.count(expected_argument), 1)

        partial = subprocess.run(
            [
                "make",
                "-n",
                "--no-print-directory",
                "firmware-production",
                "RANGELINK_ROLE1_OUTPUT_DIR=/secure/role1",
            ],
            cwd=repository,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(partial.returncode, 0)
        partial_output = partial.stdout.decode("utf-8")
        self.assertIn("--role1-output-dir '/secure/role1'", partial_output)
        self.assertIn("--role2-output-dir ''", partial_output)
        self.assertIn("--role3-output-dir ''", partial_output)
        self.assertIn("--triad-receipt-output ''", partial_output)

        runner = (SCRIPT_DIR / "run_production_build_contract_tests.sh").read_text(
            encoding="utf-8"
        )
        for suite in (
            "test_scons_execution_trace.py",
            "test_scons_execution_trace_consumer.py",
            "test_production_scons_phase.py",
            "test_scons_option_b_evidence.py",
        ):
            with self.subTest(suite=suite):
                self.assertEqual(runner.count(suite), 1)

        artifact_gate = subprocess.run(
            [
                "make",
                "-n",
                "--no-print-directory",
                "production-artifacts",
                "PYTHON=/opt/rangelink/python",
                "RANGELINK_ROLE1_RELEASE_SPEC=/spec/role1.json",
                "RANGELINK_ROLE2_RELEASE_SPEC=/spec/role2.json",
                "RANGELINK_ROLE3_RELEASE_SPEC=/spec/role3.json",
                "RANGELINK_ROLE1_OUTPUT_DIR=/secure/role1",
                "RANGELINK_ROLE2_OUTPUT_DIR=/secure/role2",
                "RANGELINK_ROLE3_OUTPUT_DIR=/secure/role3",
                "RANGELINK_TRIAD_RECEIPT_OUTPUT=/secure/triad.json",
            ],
            cwd=repository,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(artifact_gate.returncode, 0)
        artifact_output = artifact_gate.stdout.decode("utf-8")
        artifact_argv = shlex.split(artifact_output)
        self.assertTrue(artifact_argv[0].startswith("MAKEFLAGS="))
        self.assertIn("-n", artifact_argv[0])
        self.assertEqual(
            artifact_argv[1:6],
            [
                "MAKEOVERRIDES=",
                "/opt/rangelink/python",
                "-I",
                "-B",
                "./tools/check_production_artifacts.py",
            ],
        )
        for expected_argument in (
            "--role1-release-spec '/spec/role1.json'",
            "--role1-output '/secure/role1'",
            "--role2-release-spec '/spec/role2.json'",
            "--role2-output '/secure/role2'",
            "--role3-release-spec '/spec/role3.json'",
            "--role3-output '/secure/role3'",
            "--triad-receipt '/secure/triad.json'",
        ):
            with self.subTest(artifact_argument=expected_argument):
                self.assertEqual(artifact_output.count(expected_argument), 1)

        makefile = (repository / "Makefile").read_text(encoding="utf-8")
        verify_recipe = makefile.split("verify-production:\n", 1)[1]
        verify_recipe = verify_recipe.split(
            "\n\t@$(RANGELINK_SANITIZED_MAKE_ENV) printf '%s\\n' "
            "'RangeLink local production verification: PASS'",
            1,
        )[0]
        recursive_targets = (
            "verify",
            "protocol-production",
            "android-production",
            "android-instrumentation",
            "firmware-production",
            "edge-production",
            "docs",
            "production-artifacts",
        )
        for target in recursive_targets:
            with self.subTest(recursive_target=target):
                self.assertEqual(
                    verify_recipe.count(
                        "$(RANGELINK_SANITIZED_MAKE_ENV) "
                        f"$(MAKE) {target} "
                        "$(RANGELINK_TOOL_MAKE_AUTHORITY_ARGS)"
                    ),
                    1,
                )
        self.assertEqual(
            verify_recipe.count("$(RANGELINK_PRODUCTION_MAKE_AUTHORITY_ARGS)"),
            2,
        )
        self.assertNotIn("$(PYTHON)", makefile)
        self.assertNotIn("$(PLATFORMIO)", makefile)

    def test_root_make_removes_publication_authority_from_every_firmware_child(
        self,
    ) -> None:
        repository = SCRIPT_DIR.parents[1]
        make_source = (repository / "Makefile").read_text(encoding="utf-8")
        firmware_recipe = make_source.split("firmware-production:\n", 1)[1]
        firmware_recipe = firmware_recipe.split("\nedge-production:", 1)[0]
        script_names = re.findall(r"\./scripts/([a-z0-9_]+\.sh)", firmware_recipe)
        self.assertGreater(len(script_names), 1)
        self.assertEqual(script_names[-1], "check_firmware_sizes.sh")

        fixture = self.work / "make-authority-boundary"
        fixture.mkdir(mode=0o700)
        _write(fixture / "Makefile", make_source)
        authority_names = " ".join(PRODUCTION_PUBLICATION_AUTHORITY_ENVIRONMENT)
        authority_values = (
            "/poison/spec-role1.json",
            "/poison/spec-role2.json",
            "/poison/spec-role3.json",
            "/poison/output-role1",
            "/poison/output-role2",
            "/poison/output-role3",
            "/poison/triad-receipt.json",
        )
        poison_words = " ".join(authority_values)
        probe = f"""#!/usr/bin/env bash
set -euo pipefail
for authority_name in {authority_names}; do
    [[ -z "${{!authority_name+x}}" ]] || exit 71
    [[ "${{MAKEFLAGS:-}}" != *"${{authority_name}}"* ]] || exit 72
    [[ "${{MAKEOVERRIDES:-}}" != *"${{authority_name}}"* ]] || exit 73
done
for authority_value in {poison_words}; do
    [[ "${{MAKEFLAGS:-}}" != *"${{authority_value}}"* ]] || exit 74
    [[ "${{MAKEOVERRIDES:-}}" != *"${{authority_value}}"* ]] || exit 75
done
[[ "${{MAKEFLAGS:-}}" != *HOSTILE_TOKEN* ]] || exit 80
[[ "${{MAKEFLAGS:-}}" != *hostile-token-value* ]] || exit 81
[[ "${{MAKEOVERRIDES:-}}" != *HOSTILE_TOKEN* ]] || exit 82
[[ "${{MAKEOVERRIDES:-}}" != *hostile-token-value* ]] || exit 83
[[ "${{MAKEFLAGS:-}}" != *HOSTILE_HELPER* ]] || exit 84
[[ "${{MAKEOVERRIDES:-}}" != *HOSTILE_HELPER* ]] || exit 85
[[ -z "${{MAKEOVERRIDES:-}}" ]] || exit 76
[[ "${{MAKEFLAGS:-}}" == *j* ]] || exit 77
[[ "${{MAKEFLAGS:-}}" == *k* ]] || exit 78
[[ "${{MAKEFLAGS:-}}" == *e* ]] || exit 79
printf '%s\\n' "$(basename "$0")" >>"${{CALL_LOG:?}}"
if [[ "$(basename "$0")" == check_firmware_sizes.sh ]]; then
    printf '%s\\0' "$@" >"${{ARGV_LOG:?}}"
fi
"""
        for name in set(script_names):
            _write(fixture / "firmware/scripts" / name, probe, 0o700)

        authority = dict(
            zip(
                PRODUCTION_PUBLICATION_AUTHORITY_ENVIRONMENT,
                authority_values,
                strict=True,
            )
        )
        hostile_makeflags = "e -j2 -k " + " ".join(
            f"{name}={value}" for name, value in authority.items()
        ) + (
            " HOSTILE_TOKEN=hostile-token-value"
            " shell_quote_var=HOSTILE_HELPER"
            " RANGELINK_SANITIZED_MAKE_ENV=HOSTILE_HELPER"
            " RANGELINK_PRODUCTION_MAKE_AUTHORITY_ARGS=HOSTILE_HELPER"
            " RANGELINK_TOOL_MAKE_AUTHORITY_ARGS=HOSTILE_HELPER"
        )
        expected_final_argv = [
            "--role1-release-spec",
            authority_values[0],
            "--role2-release-spec",
            authority_values[1],
            "--role3-release-spec",
            authority_values[2],
            "--role1-output-dir",
            authority_values[3],
            "--role2-output-dir",
            authority_values[4],
            "--role3-output-dir",
            authority_values[5],
            "--triad-receipt-output",
            authority_values[6],
        ]

        for origin in ("command-line", "environment"):
            with self.subTest(origin=origin):
                call_log = self.work / f"{origin}-make-child-calls.log"
                argv_log = self.work / f"{origin}-size-gate-argv.bin"
                environment = _environment_without_publication_authority()
                environment.update(
                    {
                        "ARGV_LOG": str(argv_log),
                        "CALL_LOG": str(call_log),
                        "MAKEFLAGS": hostile_makeflags,
                        "MFLAGS": "HOSTILE-MFLAGS-MUST-NOT-BE-FORWARDED",
                    }
                )
                arguments = [
                    "make",
                    "-j2",
                    "-k",
                    "--no-print-directory",
                    "firmware-production",
                    "PLATFORMIO=/fixture/pio",
                    "PYTHON=/fixture/python",
                ]
                if origin == "command-line":
                    arguments.extend(
                        f"{name}={value}" for name, value in authority.items()
                    )
                else:
                    environment.update(authority)
                completed = subprocess.run(
                    arguments,
                    cwd=fixture,
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(
                    completed.returncode,
                    0,
                    completed.stderr.decode("utf-8", "replace"),
                )
                self.assertEqual(
                    call_log.read_text(encoding="utf-8").splitlines(),
                    script_names,
                )
                self.assertEqual(
                    [
                        item.decode("utf-8")
                        for item in argv_log.read_bytes().split(b"\0")[:-1]
                    ],
                    expected_final_argv,
                )

    def test_verify_production_preserves_recursive_make_control_modes(self) -> None:
        repository = SCRIPT_DIR.parents[1]
        make_source = (repository / "Makefile").read_text(encoding="utf-8")
        authority = {
            name: f"/recursive/{index}-{name.lower()}"
            for index, name in enumerate(
                PRODUCTION_PUBLICATION_AUTHORITY_ENVIRONMENT, start=1
            )
        }
        hostile_makeflags = "e -j2 -k " + " ".join(
            f"{name}={value}" for name, value in authority.items()
        ) + (
            " HOSTILE_TOKEN=hostile-token-value"
            " shell_quote_var=HOSTILE_HELPER"
            " RANGELINK_SANITIZED_MAKE_ENV=HOSTILE_HELPER"
        )
        environment = _environment_without_publication_authority()
        environment.update(
            {
                **authority,
                "MAKEFLAGS": hostile_makeflags,
                "MFLAGS": "HOSTILE-MFLAGS-MUST-NOT-BE-FORWARDED",
            }
        )

        rejected_fixture = self.work / "recursive-control-hostile-mflags"
        rejected_fixture.mkdir(mode=0o700)
        rejected_sentinel = rejected_fixture / "mflags-override-ran"
        rejected_source = make_source.replace(
            "\t./tools/check_mvp_contract.py",
            f"\t@touch {shlex.quote(str(rejected_sentinel))}",
            1,
        )
        _write(rejected_fixture / "Makefile", rejected_source)
        rejected_environment = _environment_without_publication_authority()
        rejected_environment["MAKEFLAGS"] = (
            hostile_makeflags + " MFLAGS=HOSTILE-COMMAND-VARIABLE"
        )
        rejected = subprocess.run(
            ["make", "--no-print-directory", "contract"],
            cwd=rejected_fixture,
            env=rejected_environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(rejected.returncode, 2)
        self.assertIn(b"MFLAGS must be generated by make", rejected.stderr)
        self.assertFalse(rejected_sentinel.exists())

        for option, expected_statuses in (
            ("-n", {0}),
            # GNU Make 3.81 can report its historical recursive `wait` error
            # after every -t child correctly returns without running a recipe.
            ("-t", {0, 2}),
            # A recursive phony -q result of 1 may be mapped to parent status 2.
            ("-q", {1, 2}),
        ):
            with self.subTest(option=option):
                fixture = self.work / f"recursive-control-{option[1:]}"
                fixture.mkdir(mode=0o700)
                sentinel = fixture / "non-recursive-action-ran"
                replacement = f"\t@touch {shlex.quote(str(sentinel))}"
                modified = make_source.replace(
                    "\t./tools/check_mvp_contract.py", replacement, 1
                )
                self.assertNotEqual(modified, make_source)
                _write(fixture / "Makefile", modified)
                completed = subprocess.run(
                    [
                        "make",
                        option,
                        "--no-print-directory",
                        "verify-production",
                        "PLATFORMIO=/recursive/pio",
                        "PYTHON=/recursive/python",
                    ],
                    cwd=fixture,
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertIn(
                    completed.returncode,
                    expected_statuses,
                    completed.stdout.decode("utf-8", "replace")
                    + completed.stderr.decode("utf-8", "replace"),
                )
                self.assertFalse(sentinel.exists())
                if option == "-t" and completed.returncode == 2:
                    self.assertIn(b"wait: No child processes", completed.stderr)
                    self.assertEqual(
                        completed.stdout.count(b"Nothing to be done for"), 8
                    )
                if option == "-q" and completed.returncode == 2:
                    self.assertIn(b"[verify-production] Error 1", completed.stderr)
                if option == "-n":
                    output = completed.stdout.decode("utf-8")
                    self.assertNotIn("HOSTILE-MFLAGS-MUST-NOT-BE-FORWARDED", output)
                    for name, value in authority.items():
                        with self.subTest(recursive_authority=name):
                            self.assertEqual(
                                output.count(f"{name}='{value}'"), 2
                            )
                    for target in (
                        "verify",
                        "protocol-production",
                        "android-production",
                        "android-instrumentation",
                        "edge-production",
                        "docs",
                    ):
                        line = next(
                            item
                            for item in output.splitlines()
                            if f"make {target} " in item
                        )
                        self.assertNotIn("RANGELINK_ROLE", line)
                        self.assertNotIn("RANGELINK_TRIAD", line)

    def test_root_make_shell_quotes_production_authorities_as_data(self) -> None:
        repository = SCRIPT_DIR.parents[1]
        call_log = self.work / "make-authority-argv.bin"
        fake_python = self.work / "python authority's executable"
        _write(
            fake_python,
            b"""#!/usr/bin/env bash
set -euo pipefail
: "${CALL_LOG:?}"
printf '%s\\0' "$@" >"${CALL_LOG}"
""",
            0o700,
        )
        shell_sentinel = self.work / "shell-substitution-must-not-run"
        make_sentinel = self.work / "make-function-must-not-run"
        role1_spec = str(self.work / "release spec 'one.json")
        role2_spec = str(
            self.work / f"release`touch {shell_sentinel}`two.json"
        )
        role3_spec = str(self.work / 'release "three".json')
        role1_output = str(self.work / "published role one")
        role2_output = str(self.work / "published role'two")
        role3_output = str(self.work / 'published role"three\\')
        triad_receipt = str(self.work / "triad receipt,with-comma.json")
        platformio = str(self.work / "platform io's executable")

        # Production authorities are fetched through GNU make's `value`
        # function, so commas and shell metacharacters remain literal data.
        assignments = [
            f"PYTHON={fake_python}",
            f"RANGELINK_ROLE1_RELEASE_SPEC={role1_spec}",
            f"RANGELINK_ROLE2_RELEASE_SPEC={role2_spec}",
            f"RANGELINK_ROLE3_RELEASE_SPEC={role3_spec}",
            f"RANGELINK_ROLE1_OUTPUT_DIR={role1_output}",
            f"RANGELINK_ROLE2_OUTPUT_DIR={role2_output}",
            f"RANGELINK_ROLE3_OUTPUT_DIR={role3_output}",
            f"RANGELINK_TRIAD_RECEIPT_OUTPUT={triad_receipt}",
        ]
        environment = os.environ.copy()
        environment["CALL_LOG"] = str(call_log)
        completed = subprocess.run(
            ["make", "--no-print-directory", "production-artifacts", *assignments],
            cwd=repository,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr.decode("utf-8", "replace"),
        )
        self.assertFalse(shell_sentinel.exists())
        self.assertFalse(make_sentinel.exists())

        self.assertEqual(
            call_log.read_bytes().split(b"\0")[:-1],
            [
                value.encode()
                for value in (
                    "-I",
                    "-B",
                    "./tools/check_production_artifacts.py",
                    "--require-artifacts",
                    "--role1-release-spec",
                    role1_spec,
                    "--role1-output",
                    role1_output,
                    "--role2-release-spec",
                    role2_spec,
                    "--role2-output",
                    role2_output,
                    "--role3-release-spec",
                    role3_spec,
                    "--role3-output",
                    role3_output,
                    "--triad-receipt",
                    triad_receipt,
                )
            ],
        )

        dry_run = subprocess.run(
            [
                "make",
                "-n",
                "--no-print-directory",
                "firmware-production",
                f"PLATFORMIO={platformio}",
                *assignments,
            ],
            cwd=repository,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(dry_run.returncode, 0)
        output = dry_run.stdout.decode("utf-8")
        marker = "cd firmware && MAKEFLAGS="
        self.assertIn(marker, output)
        # `make -n` preserves recipe continuation backslashes.  `shlex` keeps
        # those escaped newlines as tokens, while the executing shell removes
        # them before argv construction.
        size_gate_argv = [
            argument
            for argument in shlex.split(output[output.rindex(marker) :])
            if argument != "\n"
        ]
        self.assertEqual(
            size_gate_argv[:3],
            ["cd", "firmware", "&&"],
        )
        self.assertTrue(size_gate_argv[3].startswith("MAKEFLAGS="))
        self.assertIn("-n", size_gate_argv[3])
        self.assertEqual(
            size_gate_argv[4:],
            [
                "MAKEOVERRIDES=",
                f"PIO={platformio}",
                "./scripts/check_firmware_sizes.sh",
                "--role1-release-spec",
                role1_spec,
                "--role2-release-spec",
                role2_spec,
                "--role3-release-spec",
                role3_spec,
                "--role1-output-dir",
                role1_output,
                "--role2-output-dir",
                role2_output,
                "--role3-output-dir",
                role3_output,
                "--triad-receipt-output",
                triad_receipt,
            ],
        )
        self.assertFalse(shell_sentinel.exists())
        self.assertFalse(make_sentinel.exists())

        default_environment = environment.copy()
        default_environment.pop("PYTHON", None)
        default_interpreter = subprocess.run(
            [
                "make",
                "-n",
                "--no-print-directory",
                "production-artifacts",
                *assignments[1:],
            ],
            cwd=repository,
            env=default_environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(default_interpreter.returncode, 0)
        default_argv = shlex.split(
            default_interpreter.stdout.decode("utf-8")
        )
        expected_python = repository / ".venv/bin/python"
        self.assertTrue(default_argv[0].startswith("MAKEFLAGS="))
        self.assertIn("-n", default_argv[0])
        self.assertEqual(
            default_argv[1:3],
            [
                "MAKEOVERRIDES=",
                str(expected_python) if expected_python.is_file() else "python3",
            ],
        )
        self.assertNotIn("$(if", default_interpreter.stdout.decode("utf-8"))

        call_log.unlink()
        make_syntax_path = str(
            self.work / f"triad $receipt,$(shell touch {make_sentinel}).json"
        )
        for label, spelling in (
            ("raw", make_syntax_path),
            ("make-escaped", make_syntax_path.replace("$", "$$")),
        ):
            with self.subTest(dollar_spelling=label):
                rejected_dollar = subprocess.run(
                    [
                        "make",
                        "--no-print-directory",
                        "production-artifacts",
                        *assignments[:-1],
                        "RANGELINK_TRIAD_RECEIPT_OUTPUT=" + spelling,
                    ],
                    cwd=repository,
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(rejected_dollar.returncode, 2)
                self.assertIn(
                    b"unsupported dollar character", rejected_dollar.stderr
                )
                self.assertFalse(call_log.exists())
                self.assertFalse(make_sentinel.exists())

    def test_root_make_executes_quoted_python_and_platformio_tools(self) -> None:
        repository = SCRIPT_DIR.parents[1]
        fixture = self.work / "quoted direct tool fixture"
        fixture.mkdir(mode=0o700)
        _write(fixture / "Makefile", (repository / "Makefile").read_bytes())
        _write(
            fixture / "firmware/scripts/fetch_dependencies.sh",
            b"#!/usr/bin/env bash\nset -euo pipefail\n",
            0o700,
        )

        python_log = self.work / "quoted-python-calls.bin"
        platformio_log = self.work / "quoted-platformio-calls.bin"
        fake_python = self.work / "python tool's `false` executable"
        fake_platformio = self.work / "platform io's `false` executable"
        _write(
            fake_python,
            b"""#!/usr/bin/env bash
set -euo pipefail
: "${PYTHON_CALL_LOG:?}"
printf 'CALL\\0' >>"${PYTHON_CALL_LOG}"
printf '%s\\0' "$@" >>"${PYTHON_CALL_LOG}"
""",
            0o700,
        )
        _write(
            fake_platformio,
            b"""#!/usr/bin/env bash
set -euo pipefail
: "${PLATFORMIO_CALL_LOG:?}"
printf 'CALL\\0' >>"${PLATFORMIO_CALL_LOG}"
printf '%s\\0' "$@" >>"${PLATFORMIO_CALL_LOG}"
""",
            0o700,
        )

        def read_calls(path: Path) -> list[list[str]]:
            return [
                [
                    argument.decode("utf-8")
                    for argument in record.split(b"\0")
                    if argument
                ]
                for record in path.read_bytes().split(b"CALL\0")[1:]
            ]

        environment = _environment_without_publication_authority()
        environment.update(
            {
                "PLATFORMIO_CALL_LOG": str(platformio_log),
                "PYTHON_CALL_LOG": str(python_log),
            }
        )
        protocol = subprocess.run(
            [
                "make",
                "--no-print-directory",
                "protocol-production",
                f"PYTHON={fake_python}",
            ],
            cwd=fixture,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(
            protocol.returncode,
            0,
            protocol.stderr.decode("utf-8", "replace"),
        )
        self.assertEqual(
            read_calls(python_log),
            [
                ["tools/protocol_codegen.py", "--check"],
                [
                    "-m",
                    "unittest",
                    "discover",
                    "-s",
                    "tools/tests",
                    "-p",
                    "test_*.py",
                    "-v",
                ],
            ],
        )

        python_log.unlink()
        firmware = subprocess.run(
            [
                "make",
                "--no-print-directory",
                "firmware",
                f"PLATFORMIO={fake_platformio}",
                f"PYTHON={fake_python}",
            ],
            cwd=fixture,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(
            firmware.returncode,
            0,
            firmware.stderr.decode("utf-8", "replace"),
        )
        self.assertEqual(
            read_calls(platformio_log),
            [
                ["run", "-e", "rangelink_diagnostic"],
                ["run", "-e", "rangelink_diagnostic", "-t", "idedata"],
            ],
        )
        self.assertEqual(
            read_calls(python_log),
            [
                [
                    "firmware/scripts/check_build_flash_layout.py",
                    "rangelink_diagnostic",
                    "--build-dir",
                    str(fixture.resolve() / "firmware/.pio/diagnostic-core/build/rangelink_diagnostic"),
                ]
            ],
        )

    def test_new_phase2_runners_preserve_python_authority_and_host_only_scope(
        self,
    ) -> None:
        for name in (
            "run_device_production_readback_tests.sh",
            "run_platform_migration_release_tests.sh",
            "run_power_cut_campaign_tests.sh",
        ):
            with self.subTest(name=name):
                path = SCRIPT_DIR / name
                source = path.read_text(encoding="utf-8")
                self.assertTrue(path.stat().st_mode & 0o100)
                self.assertIn('if [[ -n "${PYTHON:-}" ]]', source)
                self.assertIn('python_command="${PYTHON}"', source)
                self.assertIn('"${python_command}"', source)

        power_cut_runner = (
            SCRIPT_DIR / "run_power_cut_campaign_tests.sh"
        ).read_text(encoding="utf-8")
        self.assertEqual(
            power_cut_runner.count(
                "firmware.scripts.tests.test_power_cut_campaign"
            ),
            1,
        )
        self.assertEqual(power_cut_runner.count("-m py_compile"), 1)
        self.assertIn("power_cut_campaign.py", power_cut_runner)
        self.assertIn("power_cut_fake_runner.py", power_cut_runner)
        self.assertIn("PYTHONPYCACHEPREFIX", power_cut_runner)
        self.assertIn("hardware qualification remains external", power_cut_runner)

    def test_firmware_size_gate_routes_exact_role_specs_and_propagates_failure(
        self,
    ) -> None:
        gate_source = (SCRIPT_DIR / "check_firmware_sizes.sh").read_bytes()
        fixture = self.work / "size-gate-fixture"
        scripts = fixture / "firmware/scripts"
        gate = scripts / "check_firmware_sizes.sh"
        _write(gate, gate_source, 0o500)
        _write(
            scripts / "production_temp_root.sh",
            (SCRIPT_DIR / "production_temp_root.sh").read_bytes(),
            0o400,
        )
        _write(scripts / "check_build_flash_layout.py", b"# fake checker\n")
        log = self.work / "size-gate.log"
        _write(log, b"")
        role1_spec = self.work / "role1.json"
        role2_spec = self.work / "role2.json"
        role3_spec = self.work / "role3.json"
        _write(role1_spec, b"role1\n")
        _write(role2_spec, b"role2\n")
        _write(role3_spec, b"role3\n")

        wrapper = b"""#!/usr/bin/env bash
set -euo pipefail
base="$(basename "$0")"
if [[ "$base" == build_production.sh ]]; then
    expected_environment=rangelink_production
    expected_spec="$EXPECTED_ROLE1_SPEC"
    expected_output="${EXPECTED_ROLE1_OUTPUT:-}"
elif [[ "$base" == build_production_rescue.sh ]]; then
    expected_environment=rangelink_production_rescue
    expected_spec="$EXPECTED_ROLE2_SPEC"
    expected_output="${EXPECTED_ROLE2_OUTPUT:-}"
else
    expected_environment=rangelink_production_v5
    expected_spec="$EXPECTED_ROLE3_SPEC"
    expected_output="${EXPECTED_ROLE3_OUTPUT:-}"
fi
[[ -z "${PIO+x}" && -z "${PYTHON+x}" ]] || exit 90
[[ -z "${RANGELINK_BUILD_BOOTSTRAP_ROOT+x}" ]] || exit 91
[[ -z "${RANGELINK_BUILD_SOURCE_SCRIPT_DIR+x}" ]] || exit 92
[[ -z "${RANGELINK_PRODUCTION_REPOSITORY_ROOT+x}" ]] || exit 93
[[ "${RANGELINK_PLATFORMIO_CORE_ROOT}" == "$EXPECTED_CORE" ]] || exit 94
[[ "${RANGELINK_PRODUCTION_ENV}" == "$expected_environment" ]] || exit 95
[[ $# -eq 4 && "$1" == --release-spec && "$2" == "$expected_spec" ]] || exit 96
[[ "$3" == --output-dir ]] || exit 97
if [[ -n "$expected_output" ]]; then
    [[ "$4" == "$expected_output" ]] || exit 98
else
    case "$4" in
        "$EXPECTED_TEMP_ROOT"/rangelink-size-gate.*/"$expected_environment") ;;
        *) exit 98 ;;
    esac
fi
printf 'wrapper|%s|%s|%s\n' "$expected_environment" "$2" "$4" >>"$CALL_LOG"
if [[ "$expected_environment" == rangelink_production_rescue && "${FAIL_ROLE2:-}" == 1 ]]; then
    exit 29
fi
if [[ "$expected_environment" == rangelink_production_v5 && "${FAIL_ROLE3:-}" == 1 ]]; then
    exit 30
fi
mkdir -m 700 -- "$4"
"""
        _write(scripts / "build_production.sh", wrapper, 0o500)
        _write(scripts / "build_production_rescue.sh", wrapper, 0o500)
        _write(scripts / "build_production_v5.sh", wrapper, 0o500)

        fake_pio = self.work / "fake-pio"
        _write(
            fake_pio,
            b"""#!/usr/bin/env bash
set -euo pipefail
project=
arguments=("$@")
for ((index=0; index<${#arguments[@]}; index++)); do
    if [[ "${arguments[$index]}" == -d ]]; then
        project="${arguments[$((index + 1))]}"
    fi
done
[[ -n "$project" && "$*" == *"-e rangelink_diagnostic"* ]] || exit 80
mkdir -p -- "$project/.pio/build/rangelink_diagnostic"
printf diagnostic >"$project/.pio/build/rangelink_diagnostic/firmware.bin"
printf 'pio|%s\n' "$*" >>"$CALL_LOG"
""",
            0o500,
        )
        diagnostic_python = self.work / "diagnostic-python"
        _write(
            diagnostic_python,
            b"""#!/usr/bin/env bash
set -euo pipefail
[[ "$2" == --environment && "$3" == rangelink_diagnostic ]] || exit 81
printf 'diagnostic-checker|%s\n' "$3" >>"$CALL_LOG"
""",
            0o500,
        )
        core = (self.work / "size-gate-core").resolve()
        production_python = core / "rangelink_production/penv/bin/python"
        _write(
            production_python,
            b"""#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == -E && "$2" == -s && "$3" == -B ]] || exit 82
case "$(basename "$4")" in
    check_build_flash_layout.py)
        [[ "$5" == --environment && "$7" == --release-spec ]] || exit 83
        [[ "$9" == --published-build-output ]] || exit 84
        if [[ "$6" == rangelink_production ]]; then
            [[ "$8" == "$EXPECTED_ROLE1_SPEC" ]] || exit 85
        elif [[ "$6" == rangelink_production_rescue ]]; then
            [[ "$8" == "$EXPECTED_ROLE2_SPEC" ]] || exit 86
        else
            [[ "$6" == rangelink_production_v5 && "$8" == "$EXPECTED_ROLE3_SPEC" ]] || exit 89
        fi
        if [[ "$6" == rangelink_production ]]; then
            expected_output="${EXPECTED_ROLE1_OUTPUT:-}"
        elif [[ "$6" == rangelink_production_rescue ]]; then
            expected_output="${EXPECTED_ROLE2_OUTPUT:-}"
        else
            expected_output="${EXPECTED_ROLE3_OUTPUT:-}"
        fi
        if [[ -n "$expected_output" ]]; then
            [[ "${10}" == "$expected_output" ]] || exit 87
        else
            case "${10}" in
                "$EXPECTED_TEMP_ROOT"/rangelink-size-gate.*/"$6") ;;
                *) exit 87 ;;
            esac
        fi
        [[ -d "${10}" ]] || exit 88
        printf 'published-checker|%s|%s|%s\n' "$6" "$8" "${10}" >>"$CALL_LOG"
        ;;
    verify_production_role_triad.py)
        if [[ -n "${EXPECTED_TRIAD_RECEIPT:-}" ]]; then
            [[ $# -eq 18 ]] || exit 100
        else
            [[ $# -eq 16 ]] || exit 100
        fi
        [[ "$5" == --role1-release-spec && "$6" == "$EXPECTED_ROLE1_SPEC" ]] || exit 101
        [[ "$7" == --role1-output && -d "$8" ]] || exit 102
        [[ "$9" == --role2-release-spec && "${10}" == "$EXPECTED_ROLE2_SPEC" ]] || exit 103
        [[ "${11}" == --role2-output && -d "${12}" ]] || exit 104
        [[ "${13}" == --role3-release-spec && "${14}" == "$EXPECTED_ROLE3_SPEC" ]] || exit 105
        [[ "${15}" == --role3-output && -d "${16}" ]] || exit 106
        [[ "$(dirname "$8")" == "$(dirname "${12}")" ]] || exit 107
        [[ "$(dirname "$8")" == "$(dirname "${16}")" ]] || exit 108
        if [[ -n "${EXPECTED_TRIAD_RECEIPT:-}" ]]; then
            [[ "${17}" == --receipt-output ]] || exit 110
            [[ "${18}" == "$EXPECTED_TRIAD_RECEIPT" ]] || exit 111
        fi
        printf 'triad-checker|%s|%s|%s|%s|%s|%s|%s\n' \
            "$6" "$8" "${10}" "${12}" "${14}" "${16}" \
            "${EXPECTED_TRIAD_RECEIPT:-}" >>"$CALL_LOG"
        [[ "${FAIL_TRIAD:-}" != 1 ]] || exit 31
        if [[ -n "${EXPECTED_TRIAD_RECEIPT:-}" ]]; then
            printf 'canonical-triad-receipt\n' >"${EXPECTED_TRIAD_RECEIPT}"
        fi
        ;;
    *) exit 109 ;;
esac
""",
            0o500,
        )
        real_temp = (self.work / "canonical-tmp").resolve()
        real_temp.mkdir(mode=0o700)
        alias_temp = self.work / "tmp-alias"
        alias_temp.symlink_to(real_temp, target_is_directory=True)
        environment = _environment_without_publication_authority()
        environment.update(
            {
                "CALL_LOG": str(log),
                "EXPECTED_CORE": str(core),
                "EXPECTED_ROLE1_SPEC": str(role1_spec),
                "EXPECTED_ROLE2_SPEC": str(role2_spec),
                "EXPECTED_ROLE3_SPEC": str(role3_spec),
                "EXPECTED_TEMP_ROOT": str(real_temp),
                "PIO": str(fake_pio),
                "PYTHON": str(diagnostic_python),
                "RANGELINK_BUILD_BOOTSTRAP_ROOT": "attacker-bootstrap",
                "RANGELINK_BUILD_SOURCE_SCRIPT_DIR": "attacker-scripts",
                "RANGELINK_PLATFORMIO_CORE_ROOT": str(core),
                "RANGELINK_PRODUCTION_REPOSITORY_ROOT": "attacker-repository",
                "TMPDIR": str(real_temp),
            }
        )
        arguments = [
            "bash",
            str(gate),
            "--role2-release-spec",
            str(role2_spec),
            "--role1-release-spec",
            str(role1_spec),
            "--role3-release-spec",
            str(role3_spec),
        ]

        partial = subprocess.run(
            arguments + ["--role1-output-dir", str(self.work / "partial-role1")],
            cwd=fixture,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(partial.returncode, 2)
        self.assertIn(b"triad receipt", partial.stderr)
        self.assertEqual(log.read_bytes(), b"")
        self.assertEqual(list(real_temp.iterdir()), [])

        completed = subprocess.run(
            arguments,
            cwd=fixture,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr.decode("utf-8", "replace"),
        )
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            [line.split("|", 1)[0] for line in calls],
            [
                "pio",
                "pio",
                "diagnostic-checker",
                "wrapper",
                "published-checker",
                "wrapper",
                "published-checker",
                "wrapper",
                "published-checker",
                "triad-checker",
            ],
        )
        self.assertEqual(len([line for line in calls if line.startswith("pio|")]), 2)
        wrapper_calls = [line.split("|") for line in calls if line.startswith("wrapper|")]
        published_calls = [
            line.split("|") for line in calls if line.startswith("published-checker|")
        ]
        for index, (expected_environment, expected_spec) in enumerate(
            (
                ("rangelink_production", str(role1_spec)),
                ("rangelink_production_rescue", str(role2_spec)),
                ("rangelink_production_v5", str(role3_spec)),
            )
        ):
            self.assertEqual(wrapper_calls[index][1:3], [expected_environment, expected_spec])
            self.assertEqual(published_calls[index][1:3], [expected_environment, expected_spec])
            self.assertEqual(wrapper_calls[index][3], published_calls[index][3])
            output = Path(wrapper_calls[index][3])
            self.assertEqual(output.parent.parent, real_temp)
            self.assertTrue(output.parent.name.startswith("rangelink-size-gate."))
        self.assertNotIn(str(alias_temp), "\n".join(calls))

        _write(log, b"")
        environment["FAIL_ROLE2"] = "1"
        failed = subprocess.run(
            arguments,
            cwd=fixture,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(failed.returncode, 29)
        failure_calls = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            len(
                [
                    line
                    for line in failure_calls
                    if line.startswith("published-checker|rangelink_production_rescue|")
                ]
            ),
            0,
        )

        _write(log, b"")
        environment.pop("FAIL_ROLE2", None)
        environment["FAIL_ROLE3"] = "1"
        failed_role3 = subprocess.run(
            arguments,
            cwd=fixture,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(failed_role3.returncode, 30)
        self.assertEqual(
            len(
                [
                    line
                    for line in log.read_text(encoding="utf-8").splitlines()
                    if line.startswith(
                        "published-checker|rangelink_production_v5|"
                    )
                ]
            ),
            0,
        )

        _write(log, b"")
        environment.pop("FAIL_ROLE3", None)
        environment["FAIL_TRIAD"] = "1"
        failed_triad = subprocess.run(
            arguments,
            cwd=fixture,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(failed_triad.returncode, 31)
        self.assertEqual(
            len(
                [
                    line
                    for line in log.read_text(encoding="utf-8").splitlines()
                    if line.startswith("triad-checker|")
                ]
            ),
            1,
        )
        self.assertNotIn(
            b"Firmware size and Schema-3 production publication gates (roles 1/2/3): PASS",
            failed_triad.stdout,
        )

        def run_retained(
            label: str, failure_variable: str | None = None
        ) -> tuple[subprocess.CompletedProcess[bytes], tuple[Path, Path, Path], Path]:
            retained_root = self.work / f"retained-{label}"
            retained_root.mkdir(mode=0o700)
            outputs = tuple(
                retained_root / name for name in ("role1", "role2", "role3")
            )
            receipt = retained_root / "triad-receipt.json"
            retained_environment = environment.copy()
            for variable in ("FAIL_ROLE2", "FAIL_ROLE3", "FAIL_TRIAD"):
                retained_environment.pop(variable, None)
            retained_environment.update(
                {
                    "EXPECTED_ROLE1_OUTPUT": str(outputs[0]),
                    "EXPECTED_ROLE2_OUTPUT": str(outputs[1]),
                    "EXPECTED_ROLE3_OUTPUT": str(outputs[2]),
                    "EXPECTED_TRIAD_RECEIPT": str(receipt),
                }
            )
            if failure_variable is not None:
                retained_environment[failure_variable] = "1"
            retained_arguments = arguments + [
                "--role1-output-dir",
                str(outputs[0]),
                "--role2-output-dir",
                str(outputs[1]),
                "--role3-output-dir",
                str(outputs[2]),
                "--triad-receipt-output",
                str(receipt),
            ]
            _write(log, b"")
            result = subprocess.run(
                retained_arguments,
                cwd=fixture,
                env=retained_environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(list(real_temp.iterdir()), [])
            return result, outputs, receipt

        retained, retained_outputs, retained_receipt = run_retained("success")
        self.assertEqual(
            retained.returncode,
            0,
            retained.stderr.decode("utf-8", "replace"),
        )
        self.assertTrue(all(path.is_dir() for path in retained_outputs))
        self.assertEqual(retained_receipt.read_bytes(), b"canonical-triad-receipt\n")
        retained_calls = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(retained_calls), 10)
        self.assertEqual(
            [
                Path(line.split("|")[3])
                for line in retained_calls
                if line.startswith("wrapper|")
            ],
            list(retained_outputs),
        )
        self.assertEqual(
            retained_calls[-1].split("|")[-1], str(retained_receipt)
        )

        failed_role2_retained, role2_outputs, role2_receipt = run_retained(
            "role2-failure", "FAIL_ROLE2"
        )
        self.assertEqual(failed_role2_retained.returncode, 29)
        self.assertTrue(role2_outputs[0].is_dir())
        self.assertFalse(role2_outputs[1].exists())
        self.assertFalse(role2_outputs[2].exists())
        self.assertFalse(role2_receipt.exists())

        failed_role3_retained, role3_outputs, role3_receipt = run_retained(
            "role3-failure", "FAIL_ROLE3"
        )
        self.assertEqual(failed_role3_retained.returncode, 30)
        self.assertTrue(role3_outputs[0].is_dir())
        self.assertTrue(role3_outputs[1].is_dir())
        self.assertFalse(role3_outputs[2].exists())
        self.assertFalse(role3_receipt.exists())

        failed_triad_retained, triad_outputs, triad_receipt = run_retained(
            "triad-failure", "FAIL_TRIAD"
        )
        self.assertEqual(failed_triad_retained.returncode, 31)
        self.assertTrue(all(path.is_dir() for path in triad_outputs))
        self.assertFalse(triad_receipt.exists())

    def test_validate_parser_requires_phase_evidence_and_has_no_link_capture(self) -> None:
        validate_parser = next(
            action.choices["validate"]
            for action in build_contract.build_parser()._actions
            if getattr(action, "choices", None) and "validate" in action.choices
        )
        actions = {action.dest: action for action in validate_parser._actions}
        self.assertIn("phase_evidence_dir", actions)
        self.assertTrue(actions["phase_evidence_dir"].required)
        self.assertNotIn("link_capture_dir", actions)
        self.assertNotIn("idedata", actions)

    def test_phase_validator_receives_only_external_authority_inputs(self) -> None:
        self.prepare()
        self.validate("external-phase-authority")
        authority_call = self.phase_authority_call
        self.assertEqual(authority_call.args, (self.phase_evidence_dir,))
        self.assertEqual(
            authority_call.kwargs,
            {
                "base_binding": mock.ANY,
                "build_root": self.build_root.resolve()
                / "rangelink_production",
                "expected_source_date_epoch": json.loads(
                    self.context.read_bytes()
                )["source"]["sourceDateEpoch"],
                "platformio_core_dir": self.core,
                "project_directory": self.workspace_root.resolve() / "firmware",
            },
        )
        validation_call = self.phase_validation_call
        self.assertEqual(validation_call.args, (self.phase_evidence_dir,))
        self.assertEqual(
            validation_call.kwargs,
            {
                "action_cwd": self.workspace_root.resolve() / "firmware",
                "build_root": self.build_root.resolve() / "rangelink_production",
                "expected_binding": self.phase_authority["binding"],
                "expected_boot_app0": self.core.resolve()
                / "packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin",
                "expected_environment_sha256": self.phase_authority[
                    "environmentSha256"
                ],
                "expected_environment_keys": self.phase_authority[
                    "environmentKeys"
                ],
                "expected_executable_roots": self.phase_authority[
                    "executableRoots"
                ],
                "expected_firmware_elf": self.build_root.resolve()
                / "rangelink_production/firmware.elf",
                "expected_immutable_input_roots": self.phase_authority[
                    "immutableRoots"
                ],
                "expected_input_roots": self.phase_authority["inputRoots"],
                "expected_spawn_delegates": self.phase_authority[
                    "spawnDelegates"
                ],
                "expected_temporary_directory": self.phase_authority[
                    "temporaryDirectory"
                ],
                "allowed_role_translation_units": (
                    ota_common.role_project_owned_translation_unit_allowlist(1)
                ),
                "forbidden_role_translation_units": (
                    build_contract.ROLE1_FORBIDDEN_COMPILED_TRANSLATION_UNITS
                ),
                "required_role_translation_units": (
                    build_contract.ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS
                ),
            },
        )

    def test_phase_contract_requires_exactly_one_canonical_trailing_newline(
        self,
    ) -> None:
        context = self.capture()
        release_root = self.work / "canonical-phase-contract-release"
        evidence = release_root / "phase-evidence"
        temporary = release_root / "scons-tmp"
        home = release_root / "scons-home"
        for directory in (evidence, temporary, home):
            directory.mkdir(parents=True, mode=0o700)
        source_date_epoch = context["source"]["sourceDateEpoch"]
        self.assertIsInstance(source_date_epoch, str)
        child = phase_contract.sealed_child_environment(
            home.resolve(), temporary.resolve(), source_date_epoch
        )
        base_binding = {"imageRole": 1}
        binding = {
            **base_binding,
            "buildEnvironmentSha256": phase_contract.environment_sha256(child),
        }
        contract = {
            "binding": binding,
            "buildRoot": str(self.build_root.resolve()),
            "childEnvironment": child,
            "evidenceDirectory": str(evidence.resolve()),
            "executableAuthorityRoots": [],
            "immutableInputRoots": [],
            "projectDirectory": str(self.repository.resolve()),
            "schema": 1,
            "temporaryDirectory": str(temporary.resolve()),
            "upstreamFiles": {},
            "writableInputRoots": [str(release_root.resolve())],
        }
        canonical = canonical_json(contract)
        self.assertEqual(phase_contract.canonical_json_line(contract), canonical)
        self.assertTrue(canonical.endswith(b"\n"))
        self.assertFalse(canonical.endswith(b"\n\n"))
        contract_path = release_root / "production-scons-phase-contract.json"

        def load() -> dict[str, object]:
            return build_contract._load_phase_authority(
                evidence,
                build_root=self.build_root.resolve(),
                project_directory=self.repository.resolve(),
                platformio_core_dir=self.core,
                base_binding=base_binding,
                expected_source_date_epoch=source_date_epoch,
            )

        with mock.patch(
            "create_production_scons_phase_contract.executable_roots",
            return_value=(),
        ), mock.patch(
            "create_production_scons_phase_contract.immutable_roots",
            return_value=(),
        ), mock.patch(
            "create_production_scons_phase_contract.upstream_files",
            return_value={},
        ), mock.patch(
            "scons_execution_trace_consumer.derive_scons_posix_delegate_authority",
            return_value={
                ("SCons.Platform.posix", "escape"): "11" * 32,
                ("SCons.Platform.posix", "subprocess_spawn"): "22" * 32,
            },
        ):
            contract_path.write_bytes(canonical)
            contract_path.chmod(0o600)
            authority = load()
            self.assertEqual(authority["binding"], binding)

            invalid_framings = {
                "missing-newline": canonical[:-1],
                "double-newline": canonical + b"\n",
                "crlf": canonical[:-1] + b"\r\n",
            }
            for label, encoded in invalid_framings.items():
                with self.subTest(label=label):
                    contract_path.write_bytes(encoded)
                    contract_path.chmod(0o600)
                    with self.assertRaisesRegex(
                        ProductionBuildContractError,
                        "phase contract schema/framing is invalid",
                    ):
                        load()

    def test_phase_contract_cannot_self_authorize_wrong_source_date_epoch(self) -> None:
        context = self.capture()
        release_root = self.work / "wrong-epoch-release"
        evidence = release_root / "phase-evidence"
        temporary = release_root / "scons-tmp"
        home = release_root / "scons-home"
        for directory in (evidence, temporary, home):
            directory.mkdir(parents=True, mode=0o700)
        expected_epoch = context["source"]["sourceDateEpoch"]
        self.assertIsInstance(expected_epoch, str)
        wrong_epoch = str(int(expected_epoch) + 1)
        child = {
            "HOME": str(home.resolve()),
            "IDF_COMPONENT_CHECK_NEW_VERSION": "0",
            "IDF_COMPONENT_OVERWRITE_MANAGED_COMPONENTS": "0",
            "IDF_COMPONENT_REGISTRY_URL": "http://127.0.0.1:9/",
            "IDF_COMPONENT_STORAGE_URL": "http://127.0.0.1:9/",
            "IDF_COMPONENT_STRICT_CHECKSUM": "0",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "SOURCE_DATE_EPOCH": wrong_epoch,
            "TMPDIR": str(temporary.resolve()),
            "TZ": "UTC",
        }
        contract = {
            "binding": {},
            "buildRoot": str(self.build_root.resolve()),
            "childEnvironment": child,
            "evidenceDirectory": str(evidence.resolve()),
            "executableAuthorityRoots": [],
            "immutableInputRoots": [],
            "projectDirectory": str(self.repository.resolve()),
            "schema": 1,
            "temporaryDirectory": str(temporary.resolve()),
            "upstreamFiles": {},
            "writableInputRoots": [str(release_root.resolve())],
        }
        contract_path = release_root / "production-scons-phase-contract.json"
        contract_path.write_bytes(canonical_json(contract))
        contract_path.chmod(0o600)
        with mock.patch(
            "create_production_scons_phase_contract.executable_roots",
            return_value=(),
        ), mock.patch(
            "create_production_scons_phase_contract.immutable_roots",
            return_value=(),
        ), mock.patch(
            "create_production_scons_phase_contract.upstream_files",
            return_value={},
        ), mock.patch(
            "scons_execution_trace_consumer.derive_scons_posix_delegate_authority",
            return_value={
                ("SCons.Platform.posix", "escape"): "11" * 32,
                ("SCons.Platform.posix", "subprocess_spawn"): "22" * 32,
            },
        ):
            with self.assertRaisesRegex(
                ProductionBuildContractError,
                "child environment differs from external authority",
            ):
                build_contract._load_phase_authority(
                    evidence,
                    build_root=self.build_root,
                    project_directory=self.repository,
                    platformio_core_dir=self.core,
                    base_binding={},
                    expected_source_date_epoch=expected_epoch,
                )
            child["SOURCE_DATE_EPOCH"] = expected_epoch
            child["IDF_COMPONENT_CHECK_NEW_VERSION"] = "1"
            contract_path.write_bytes(canonical_json(contract))
            contract_path.chmod(0o600)
            with self.assertRaisesRegex(
                ProductionBuildContractError,
                "child environment differs from external authority",
            ):
                build_contract._load_phase_authority(
                    evidence,
                    build_root=self.build_root,
                    project_directory=self.repository,
                    platformio_core_dir=self.core,
                    base_binding={},
                    expected_source_date_epoch=expected_epoch,
                )

    def test_terminal_flash_plan_digest_mismatch_publishes_nothing(self) -> None:
        self.prepare()
        output = self.root / "flash-plan-mismatch"
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "terminal flashPlan differs from the validated production artifact",
        ):
            self.validate(
                output.name,
                phase_flash_mutation=(3, "sha256", "ff" * 32),
            )
        self.assertFalse(output.exists())
        self.assertFalse(any(self.root.glob(f".{output.name}.tmp-*")))

    def test_pinned_platformio_bootloader_artifact_layout_is_consumed(self) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        self.assertTrue((environment / "bootloader.elf").is_file())
        self.assertTrue((environment / "bootloader/bootloader.map").is_file())
        self.assertFalse((environment / "bootloader/bootloader.elf").exists())
        evidence = self.validate("bootloader-layout-output")
        self.assertEqual(
            evidence["artifacts"]["bootloaderMap"]["sha256"],
            hashlib.sha256(
                (environment / "bootloader/bootloader.map").read_bytes()
            ).hexdigest(),
        )

    def test_exported_evidence_has_no_host_paths_and_raw_artifacts_stay_private(self) -> None:
        self.prepare()
        self.validate()
        output = self.root / "output"
        evidence = (output / "production-build-contract.json").read_bytes()
        self.assertNotIn(str(self.root).encode("utf-8"), evidence)
        self.assertNotIn(str(Path.home()).encode("utf-8"), evidence)
        for name in BUILD_OUTPUT_FILES:
            mode = stat.S_IMODE((output / name).stat().st_mode)
            self.assertEqual(mode & 0o077, 0, name)

    def test_live_modify_build_restore_cannot_change_snapshot_artifact(self) -> None:
        self.capture()
        snapshotted = (self.snapshot_root / "firmware/src/production_main.cpp").read_bytes()
        live = self.repository / "firmware/src/production_main.cpp"
        original = live.read_bytes()
        _write(live, b"int poisoned_during_build = 1;\n")
        self.assertEqual(
            (self.snapshot_root / "firmware/src/production_main.cpp").read_bytes(),
            snapshotted,
        )
        _write(live, original)
        self.configure()
        self.create_artifacts()
        self.validate()

    def test_bootstrap_and_post_capture_helpers_are_sealed_against_live_swaps(
        self,
    ) -> None:
        self.capture()
        bootstrap_root = self.work / "bootstrap"
        bootstrap_scripts = bootstrap_root / "repository/firmware/scripts"
        bootstrap_scripts.mkdir(parents=True, mode=0o700)
        for directory in (
            bootstrap_root,
            bootstrap_root / "repository",
            bootstrap_root / "repository/firmware",
            bootstrap_scripts,
        ):
            os.chmod(directory, 0o700)
        for name in BOOTSTRAP_SOURCE_FILES:
            _write(
                bootstrap_scripts / name,
                (self.snapshot_root / "firmware/scripts" / name).read_bytes(),
                0o500,
            )
        original_record = verify_bootstrap_sources(
            bootstrap_root, self.snapshot_root
        )

        for name in ("production_build_contract.py", "check_build_flash_layout.py"):
            live = self.repository / "firmware/scripts" / name
            original = live.read_bytes()
            _write(live, f"raise RuntimeError('live swap: {name}')\n")
            self.assertEqual(
                verify_bootstrap_sources(bootstrap_root, self.snapshot_root),
                original_record,
            )
            self.assertNotIn(
                b"live swap",
                (self.snapshot_root / "firmware/scripts" / name).read_bytes(),
            )
            _write(live, original)

        poisoned = bootstrap_scripts / "production_build_contract.py"
        os.chmod(poisoned, 0o600)
        _write(poisoned, b"raise RuntimeError('bootstrap swap')\n", 0o500)
        with self.assertRaises(ProductionBuildContractError):
            verify_bootstrap_sources(bootstrap_root, self.snapshot_root)

    def test_snapshot_uses_tracked_defaults_not_live_generated_sdkconfig(self) -> None:
        ignored = self.repository / "firmware/sdkconfig.rangelink_production"
        _write(ignored, "CONFIG_UNTRUSTED_LIVE_GENERATED_INPUT=y\n")
        with (self.repository / ".gitignore").open("a", encoding="utf-8") as output:
            output.write("firmware/sdkconfig.rangelink_production\n")
        self.capture()
        self.assertTrue(
            (self.snapshot_root / "firmware/sdkconfig.defaults").is_file()
        )
        self.assertFalse(
            (self.snapshot_root / "firmware/sdkconfig.rangelink_production").exists()
        )
        self.configure()
        self.assertNotIn(
            "CONFIG_UNTRUSTED_LIVE_GENERATED_INPUT",
            self.generated_sdkconfig.read_text(encoding="utf-8"),
        )

    def test_release_spec_binds_cmake_and_app_descriptor_project_versions(self) -> None:
        self.capture()
        self.configure()
        platformio = self.generated_platformio.read_text(encoding="utf-8")
        production = build_contract._environment_block(
            platformio, "rangelink_production"
        )
        rescue = build_contract._environment_block(
            platformio, "rangelink_production_rescue"
        )
        self.assertEqual(
            production.count(
                "board_build.cmake_extra_args = -DPROJECT_VER=9"
            ),
            1,
        )
        self.assertNotIn("board_build.cmake_extra_args", rescue)
        sdkconfig = self.generated_sdkconfig.read_text(encoding="utf-8")
        self.assertEqual(sdkconfig.count('CONFIG_APP_PROJECT_VER="9"'), 1)
        self.assertEqual(sdkconfig.count("CONFIG_BOOTLOADER_PROJECT_VER=9"), 1)
        self.assertEqual(
            sdkconfig.count("CONFIG_APP_PROJECT_VER_FROM_CONFIG=y"), 1
        )

    def test_role3_release_spec_selects_only_v5_environment(self) -> None:
        role3_value = dict(self.spec_value)
        role3_value.update(
            {
                "environment": "rangelink_production_v5",
                "imageRole": 3,
                "writerSchema": 5,
                "readableSchemaMask": 0x30,
                "targetPartition": "ota_0",
            }
        )
        role3_spec = self.work / "role3-release-spec.json"
        _write(role3_spec, canonical_json(role3_value))
        self.capture()
        platformio_output = self.work / "role3-generated.ini"
        sdkconfig_output = self.work / "role3-generated.sdkconfig"
        trust_header_output = self.work / "role3-generated-trust.h"
        self.assertEqual(
            configure_build_inputs(
                role3_spec,
                "rangelink_production_v5",
                self.snapshot_root / "firmware/platformio.ini",
                self.snapshot_root / "firmware/sdkconfig.defaults",
                self.build_root,
                platformio_output,
                sdkconfig_output,
                trust_header_output,
            ),
            ("rangelink_production_v5", 9, 3),
        )
        platformio = platformio_output.read_text(encoding="utf-8")
        operational = build_contract._environment_block(
            platformio, "rangelink_production_v5"
        )
        self.assertEqual(
            operational.count(
                "board_build.cmake_extra_args = -DPROJECT_VER=9"
            ),
            1,
        )
        self.assertIn("-DRANGELINK_OTA_IMAGE_ROLE=3", operational)
        self.assertIn("-DRANGELINK_OTA_WRITER_SCHEMA=5", operational)
        self.assertIn("-DRANGELINK_OTA_READABLE_SCHEMA_MASK=0x30", operational)
        self.assertNotIn(
            "board_build.cmake_extra_args",
            build_contract._environment_block(
                platformio, "rangelink_production"
            ),
        )

    def test_existing_cmake_extra_args_fail_project_version_binding(self) -> None:
        self.capture()
        base = self.snapshot_root / "firmware/platformio.ini"
        os.chmod(base, 0o600)
        base.write_text(
            platformio_text().replace(
                "[env:rangelink_production]\n",
                "[env:rangelink_production]\n"
                "BOARD_BUILD.CMAKE_EXTRA_ARGS = -DPROJECT_VER=attacker\n",
                1,
            ),
            encoding="utf-8",
        )
        os.chmod(base, 0o400)
        with self.assertRaisesRegex(
            ProductionBuildContractError, "cmake_extra_args must be absent"
        ):
            self.configure()

    def test_snapshot_tamper_fails_closed(self) -> None:
        self.prepare()
        target = self.snapshot_root / "firmware/src/production_main.cpp"
        os.chmod(target, 0o600)
        target.write_bytes(b"tampered\n")
        os.chmod(target, 0o400)
        with self.assertRaises(ProductionBuildContractError):
            self.validate()

    def test_platformio_cannot_replace_or_reopen_private_build_root(self) -> None:
        self.capture()
        record = audit_build_root_checkpoint(
            self.build_root, self.context, "before-platformio"
        )
        self.assertEqual(record["mode"], "0700")
        self.assertEqual(record["ownerUid"], os.getuid())

        os.chmod(self.build_root, 0o755)
        with self.assertRaises(ProductionBuildContractError):
            audit_build_root_checkpoint(self.build_root, self.context, "after-build")
        os.chmod(self.build_root, 0o700)

        self.build_root.rmdir()
        self.build_root.mkdir(mode=0o700)
        with self.assertRaises(ProductionBuildContractError):
            audit_build_root_checkpoint(self.build_root, self.context, "after-build")

    def test_outer_build_root_digest_detects_post_terminal_mutation(self) -> None:
        self.capture()
        artifact = self.build_root / "rangelink_production/firmware.bin"
        _write(artifact, b"sealed-terminal-image")
        before = audit_build_root_digest(self.build_root, self.context)
        self.assertEqual(before["fileCount"], 1)
        _write(artifact, b"mutated-after-terminal")
        after = audit_build_root_digest(self.build_root, self.context)
        self.assertNotEqual(before, after)

    def test_build_wrapper_uses_one_sealed_default_scons_invocation(self) -> None:
        wrapper = (SCRIPT_DIR / "build_production.sh").read_text(encoding="utf-8")
        self.assertEqual(wrapper.count('"${pio_command}" run -v'), 1)
        # One SCons build plus capture/check and a failure-only derivation
        # consumer. None of the stack commands invokes PlatformIO/SCons.
        # PlatformIO plus capture/check and fail-only derivation each execute
        # in the same network-denied, empty-environment boundary.
        self.assertEqual(wrapper.count("/usr/bin/env -i"), 4)
        self.assertEqual(wrapper.count("--disable-auto-clean"), 1)
        self.assertIn(
            '"${pio_command}" run -v \\\n'
            '    --disable-auto-clean \\\n'
            '    -d "${build_project_dir}" \\\n'
            '    -c "${generated_platformio}" \\\n'
            '    -e "${production_environment}"',
            wrapper,
        )
        self.assertNotIn("-t idedata", wrapper)
        for legacy in (
            "capture-link-evidence",
            "restore-link-evidence",
            "canonicalize-images",
        ):
            self.assertNotIn(legacy, wrapper)
        self.assertIn(
            '"${bootstrap_script_dir}/production_build_contract.py" context',
            wrapper,
        )
        self.assertIn(
            '"${sealed_script_dir}/create_production_scons_phase_contract.py"',
            wrapper,
        )
        self.assertEqual(wrapper.count("--phase before-platformio"), 1)
        self.assertEqual(wrapper.count("build-root-digest"), 2)
        self.assertEqual(wrapper.count('--phase-evidence-dir "${phase_evidence_dir}"'), 1)
        self.assertIn(
            'production_core_dir="${pio_core_root}/rangelink_production"', wrapper
        )
        self.assertEqual(wrapper.count("preflight-output"), 1)
        self.assertLess(
            wrapper.index("preflight-output"),
            wrapper.index('release_temp_dir="$(rangelink_make_private_temp_directory'),
        )

    def test_post_capture_helpers_use_only_audited_python_runtime(self) -> None:
        wrapper = (SCRIPT_DIR / "build_production.sh").read_text(encoding="utf-8")
        self.assertIn(
            'python_command="${production_core_dir}/penv/bin/python"', wrapper
        )
        self.assertNotIn('${repository_dir}/.venv/bin/python', wrapper)
        self.assertIn('python_runner=("${python_command}" -E -s -B)', wrapper)
        self.assertGreaterEqual(wrapper.count('"${python_runner[@]}"'), 8)
        self.assertIn("unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONINSPECT", wrapper)

    def test_platformio_consumes_only_disposable_workspace(self) -> None:
        wrapper = (SCRIPT_DIR / "build_production.sh").read_text(encoding="utf-8")
        self.assertEqual(wrapper.count('-d "${build_project_dir}"'), 1)
        self.assertNotIn('-d "${source_snapshot_root}/firmware"', wrapper)
        self.assertIn('"RANGELINK_SCONS_PHASE_CONTRACT=${phase_contract}"', wrapper)
        self.assertNotIn("IDF_COMPONENT_OVERWRITE_MANAGED_COMPONENTS=1", wrapper)
        for variable in (
            "IDF_COMPONENT_CHECK_NEW_VERSION",
            "IDF_COMPONENT_OVERWRITE_MANAGED_COMPONENTS",
            "IDF_COMPONENT_STRICT_CHECKSUM",
            "IDF_COMPONENT_REGISTRY_URL",
            "IDF_COMPONENT_STORAGE_URL",
        ):
            self.assertIn(f'"{variable}=${{phase_environment_fields[', wrapper)
        self.capture()
        authority = self.snapshot_root / "firmware/src/production_main.cpp"
        workspace = self.workspace_root / "firmware/src/production_main.cpp"
        self.assertEqual(authority.read_bytes(), workspace.read_bytes())
        self.assertEqual(stat.S_IMODE(authority.stat().st_mode) & 0o222, 0)
        self.assertNotEqual(stat.S_IMODE(workspace.stat().st_mode) & 0o200, 0)

    def test_build_wrapper_propagates_bootstrap_child_failure_without_output(
        self,
    ) -> None:
        output = self.work / "must-not-exist"
        environment = os.environ.copy()
        for name in (
            "RANGELINK_BUILD_BOOTSTRAP_ROOT",
            "RANGELINK_BUILD_SOURCE_SCRIPT_DIR",
            "RANGELINK_PRODUCTION_REPOSITORY_ROOT",
        ):
            environment.pop(name, None)
        completed = subprocess.run(
            [
                "bash",
                str(SCRIPT_DIR / "build_production.sh"),
                "--release-spec",
                str(self.spec),
                "--invalid-output-option",
                str(output),
            ],
            cwd=SCRIPT_DIR.parents[1],
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn(b"production", completed.stderr)
        self.assertFalse(output.exists())

    def test_build_wrapper_propagates_complete_helper_stdout_nonzero(self) -> None:
        fake_python = self.work / "complete-then-fail-python"
        _write(
            fake_python,
            "#!/bin/sh\n"
            "case \"${5:-}\" in\n"
            "  preflight-output) exit 0 ;;\n"
            "  context)\n"
            "    printf '%s\\n' fixture-nonce clean-git\n"
            "    [ \"${FAIL_STAGE:-}\" = context ] && exit 17\n"
            "    ;;\n"
            "  bootstrap-check) exit 0 ;;\n"
            "  configure)\n"
            "    printf '%s\\n' rangelink_production 9 3\n"
            "    [ \"${FAIL_STAGE:-}\" = configure ] && exit 18\n"
            "    ;;\n"
            "  *) exit 19 ;;\n"
            "esac\n"
            "exit 0\n",
            0o500,
        )
        wrapper_cores = self.work / "wrapper-cores"
        wrapper_cores.mkdir(mode=0o700)
        wrapper_core = wrapper_cores / "rangelink_production"
        _write(
            wrapper_core / "penv/bin/pio",
            "#!/bin/sh\nexit 0\n",
            0o500,
        )
        _write(
            wrapper_core / "penv/bin/python",
            fake_python.read_bytes(),
            0o500,
        )
        for stage, expected_status in (("context", 17), ("configure", 18)):
            with self.subTest(stage=stage):
                output = self.work / f"must-not-publish-{stage}"
                environment = os.environ.copy()
                for name in (
                    "RANGELINK_BUILD_BOOTSTRAP_ROOT",
                    "RANGELINK_BUILD_SOURCE_SCRIPT_DIR",
                    "RANGELINK_PRODUCTION_REPOSITORY_ROOT",
                ):
                    environment.pop(name, None)
                environment.update(
                    {
                        "FAIL_STAGE": stage,
                        "PYTHON": str(wrapper_core / "penv/bin/python"),
                        "RANGELINK_PLATFORMIO_CORE_ROOT": str(wrapper_cores),
                    }
                )
                completed = subprocess.run(
                    [
                        "bash",
                        str(SCRIPT_DIR / "build_production.sh"),
                        "--release-spec",
                        str(self.spec),
                        "--output-dir",
                        str(output),
                    ],
                    cwd=SCRIPT_DIR.parents[1],
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(completed.returncode, expected_status)
                self.assertFalse(output.exists())

    def test_pinned_nested_dependency_dirty_fails(self) -> None:
        target = (
            self.repository
            / "firmware/.deps/Makerfabs-ESP32-UWB-DW3000/Dw3000/src/dw3000.c"
        )
        target.write_text("int tampered = 1;\n", encoding="utf-8")
        with self.assertRaises(ProductionBuildContractError):
            self.capture()

    def test_managed_component_checksum_tamper_fails(self) -> None:
        target = (
            self.repository
            / "firmware/managed_components/espressif__network_provisioning/src/manager.c"
        )
        target.write_text("int tampered = 1;\n", encoding="utf-8")
        with self.assertRaises(ProductionBuildContractError):
            self.capture()

    def test_unpinned_or_missing_required_managed_component_fails(self) -> None:
        unpinned = self.repository / "firmware/managed_components/attacker__extra"
        _write(unpinned / "CMakeLists.txt", "idf_component_register()\n")
        with self.assertRaises(ProductionBuildContractError):
            self.capture()
        shutil.rmtree(unpinned)
        shutil.rmtree(self.repository / "firmware/managed_components/espressif__mdns")
        with self.assertRaises(ProductionBuildContractError):
            self.capture()

    def test_captured_compiled_managed_component_delete_or_mutation_fails(self) -> None:
        for index, mutation in enumerate(("delete", "replace")):
            with self.subTest(mutation=mutation):
                self.capture()
                self.configure()
                self.create_artifacts()
                manager = (
                    self.workspace_root
                    / "firmware/managed_components/espressif__network_provisioning/src/manager.c"
                )
                if mutation == "delete":
                    manager.unlink()
                else:
                    manager.write_text("int manager_poisoned = 1;\n", encoding="utf-8")
                with self.assertRaises(ProductionBuildContractError):
                    self.validate(f"managed-mutation-{index}")

    def test_whole_or_partial_component_deletion_is_rejected(self) -> None:
        self.prepare()
        unused = (
            self.workspace_root
            / "firmware/managed_components/espressif__mdns"
        )
        shutil.rmtree(unused)
        with self.assertRaises(ProductionBuildContractError):
            self.validate("unused-component-deleted")

        self.capture()
        self.configure()
        self.create_artifacts()
        partial = (
            self.workspace_root
            / "firmware/managed_components/espressif__mdns/mdns.c"
        )
        partial.unlink()
        with self.assertRaises(ProductionBuildContractError):
            self.validate("partial-component-delete")

    def test_compiled_managed_component_path_outside_snapshot_fails(self) -> None:
        self.prepare()
        commands_path = (
            self.build_root / "rangelink_production/compile_commands.json"
        )
        commands = json.loads(commands_path.read_bytes())
        commands[1]["file"] = str(
            self.repository
            / "firmware/managed_components/espressif__network_provisioning/src/manager.c"
        )
        compiler = (
            self.core
            / "packages/toolchain-xtensa-esp-elf/bin/xtensa-esp-elf-gcc"
        )
        commands[1]["command"] = f"{compiler} -c {commands[1]['file']}"
        _write(commands_path, json.dumps(commands))
        with self.assertRaises(ProductionBuildContractError):
            self.validate("managed-path-mix")

    def test_compile_command_metadata_forced_input_and_response_escape_fail(self) -> None:
        compiler = (
            self.core
            / "packages/toolchain-xtensa-esp-elf/bin/xtensa-esp-elf-g++"
        )
        for index, mutation in enumerate(("metadata", "forced-include", "response")):
            with self.subTest(mutation=mutation):
                self.prepare()
                commands_path = (
                    self.build_root / "rangelink_production/compile_commands.json"
                )
                commands = json.loads(commands_path.read_bytes())
                attacker = self.work / f"attacker-{index}.h"
                _write(attacker, "#error attacker\n")
                if mutation == "metadata":
                    commands[0]["file"] = str(attacker)
                elif mutation == "forced-include":
                    parsed = shlex.split(commands[0].pop("command"))
                    commands[0]["arguments"] = [
                        parsed[0],
                        "-include",
                        str(attacker),
                        *parsed[1:],
                    ]
                else:
                    parsed = shlex.split(commands[0].pop("command"))
                    commands[0]["arguments"] = [
                        parsed[0],
                        f"@{attacker}",
                        *parsed[1:],
                    ]
                _write(commands_path, json.dumps(commands))
                with self.assertRaises(ProductionBuildContractError):
                    self.validate(f"compile-command-{index}")

    def test_compile_search_paths_accept_exact_workspace_toolchain_and_build_dirs(
        self,
    ) -> None:
        self.prepare()
        environment = (self.build_root / "rangelink_production").resolve(strict=True)
        workspace_search = (
            self.workspace_root
            / "firmware/managed_components/espressif__mdns"
        ).resolve(strict=True)
        toolchain_search = (
            self.core / "packages/framework-espidf/tools/cmake"
        ).resolve(strict=True)
        build_search = environment / "generated-include"
        build_search.mkdir(mode=0o700)
        self.prepend_compile_arguments(
            f"-I{workspace_search}",
            "-isystem",
            str(toolchain_search),
            f"-iquote{build_search}",
        )
        referenced, _ = self.validate_static_compile_projection()
        self.assertNotIn(
            "firmware/managed_components/espressif__mdns",
            referenced,
        )

    def test_compile_search_path_identity_is_stable_through_final_recheck(
        self,
    ) -> None:
        for case in ("search", "sealed-authority"):
            with self.subTest(case=case):
                self.prepare()
                if case == "search":
                    search = (
                        self.build_root
                        / "rangelink_production/generated-identity-search"
                    )
                    search.mkdir(mode=0o700)
                    mutate = search
                else:
                    search = (
                        self.workspace_root
                        / "firmware/managed_components/espressif__mdns"
                    ).resolve(strict=True)
                    mutate = (
                        self.snapshot_root
                        / "firmware/managed_components/espressif__mdns"
                    )
                self.prepend_compile_arguments("-I", str(search))

                original = build_contract._compile_record_arguments
                changed = False

                def swap_before_second_record(
                    record: dict[str, object], index: int
                ) -> tuple[list[str], str]:
                    nonlocal changed
                    if index == 1 and not changed:
                        changed = True
                        parent = mutate.parent
                        original_mode = stat.S_IMODE(parent.stat().st_mode)
                        os.chmod(parent, 0o700)
                        mutate.rename(mutate.with_name(mutate.name + ".original"))
                        mutate.mkdir(mode=0o500)
                        os.chmod(parent, original_mode)
                    return original(record, index)

                with mock.patch.object(
                    build_contract,
                    "_compile_record_arguments",
                    side_effect=swap_before_second_record,
                ), self.assertRaisesRegex(
                    ProductionBuildContractError,
                    "changed after it was validated",
                ):
                    self.validate_static_compile_projection()

    def test_compile_search_paths_reject_file_symlink_escape_and_empty(self) -> None:
        for case in ("file", "symlink", "escape", "empty"):
            with self.subTest(case=case):
                self.prepare()
                environment = (
                    self.build_root / "rangelink_production"
                ).resolve(strict=True)
                if case == "file":
                    operand = str(
                        (
                            self.workspace_root
                            / "firmware/src/production_main.cpp"
                        ).resolve(strict=True)
                    )
                    diagnostic = "non-symlink directory"
                elif case == "symlink":
                    target = (
                        self.core / "packages/framework-espidf/tools/cmake"
                    ).resolve(strict=True)
                    link = environment / "include-symlink"
                    link.symlink_to(target, target_is_directory=True)
                    operand = str(link)
                    diagnostic = "non-symlink directory"
                elif case == "escape":
                    outside = self.work / "outside-compile-search"
                    outside.mkdir(mode=0o700, exist_ok=True)
                    operand = str(outside.resolve(strict=True))
                    diagnostic = "directory escapes"
                else:
                    operand = ""
                    diagnostic = "directory operand is empty"
                self.prepend_compile_arguments("-I", operand)
                with self.assertRaisesRegex(
                    ProductionBuildContractError,
                    diagnostic,
                ):
                    self.validate_static_compile_projection()

    def test_workspace_search_path_requires_matching_sealed_directory(self) -> None:
        for case in ("missing", "file", "symlink", "writable"):
            with self.subTest(case=case):
                self.prepare()
                workspace_search = (
                    self.workspace_root
                    / "firmware/managed_components/espressif__mdns"
                ).resolve(strict=True)
                sealed_search = (
                    self.snapshot_root
                    / "firmware/managed_components/espressif__mdns"
                )
                if case != "writable":
                    os.chmod(sealed_search.parent, 0o700)
                    removed = sealed_search.with_name("espressif__mdns.removed")
                    sealed_search.rename(removed)
                    if case == "file":
                        _write(sealed_search, b"not a directory", 0o400)
                    elif case == "symlink":
                        sealed_search.symlink_to(removed, target_is_directory=True)
                else:
                    os.chmod(sealed_search, 0o700)
                self.prepend_compile_arguments("-I", str(workspace_search))
                diagnostic = (
                    "directory cannot be resolved safely"
                    if case == "missing"
                    else (
                        "non-symlink directory"
                        if case in {"file", "symlink"}
                        else "directory ancestry is not sealed"
                    )
                )
                with self.assertRaisesRegex(
                    ProductionBuildContractError,
                    diagnostic,
                ):
                    self.validate_static_compile_projection()

    def test_compile_record_directory_rejects_file_type_confusion(self) -> None:
        self.prepare()
        commands_path = (
            self.build_root / "rangelink_production/compile_commands.json"
        )
        commands = json.loads(commands_path.read_text(encoding="utf-8"))
        commands[0]["directory"] = str(
            (
                self.workspace_root / "firmware/src/production_main.cpp"
            ).resolve(strict=True)
        )
        _write(commands_path, json.dumps(commands))
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "non-symlink directory",
        ):
            self.validate_static_compile_projection()

    def test_forced_inputs_remain_exact_byte_validated_files(self) -> None:
        self.prepare()
        header = (
            self.workspace_root
            / "firmware/managed_components/espressif__mdns/mdns.c"
        ).resolve(strict=True)
        self.prepend_compile_arguments("-include", str(header))
        referenced, _ = self.validate_static_compile_projection()
        self.assertIn(
            "firmware/managed_components/espressif__mdns/mdns.c",
            referenced,
        )

        self.prepare()
        header = (
            self.workspace_root
            / "firmware/managed_components/espressif__mdns/mdns.c"
        ).resolve(strict=True)
        _write(header, b"changed after source capture\n")
        self.prepend_compile_arguments("-include", str(header))
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "differs from the sealed source snapshot",
        ):
            self.validate_static_compile_projection()

    def test_imacros_accepts_separated_and_canonical_absolute_joined_forms(
        self,
    ) -> None:
        for joined in (False, True):
            with self.subTest(joined=joined):
                self.prepare()
                header = (
                    self.workspace_root
                    / "firmware/managed_components/espressif__mdns/mdns.c"
                ).resolve(strict=True)
                arguments = (
                    (f"-imacros{header}",)
                    if joined
                    else ("-imacros", str(header))
                )
                self.prepend_compile_arguments(*arguments)
                referenced, _ = self.validate_static_compile_projection()
                self.assertIn(
                    "firmware/managed_components/espressif__mdns/mdns.c",
                    referenced,
                )

    def test_joined_forced_absolute_files_match_real_projection_shape(self) -> None:
        self.prepare()
        headers = (
            self.workspace_root
            / "firmware/managed_components/espressif__mdns/mdns.c",
            self.workspace_root
            / "firmware/managed_components/espressif__mdns/CMakeLists.txt",
        )
        resolved = tuple(path.resolve(strict=True) for path in headers)
        joined = tuple(
            f"-include{resolved[index % len(resolved)]}" for index in range(250)
        )
        self.prepend_compile_arguments(*joined, record_index=2)
        environment = self.build_root / "rangelink_production"
        source = environment / build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE
        object_path = environment / build_contract.PINNED_EMPTY_PROJECT_ELF_OBJECT
        source.unlink()
        object_path.unlink()
        Path(str(object_path) + ".d").unlink()
        referenced, _ = self.validate_static_compile_projection()
        self.assertTrue(
            {
                "firmware/managed_components/espressif__mdns/mdns.c",
                "firmware/managed_components/espressif__mdns/CMakeLists.txt",
            }
            <= referenced
        )

    def test_joined_forced_input_rejects_relative_option_like_and_escape(self) -> None:
        for case in ("relative", "option-like", "symlink", "escape"):
            with self.subTest(case=case):
                self.prepare()
                if case == "relative":
                    argument = "-includerelative.h"
                    diagnostic = "ambiguous joined forced-input path"
                elif case == "option-like":
                    argument = "-include=relative.h"
                    diagnostic = "ambiguous joined forced-input path"
                elif case == "symlink":
                    header = (
                        self.workspace_root
                        / "firmware/managed_components/espressif__mdns/mdns.c"
                    ).resolve(strict=True)
                    link = (
                        self.build_root
                        / "rangelink_production/joined-forced-symlink.h"
                    )
                    link.symlink_to(header)
                    argument = f"-include{link}"
                    diagnostic = "exact non-symlink regular file"
                else:
                    attacker = self.work / "joined-forced-escape.h"
                    _write(attacker, b"#error outside authority\n")
                    argument = f"-include{attacker.resolve(strict=True)}"
                    diagnostic = "escapes the sealed workspace"
                self.prepend_compile_arguments(argument)
                with self.assertRaisesRegex(
                    ProductionBuildContractError,
                    diagnostic,
                ):
                    self.validate_static_compile_projection()

    def test_forced_input_rejects_directory_type_confusion(self) -> None:
        self.prepare()
        directory = (
            self.workspace_root
            / "firmware/managed_components/espressif__mdns"
        ).resolve(strict=True)
        self.prepend_compile_arguments("-include", str(directory))
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "exact non-symlink regular file",
        ):
            self.validate_static_compile_projection()

    def test_static_projection_does_not_claim_executed_role_macros(self) -> None:
        self.prepare()
        commands_path = (
            self.build_root / "rangelink_production/compile_commands.json"
        )
        commands = json.loads(commands_path.read_bytes())
        for record in commands[:2]:
            record["command"] = record["command"].replace(
                " -DRANGELINK_PRODUCTION=1", ""
            ).replace(
                " -DRANGELINK_OTA_IMAGE_ROLE=1", ""
            )
        _write(commands_path, json.dumps(commands))
        self.validate_static_compile_projection()

    def test_forbidden_macro_inside_response_file_is_rejected(self) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        commands_path = environment / "compile_commands.json"
        commands = json.loads(commands_path.read_bytes())
        parsed = commands[0]["command"].split()
        compiler, arguments = parsed[0], parsed[1:]
        response = environment / "main-options.rsp"
        _write(
            response,
            " ".join(
                [
                    "-DRANGELINK_NATIVE_TESTING=1",
                    *arguments,
                ]
            ),
        )
        commands[0]["command"] = f"{compiler} @{response}"
        _write(commands_path, json.dumps(commands))
        with self.assertRaisesRegex(
            ProductionBuildContractError, "forbidden test-only macros"
        ):
            self.validate("response-forbidden-macro")

    def test_resolved_toolchain_tamper_fails_after_capture(self) -> None:
        self.prepare()
        target = self.core / "packages/tool-ninja/package.json"
        os.chmod(self.core, 0o700)
        os.chmod(target.parent, 0o700)
        target.write_text('{"tampered":true}\n', encoding="utf-8")
        os.chmod(target, 0o600)
        os.chmod(target.parent, 0o500)
        os.chmod(self.core, 0o500)
        with self.assertRaises(ProductionBuildContractError):
            self.validate()

    def test_preexisting_python_bytecode_is_bound_and_tamper_rejected(self) -> None:
        cache = self.core / "penv/lib/__pycache__/fixture.cpython.pyc"
        os.chmod(self.core, 0o700)
        os.chmod(cache.parents[1], 0o700)
        _write(cache, b"audited-bytecode", 0o500)
        os.chmod(cache.parent, 0o500)
        os.chmod(cache.parents[1], 0o500)
        os.chmod(self.core, 0o500)
        self.prepare()
        os.chmod(self.core, 0o700)
        os.chmod(cache.parents[1], 0o700)
        os.chmod(cache.parent, 0o700)
        os.chmod(cache, 0o700)
        cache.write_bytes(b"mutated-bytecode")
        os.chmod(cache, 0o500)
        os.chmod(cache.parent, 0o500)
        os.chmod(cache.parents[1], 0o500)
        os.chmod(self.core, 0o500)
        with self.assertRaises(ProductionBuildContractError):
            self.validate("bytecode-tamper")

    def test_esptool_is_core_bound_isolated_and_version_pinned(self) -> None:
        outside = self.work / "outside-esptool"
        _write(outside, "#!/bin/sh\nexit 0\n", 0o500)
        with self.assertRaisesRegex(
            ProductionBuildContractError, "inside the audited PlatformIO core"
        ):
            build_contract._audited_esptool_invocation(self.core, outside)

        command, _ = build_contract._audited_esptool_invocation(
            self.core, self.core / "penv/bin/esptool"
        )
        self.assertEqual(command[0], str(self.core.resolve() / "penv/bin/python"))
        self.assertEqual(command[1:3], ["-I", "-B"])

        tool = self.core / "penv/bin/esptool"
        original = tool.read_bytes()
        os.chmod(tool.parent, 0o700)
        os.chmod(tool, 0o700)
        tool.write_bytes(original.replace(b"5.3.0", b"5.4.0"))
        os.chmod(tool, 0o500)
        os.chmod(tool.parent, 0o500)
        with self.assertRaisesRegex(
            ProductionBuildContractError, "differs from the pinned"
        ):
            build_contract._verify_with_esptool(self.core, tool, esp_image())

    def test_esptool_subprocess_does_not_inherit_pythonpath(self) -> None:
        attacker = self.work / "pythonpath-attacker"
        marker = self.work / "pythonpath-imported"
        _write(
            attacker / "sitecustomize.py",
            f"from pathlib import Path\nPath({str(marker)!r}).write_text('bad')\n",
        )
        with mock.patch.dict(os.environ, {"PYTHONPATH": str(attacker)}):
            build_contract._verify_with_esptool(
                self.core, self.core / "penv/bin/esptool", esp_image()
            )
        self.assertFalse(marker.exists())

    def test_forbidden_native_and_actual_rescue_macros_fail(self) -> None:
        for index, macro in enumerate(
            ("RANGELINK_NATIVE_TESTING", "RANGELINK_RESCUE_OTA_STANDALONE")
        ):
            with self.subTest(macro=macro):
                self.capture()
                self.configure()
                self.create_artifacts(compile_macro=macro)
                with self.assertRaises(ProductionBuildContractError):
                    self.validate(f"macro-{index}")
        self.assertIn("RANGELINK_RESCUE_OTA_STANDALONE", FORBIDDEN_PRODUCTION_MACROS)

    def test_forbidden_macro_in_final_elf_fails(self) -> None:
        self.capture()
        self.configure()
        self.create_artifacts(elf_extra=b"RANGELINK_PHASE2_C3_STANDALONE")
        with self.assertRaises(ProductionBuildContractError):
            self.validate()

    def test_debug_descriptor_copy_is_not_a_second_runtime_anchor(self) -> None:
        self.capture()
        self.configure()
        self.create_artifacts(
            elf_debug_extra=TEST_PRODUCT_TRUST_ANCHOR.descriptor()
        )
        self.validate()

    def test_second_allocated_trust_anchor_fails(self) -> None:
        self.capture()
        self.configure()
        self.create_artifacts(elf_extra=TEST_PRODUCT_TRUST_ANCHOR.descriptor())
        with self.assertRaises(ProductionBuildContractError):
            self.validate()

    def test_boot_app0_requires_canonical_undefined_ota0_selector(self) -> None:
        canonical = canonical_boot_app0()
        build_contract.validate_boot_app0(canonical)
        cases: dict[str, bytes] = {"all-erased": b"\xff" * 0x2000}
        for name, state in (("valid", 2), ("new", 0)):
            changed = bytearray(canonical)
            struct.pack_into("<I", changed, 24, state)
            cases[name] = bytes(changed)
        bad_crc = bytearray(canonical)
        bad_crc[28] ^= 0x01
        cases["bad-crc"] = bytes(bad_crc)
        bad_sequence = bytearray(canonical)
        struct.pack_into("<I", bad_sequence, 0, 2)
        struct.pack_into(
            "<I",
            bad_sequence,
            28,
            zlib.crc32(struct.pack("<I", 2), 0xFFFFFFFF) & 0xFFFFFFFF,
        )
        cases["wrong-sequence"] = bytes(bad_sequence)
        for name, value in cases.items():
            with self.subTest(name=name), self.assertRaises(
                ProductionBuildContractError
            ):
                build_contract.validate_boot_app0(value)

    def test_context_bool_and_float_type_confusion_fail(self) -> None:
        for index, value in enumerate((True, 2.0)):
            with self.subTest(value=value):
                self.capture()
                self.configure()
                self.create_artifacts()
                context = json.loads(self.context.read_bytes())
                context["schema"] = value
                self.context.write_bytes(canonical_json(context))
                with self.assertRaises(ProductionBuildContractError):
                    self.validate(f"type-{index}")

    def test_dirty_tree_evidence_is_preproduction_only(self) -> None:
        live = self.repository / "firmware/src/production_main.cpp"
        live.write_text("int intentionally_dirty = 1;\n", encoding="utf-8")
        context = self.capture()
        self.assertEqual(context["buildRootPolicy"], "working-tree-evidence")
        self.configure()
        self.create_artifacts()
        self.validate()
        spec, digest = parse_release_spec(self.spec)
        evidence_path = self.root / "output/production-build-contract.json"
        with self.assertRaises(OtaReleaseError):
            load_build_evidence(evidence_path, spec, digest)
        parsed = load_build_evidence(
            evidence_path, spec, digest, allow_preproduction=True
        )
        self.assertEqual(parsed.build_root_policy, "working-tree-evidence")

    def test_existing_output_is_never_overwritten(self) -> None:
        self.prepare()
        output = self.root / "occupied"
        output.mkdir(mode=0o700)
        marker = output / "owner-data"
        marker.write_text("preserve", encoding="utf-8")
        with self.assertRaises((OtaReleaseError, ProductionBuildContractError)):
            self.validate("occupied")
        self.assertEqual(marker.read_text(encoding="utf-8"), "preserve")

    def test_factory_uart_policy_mismatch_fails_configure(self) -> None:
        self.capture()
        base = self.snapshot_root / "firmware/sdkconfig.defaults"
        os.chmod(base, 0o600)
        base.write_text(
            sdkconfig_text().replace(
                "# CONFIG_SECURE_DISABLE_ROM_DL_MODE is not set\n",
                "CONFIG_SECURE_DISABLE_ROM_DL_MODE=y\n",
            ),
            encoding="utf-8",
        )
        os.chmod(base, 0o400)
        with self.assertRaises(ProductionBuildContractError):
            self.configure()

    def test_tls_exporter_config_is_required(self) -> None:
        self.capture()
        base = self.snapshot_root / "firmware/sdkconfig.defaults"
        os.chmod(base, 0o600)
        base.write_text(
            sdkconfig_text().replace(
                "CONFIG_MBEDTLS_SSL_KEYING_MATERIAL_EXPORT=y\n", ""
            ),
            encoding="utf-8",
        )
        os.chmod(base, 0o400)
        with self.assertRaises(ProductionBuildContractError):
            self.configure()

    def test_real_platformio_projection_excludes_dormant_test_environments(self) -> None:
        actual = Path(__file__).resolve().parents[2] / "platformio.ini"
        _write(self.repository / "firmware/platformio.ini", actual.read_text())
        self.capture()
        self.configure()
        generated = self.generated_platformio.read_text()
        self.assertIn("default_envs = rangelink_production\n", generated)
        self.assertNotIn("[env:rangelink_integration]", generated)
        self.assertNotIn("[env:rangelink_diagnostic]", generated)
        self.assertNotIn("[env:makerfabs_dw3000]", generated)
        self.assertNotIn("RANGELINK_INTEGRATION", generated)
        for role in ("rangelink_production", "rangelink_production_rescue", "rangelink_production_v5"):
            self.assertIn(f"[env:{role}]", generated)
        build_contract._forbid_test_macros(generated.encode(), "test generated config")

    def test_retained_test_macro_fails_before_build_inputs_are_written(self) -> None:
        source = platformio_text().replace("[rangelink_production_contract]\nbuild_flags =\n",
            "[rangelink_production_contract]\nbuild_flags =\n    -DRANGELINK_INTEGRATION=1\n")
        _write(self.repository / "firmware/platformio.ini", source)
        self.capture()
        with self.assertRaisesRegex(ProductionBuildContractError, "forbidden test-only macros"):
            self.configure()
        self.assertFalse(self.generated_platformio.exists())

    def test_old_wifi_tx_pool_cannot_override_current_memory_contract(self) -> None:
        self.capture()
        base = self.snapshot_root / "firmware/sdkconfig.defaults"
        os.chmod(base, 0o600)
        base.write_text(sdkconfig_text().replace(
            "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=4\n",
            "CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM=8\n"), encoding="utf-8")
        os.chmod(base, 0o400)
        with self.assertRaisesRegex(ProductionBuildContractError, "STATIC_TX_BUFFER_NUM"):
            self.configure()

    def test_production_loop_stack_contract_is_required(self) -> None:
        self.capture()
        base = self.snapshot_root / "firmware/sdkconfig.defaults"
        os.chmod(base, 0o600)
        base.write_text(
            sdkconfig_text().replace(
                "CONFIG_ARDUINO_LOOP_STACK_SIZE=16384\n", ""
            ),
            encoding="utf-8",
        )
        os.chmod(base, 0o400)
        with self.assertRaises(ProductionBuildContractError):
            self.configure()

    def test_static_memory_headroom_is_a_fail_closed_nonregression_gate(self) -> None:
        self.capture()
        self.configure()
        self.create_artifacts(dram_bss_size=0x14619)
        with self.assertRaises(ProductionBuildContractError):
            self.validate()

    def test_linker_map_cannot_lie_about_final_elf_memory_usage(self) -> None:
        self.prepare()
        map_path = self.build_root / "rangelink_production/firmware.map"
        _write(map_path, linker_map_text(dram_bss_size=0x14617))
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "ELF and linker map disagree",
        ):
            self.validate()

    def test_unknown_allocated_memory_section_is_rejected(self) -> None:
        with self.assertRaisesRegex(
            ProductionBuildContractError, "unclassified allocated"
        ):
            build_contract._parse_linker_map_budget(
                linker_map_text(), elf_image(unknown_allocated_section=True)
            )

    def test_linker_alignment_padding_is_accounted_without_hiding_overlap(
        self,
    ) -> None:
        budget = build_contract._parse_linker_map_budget(
            linker_map_text(
                dram_data_size=0x59A4,
                dram_bss_size=0xAEE8,
                dram_alignment_padding=4,
            ),
            elf_image(
                dram_data_size=0x59A4,
                dram_bss_size=0xAEE8,
                dram_alignment_padding=4,
            ),
        )
        self.assertEqual(budget["staticDram"]["paddingBytes"], 4)
        self.assertEqual(budget["staticDram"]["headroomBytes"], 0xDE10)

        with self.assertRaisesRegex(
            ProductionBuildContractError, "overlap"
        ):
            build_contract._parse_linker_map_budget(
                linker_map_text(dram_alignment_padding=-4),
                elf_image(dram_alignment_padding=-4),
            )

        with self.assertRaisesRegex(
            ProductionBuildContractError, "alignment gap"
        ):
            build_contract._parse_linker_map_budget(
                linker_map_text(
                    dram_data_size=0x59A4,
                    dram_bss_size=0xAEE8,
                    dram_alignment_padding=8,
                ),
                elf_image(
                    dram_data_size=0x59A4,
                    dram_bss_size=0xAEE8,
                    dram_alignment_padding=8,
                ),
            )

    def test_zero_size_iram_boundary_marker_is_pinned_to_toolchain_shape(
        self,
    ) -> None:
        budget = build_contract._parse_linker_map_budget(
            linker_map_text(), elf_image()
        )
        self.assertEqual(
            budget["staticIram"]["payloadSections"][".iram0.data"]["size"], 0
        )

        for name, image in (
            ("missing-write", elf_image(iram_data_flags=0)),
            (
                "extra-alloc-flag",
                elf_image(
                    iram_data_flags=build_contract.SHF_WRITE
                    | build_contract.SHF_ALLOC
                ),
            ),
            (
                "nobits",
                elf_image(iram_data_type=build_contract.SHT_NOBITS),
            ),
            (
                "nonzero-nobits",
                elf_image(
                    iram_data_type=build_contract.SHT_NOBITS,
                    iram_data_size=1,
                ),
            ),
            (
                "wrong-address",
                elf_image(iram_data_address=0x40099F9C),
            ),
        ):
            with self.subTest(name=name):
                with self.assertRaises(ProductionBuildContractError):
                    build_contract._parse_linker_map_budget(
                        linker_map_text(), image
                    )

    def test_role1_linked_rescue_service_symbol_is_rejected(self) -> None:
        self.capture()
        self.configure()
        self.create_artifacts(
            elf_defined_symbols=(
                "app_main",
                *build_contract.ROLE1_ALLOWED_EXACT_SYMBOLS,
                *build_contract.ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
                build_contract.ROLE1_FORBIDDEN_SYMBOL_PATTERNS[0] + "5beginEv",
            )
        )
        with self.assertRaises(ProductionBuildContractError):
            self.validate()

    def test_final_loop_task_stack_authority_is_strong_project_symbol(
        self,
    ) -> None:
        symbol = "_Z27getArduinoLoopTaskStackSizev"
        record = build_contract._loop_task_stack_authority_record(
            elf_image(), linker_map_text()
        )
        self.assertEqual(record["bytes"], 16384)
        self.assertEqual(record["binding"], 1)
        self.assertEqual(record["type"], 2)
        self.assertEqual(record["provider"], "src/production_main.cpp.o")
        self.assertEqual(record["section"], ".iram0.text")
        # The toolchain encodes 16384 as `movi.n a2,1; slli a2,a2,14`.
        self.assertEqual(
            record["bodySha256"],
            hashlib.sha256(bytes.fromhex("3641000c122022111df0")).hexdigest(),
        )

        # The same constant reached through the other encodable operand pair
        # (`movi.n a2,4; slli a2,a2,12`) is the same authority, so the gate has
        # to derive `imm << sa` rather than match one pinned byte string.
        alternate = build_contract._loop_task_stack_authority_record(
            elf_image(loop_stack_shift=12), linker_map_text()
        )
        self.assertEqual(alternate["bytes"], 16384)
        self.assertEqual(
            alternate["bodySha256"],
            hashlib.sha256(bytes.fromhex("3641000c424022111df0")).hexdigest(),
        )

        invalid_images = (
            ("missing", elf_image(include_loop_stack_symbol=False)),
            (
                "weak",
                elf_image(symbol_overrides={symbol: (0x22, 4)}),
            ),
            (
                "local",
                elf_image(symbol_overrides={symbol: (0x02, 4)}),
            ),
            (
                "non-function",
                elf_image(symbol_overrides={symbol: (0x11, 4)}),
            ),
            (
                "zero-size",
                elf_image(symbol_overrides={symbol: (0x12, 0)}),
            ),
            (
                "duplicate",
                elf_image(defined_symbols=("app_main", symbol, symbol)),
            ),
            (
                "strong-provider-returns-8192",
                elf_image(loop_stack_return_value=8192),
            ),
            # 8192 through a non-default operand pair still has to fail: the
            # derived value, not the encoding, is what the gate decides on.
            (
                "strong-provider-returns-8192-alternate-encoding",
                elf_image(loop_stack_return_value=8192, loop_stack_shift=11),
            ),
            # `slli a2,a2,14` replaced by `slli a3,a2,14`: a shift into another
            # register cannot be laundered into the audited return value.
            (
                "shift-into-other-register",
                elf_image(
                    loop_stack_body_override=bytes.fromhex(
                        "3641000c122032111df0"
                    )
                ),
            ),
            # op2 outside 0b000x is no longer SLLI.
            (
                "not-slli",
                elf_image(
                    loop_stack_body_override=bytes.fromhex(
                        "3641000c122022911df0"
                    )
                ),
            ),
            # `movi.n a3,1` leaves a2 undefined at the return.
            (
                "literal-into-other-register",
                elf_image(
                    loop_stack_body_override=bytes.fromhex(
                        "3641000c132022111df0"
                    )
                ),
            ),
            # A body that does not end in `retw.n` is not a bounded return.
            (
                "no-return",
                elf_image(
                    loop_stack_body_override=bytes.fromhex(
                        "3641000c1220221100f0"
                    )
                ),
            ),
        )
        for name, image in invalid_images:
            with self.subTest(name=name), self.assertRaises(
                ProductionBuildContractError
            ):
                build_contract._loop_task_stack_authority_record(
                    image, linker_map_text()
                )

        for name, linker_map in (
            (
                "wrong-provider",
                linker_map_text().replace(
                    "/build/src/production_main.cpp.o",
                    "/build/esp-idf/framework/main.cpp.o",
                ),
            ),
            (
                "duplicate-provider",
                linker_map_text()
                + f"{symbol} /other/src/production_main.cpp.o\n",
            ),
        ):
            with self.subTest(name=name), self.assertRaises(
                ProductionBuildContractError
            ):
                build_contract._loop_task_stack_authority_record(
                    elf_image(), linker_map
                )

    def test_role1_shared_rescue_leaf_allowlist_is_exact(self) -> None:
        expected = (
            "_ZN9rangelink10production30ProductionRescueOtaCoordinator12beginInstallEyRNS0_30RescueOtaManifestAuthorizationERNS0_34MigrationRescueOtaSessionAdmissionERNS0_29AtomicMigrationAuthorityStoreERNS0_21AtomicOtaJournalStoreERNS0_19OtaJournalBlobStoreERNS0_16OtaJournalRecordERKNS0_18OtaTerminalReceiptERNS0_29OtaDurableAuthorityAcceptanceEPhjy",
            "_ZN9rangelink10production30ProductionRescueOtaCoordinator24resumeTargetWriteInstallEyRNS0_30RescueOtaManifestAuthorizationERNS0_34MigrationRescueOtaSessionAdmissionERNS0_29AtomicMigrationAuthorityStoreERNS0_21AtomicOtaJournalStoreERNS0_19OtaJournalBlobStoreERNS0_16OtaJournalRecordEPhjy",
            "_ZN9rangelink10production32ProductionRescueOtaAuthenticator20consumeInstallClaimsERNS0_35RescueOtaAuthenticatedSessionClaimsE",
            "_ZN9rangelink10production32ProductionRescueOtaAuthenticator5clearEv",
            "_ZN9rangelink10production28ProductionRescueOtaInstaller5stageERNS0_34MigrationRescueOtaSessionAdmissionERKNS0_35RescueOtaAuthenticatedSessionClaimsERNS0_29AtomicMigrationAuthorityStoreERNS0_21AtomicOtaJournalStoreERNS0_19OtaJournalBlobStoreERNS0_16OtaJournalRecordERKNS0_18OtaTerminalReceiptERNS0_29OtaDurableAuthorityAcceptanceEPhj",
            "_ZN9rangelink10production28ProductionRescueOtaInstaller21stageTargetWriteRetryERNS0_34MigrationRescueOtaSessionAdmissionERKNS0_35RescueOtaAuthenticatedSessionClaimsERNS0_29AtomicMigrationAuthorityStoreERNS0_21AtomicOtaJournalStoreERNS0_19OtaJournalBlobStoreERNS0_16OtaJournalRecordEPhj",
            "_ZN9rangelink10production28ProductionRescueOtaInstaller12cancelStagedEv",
            "_ZN9rangelink10production28ProductionRescueOtaInstaller5resetEb",
            "_ZN9rangelink10production28ProductionRescueOtaInstaller25detachAuthenticatedInputsEb",
            "_ZN9rangelink10production28ProductionRescueOtaInstaller32resetTargetWriteIntentCapabilityEv",
            "_ZN9rangelink10production34makeRescueTransportExporterBindingERKNS0_23RescueOtaSessionBindingERNS0_30RescueTransportExporterBindingE",
        )
        self.assertEqual(build_contract.ROLE1_ALLOWED_EXACT_SYMBOLS, expected)
        accepted = (
            "app_main",
            *build_contract.ROLE1_ALLOWED_EXACT_SYMBOLS,
            *build_contract.ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
        )
        record = build_contract._role_isolation_record(
            elf_image(defined_symbols=accepted), 1
        )
        self.assertEqual(
            record["allowedExactSymbols"],
            list(build_contract.ROLE1_ALLOWED_EXACT_SYMBOLS),
        )
        with self.assertRaisesRegex(
            ProductionBuildContractError, "unaudited shared rescue symbols"
        ):
            build_contract._role_isolation_record(
                elf_image(
                    defined_symbols=(
                        *accepted,
                        build_contract.ROLE1_RESTRICTED_SYMBOL_PREFIXES[0]
                        + "17unexpectedMethodEv",
                    )
                ),
                1,
            )
        for adjacent in (
            "_ZN9rangelink10production30ProductionRescueOtaCoordinator8shutdownEv",
            "_ZN9rangelink10production28ProductionRescueOtaInstaller10writeImageEPKhj",
        ):
            with self.subTest(adjacent=adjacent), self.assertRaisesRegex(
                ProductionBuildContractError,
                "unaudited shared rescue symbols",
            ):
                build_contract._role_isolation_record(
                    elf_image(defined_symbols=(*accepted, adjacent)), 1
                )
        for forbidden in build_contract.ROLE1_FORBIDDEN_SYMBOL_PATTERNS:
            with self.subTest(forbidden=forbidden), self.assertRaisesRegex(
                ProductionBuildContractError,
                "forbidden cross-role service symbols",
            ):
                build_contract._role_isolation_record(
                    elf_image(
                        defined_symbols=(*accepted, forbidden + "Probe")
                    ),
                    1,
                )

    def test_role1_migration_delivery_symbols_are_all_required(self) -> None:
        accepted = (
            "app_main",
            *build_contract.ROLE1_ALLOWED_EXACT_SYMBOLS,
            *build_contract.ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
        )
        for omitted in build_contract.ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS:
            with self.subTest(omitted=omitted):
                symbols = tuple(symbol for symbol in accepted if symbol != omitted)
                with self.assertRaisesRegex(
                    ProductionBuildContractError,
                    "missing required role symbols",
                ):
                    build_contract._role_isolation_record(
                        elf_image(defined_symbols=symbols), 1
                    )

    def test_role1_rejects_every_role3_operational_symbol(self) -> None:
        accepted = (
            "app_main",
            *build_contract.ROLE1_ALLOWED_EXACT_SYMBOLS,
            *build_contract.ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
        )
        for forbidden in build_contract.ROLE3_REQUIRED_SYMBOL_PATTERNS:
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(
                    ProductionBuildContractError,
                    "forbidden cross-role service symbols",
                ):
                    build_contract._role_isolation_record(
                        elf_image(
                            defined_symbols=(*accepted, forbidden + "Ev")
                        ),
                        1,
                    )

    def test_role_translation_unit_authority_is_selected_by_image_role(self) -> None:
        for image_role, required, forbidden in (
            (
                1,
                build_contract.ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS,
                build_contract.ROLE1_FORBIDDEN_COMPILED_TRANSLATION_UNITS,
            ),
            (
                2,
                build_contract.ROLE2_REQUIRED_COMPILED_TRANSLATION_UNITS,
                build_contract.ROLE2_FORBIDDEN_COMPILED_TRANSLATION_UNITS,
            ),
            (
                3,
                build_contract.ROLE3_REQUIRED_COMPILED_TRANSLATION_UNITS,
                build_contract.ROLE3_FORBIDDEN_COMPILED_TRANSLATION_UNITS,
            ),
        ):
            with self.subTest(image_role=image_role):
                self.assertEqual(
                    build_contract._role_compiled_translation_unit_authority(
                        image_role
                    ),
                    (required, forbidden),
                )
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "image role is invalid",
        ):
            build_contract._role_compiled_translation_unit_authority(0)

    def test_role2_active_normal_service_symbol_is_rejected(self) -> None:
        accepted = (
            "app_main",
            *build_contract.ROLE2_REQUIRED_SYMBOL_PATTERNS,
        )
        build_contract._role_isolation_record(
            elf_image(defined_symbols=accepted), 2
        )
        with self.assertRaisesRegex(
            ProductionBuildContractError, "forbidden cross-role service symbols"
        ):
            build_contract._role_isolation_record(
                elf_image(
                    defined_symbols=(
                        *accepted,
                        build_contract.ROLE2_FORBIDDEN_SYMBOL_PATTERNS[0] + "Ev",
                    )
                ),
                2,
            )
        for forbidden in build_contract.ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS:
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(
                    ProductionBuildContractError,
                    "forbidden cross-role service symbols",
                ):
                    build_contract._role_isolation_record(
                        elf_image(
                            defined_symbols=(*accepted, forbidden + "5beginEv")
                        ),
                        2,
                    )
        for forbidden in (
            build_contract.ROLE1_EXCLUSIVE_FORBIDDEN_SYMBOL_PATTERNS
        ):
            with self.subTest(role1_exclusive_forbidden=forbidden):
                with self.assertRaisesRegex(
                    ProductionBuildContractError,
                    "forbidden cross-role service symbols",
                ):
                    build_contract._role_isolation_record(
                        elf_image(
                            defined_symbols=(*accepted, forbidden + "Ev")
                        ),
                        2,
                    )
        for forbidden in build_contract.ROLE3_REQUIRED_SYMBOL_PATTERNS:
            with self.subTest(role3_forbidden=forbidden):
                with self.assertRaisesRegex(
                    ProductionBuildContractError,
                    "forbidden cross-role service symbols",
                ):
                    build_contract._role_isolation_record(
                        elf_image(
                            defined_symbols=(*accepted, forbidden + "Ev")
                        ),
                        2,
                    )

    def test_role3_requires_operational_boot_and_rejects_cross_role_symbols(
        self,
    ) -> None:
        accepted = (
            "app_main",
            *build_contract.ROLE3_REQUIRED_SYMBOL_PATTERNS,
        )
        record = build_contract._role_isolation_record(
            elf_image(defined_symbols=accepted), 3
        )
        self.assertEqual(record["imageRole"], 3)
        self.assertEqual(
            record["requiredSymbolPatterns"], list(accepted)
        )

        for omitted in build_contract.ROLE3_REQUIRED_SYMBOL_PATTERNS:
            with self.subTest(missing=omitted):
                with self.assertRaisesRegex(
                    ProductionBuildContractError,
                    "missing required role symbols",
                ):
                    build_contract._role_isolation_record(
                        elf_image(
                            defined_symbols=tuple(
                                symbol for symbol in accepted
                                if symbol != omitted
                            )
                        ),
                        3,
                    )

        for forbidden in build_contract.ROLE3_FORBIDDEN_SYMBOL_PATTERNS:
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(
                    ProductionBuildContractError,
                    "forbidden cross-role service symbols",
                ):
                    build_contract._role_isolation_record(
                        elf_image(
                            defined_symbols=(*accepted, forbidden + "Ev")
                        ),
                        3,
                    )

    def test_role3_owner_class_is_absent_from_role1_and_role2(self) -> None:
        leaked_owner_constructor = (
            "_ZN9rangelink10production28ProductionV5OperationalOwnerC1Ev"
        )
        accepted_by_role = {
            1: (
                "app_main",
                *build_contract.ROLE1_ALLOWED_EXACT_SYMBOLS,
                *build_contract.ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
            ),
            2: ("app_main", *build_contract.ROLE2_REQUIRED_SYMBOL_PATTERNS),
        }
        for image_role, accepted in accepted_by_role.items():
            with self.subTest(image_role=image_role), self.assertRaisesRegex(
                ProductionBuildContractError,
                "forbidden cross-role service symbols",
            ):
                build_contract._role_isolation_record(
                    elf_image(
                        defined_symbols=(*accepted, leaked_owner_constructor)
                    ),
                    image_role,
                )

    def test_firmware_binary_must_be_exact_reconstruction_of_elf(self) -> None:
        self.prepare()
        _write(
            self.build_root / "rangelink_production/firmware.bin",
            tampered_valid_esp_image(),
        )
        with self.assertRaisesRegex(
            ProductionBuildContractError, "exact pinned unpadded esptool image"
        ):
            self.validate("elf-bin-mismatch")

    def test_canonicalizer_replaces_weak_app_and_bootloader_outputs(self) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        _write(environment / "firmware.bin", b"weak-platformio-app")
        _write(environment / "bootloader.bin", b"weak-platformio-bootloader")
        application_sha256, bootloader_sha256 = (
            build_contract.canonicalize_unsigned_images(
                self.spec,
                "rangelink_production",
                self.build_root,
                self.context,
                self.toolchain_manifest,
                self.core,
                self.core / "penv/bin/esptool",
            )
        )
        self.assertEqual(environment.joinpath("firmware.bin").read_bytes(), esp_image())
        self.assertEqual(
            environment.joinpath("bootloader.bin").read_bytes(),
            b"synthetic-bootloader",
        )
        self.assertEqual(application_sha256, hashlib.sha256(esp_image()).hexdigest())
        self.assertEqual(
            bootloader_sha256, hashlib.sha256(b"synthetic-bootloader").hexdigest()
        )
        self.assertEqual(
            environment.joinpath("project_elf_src_esp32.c").read_bytes(), b""
        )
        self.assertNotIn("--secure-pad-v2", build_contract.PINNED_APP_ELF2IMAGE_ARGUMENTS)
        self.assertIn("300", build_contract.PINNED_APP_ELF2IMAGE_ARGUMENTS)
        self.assertIn("16MB", build_contract.PINNED_BOOTLOADER_ELF2IMAGE_ARGUMENTS)

    def test_build_wrapper_seals_then_validates_without_mutating_build_outputs(
        self,
    ) -> None:
        wrapper = (SCRIPT_DIR / "build_production.sh").read_text(encoding="utf-8")
        build_index = wrapper.index('"${pio_command}" run -v')
        first_digest_index = wrapper.index("build-root-digest")
        validate_index = wrapper.index('production_build_contract.py" validate')
        second_digest_index = wrapper.index(
            "build-root-digest", first_digest_index + 1
        )
        compare_index = wrapper.index(
            '"${post_validation_digest}" != "${post_terminal_digest}"'
        )
        self.assertLess(build_index, first_digest_index)
        self.assertLess(first_digest_index, validate_index)
        self.assertLess(validate_index, second_digest_index)
        self.assertLess(second_digest_index, compare_index)
        self.assertIn('--phase-evidence-dir "${phase_evidence_dir}"', wrapper)
        self.assertNotIn("--link-capture-dir", wrapper)

    def test_all_static_projection_outputs_may_be_absent_only_with_receipt(
        self,
    ) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        commands = json.loads(
            (environment / "compile_commands.json").read_text(encoding="utf-8")
        )
        outputs = [environment / record["output"] for record in commands]
        for output in outputs:
            output.unlink()
        self.validate_static_compile_projection()
        self.assertTrue(all(not output.exists() for output in outputs))

        self.prepare()
        output = self.build_root / "rangelink_production/src/production_main.cpp.o"
        output.unlink()
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "requires exactly one validated static projection authority",
        ):
            self.validate_static_compile_projection(projection_authority=None)

        self.prepare()
        output = self.build_root / "rangelink_production/src/production_main.cpp.o"
        output.unlink()
        authority = self.static_projection_authority(
            compile_commands_sha256="00" * 32
        )
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "differs from its sealed phase receipt",
        ):
            self.validate_static_compile_projection(
                projection_authority=authority
            )

    def test_sealed_projection_never_waives_nonpinned_source_presence(self) -> None:
        self.prepare()
        source = self.workspace_root / "firmware/src/production_main.cpp"
        source.unlink()
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "source cannot be resolved safely",
        ):
            self.validate_static_compile_projection()

    def test_compile_output_rejects_lexical_alias_escape_mismatch_and_duplicate(
        self,
    ) -> None:
        for case in ("alias", "escape", "mismatch", "duplicate"):
            with self.subTest(case=case):
                self.prepare()
                environment = self.build_root / "rangelink_production"
                first = environment / "src/production_main.cpp.o"
                if case == "alias":
                    replacement = str(
                        environment / "src/../src/production_main.cpp.o"
                    )
                    self.replace_compile_output(0, replacement)
                    diagnostic = "canonical lexical path"
                elif case == "escape":
                    self.replace_compile_output(
                        0, str(self.work / "outside-static-output.o")
                    )
                    diagnostic = "escapes its environment"
                elif case == "mismatch":
                    commands_path = environment / "compile_commands.json"
                    commands = json.loads(
                        commands_path.read_text(encoding="utf-8")
                    )
                    commands[0]["output"] = str(first.relative_to(environment))
                    _write(commands_path, json.dumps(commands))
                    diagnostic = "output metadata differs lexically from argv"
                else:
                    first.unlink()
                    self.replace_compile_output(1, str(first.relative_to(environment)))
                    diagnostic = "duplicate output"
                with self.assertRaisesRegex(
                    ProductionBuildContractError,
                    diagnostic,
                ):
                    self.validate_static_compile_projection()

    def test_present_compile_output_requires_exact_stable_regular_file(self) -> None:
        for case in ("symlink", "directory", "identity-swap"):
            with self.subTest(case=case):
                self.prepare()
                output = (
                    self.build_root
                    / "rangelink_production/src/production_main.cpp.o"
                )
                if case == "symlink":
                    output.unlink()
                    target = output.with_name("separate-synthetic-target.o")
                    _write(target, b"synthetic-target")
                    output.symlink_to(target)
                    diagnostic = "exact non-symlink regular file"
                elif case == "directory":
                    output.unlink()
                    output.mkdir(mode=0o700)
                    diagnostic = "exact non-symlink regular file"
                else:
                    original = build_contract._compile_record_arguments
                    changed = False

                    def swap_before_second_record(
                        record: dict[str, object], index: int
                    ) -> tuple[list[str], bytes]:
                        nonlocal changed
                        if index == 1 and not changed:
                            changed = True
                            output.rename(output.with_suffix(".o.original"))
                            _write(output, b"replacement-object")
                        return original(record, index)

                    diagnostic = "changed after it was validated"
                patches = (
                    mock.patch.object(
                        build_contract,
                        "_compile_record_arguments",
                        side_effect=swap_before_second_record,
                    )
                    if case == "identity-swap"
                    else contextlib.nullcontext()
                )
                with patches, self.assertRaisesRegex(
                    ProductionBuildContractError,
                    diagnostic,
                ):
                    self.validate_static_compile_projection()

    def test_static_compile_record_requires_exact_sealed_ninja_edge_shape(
        self,
    ) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        graph = environment / "build.ninja"
        main = self.workspace_root / "firmware/src/production_main.cpp"
        manager = (
            self.workspace_root
            / "firmware/managed_components/espressif__network_provisioning/src/manager.c"
        )
        output = environment / "src/production_main.cpp.o"
        exact = f"build {output}: CXX_COMPILER {main}"
        value = graph.read_text(encoding="utf-8")
        self.assertEqual(value.count(exact), 1)
        _write(graph, value.replace(exact, f"build {output}: CXX_COMPILER {manager}"))
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "exact sealed Ninja compile edge/source/output shape",
        ):
            self.validate_static_compile_projection()

    def test_exact_pinned_empty_source_may_be_absent_in_static_projection(
        self,
    ) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        source = environment / build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE
        object_path = environment / build_contract.PINNED_EMPTY_PROJECT_ELF_OBJECT
        depfile = Path(str(object_path) + ".d")
        source.unlink()
        object_path.unlink()
        depfile.unlink()
        self.validate("nonexecuted-static-pinned-empty-source")
        self.assertFalse(source.exists())
        self.assertFalse(object_path.exists())

    def test_static_projection_always_requires_projection_authority(self) -> None:
        self.prepare()
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "requires exactly one validated static projection authority",
        ):
            self.validate_static_compile_projection(projection_authority=None)

    def test_missing_pinned_empty_artifact_requires_projection_authority(
        self,
    ) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        (environment / build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE).unlink()
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "requires exactly one validated static projection authority",
        ):
            self.validate_static_compile_projection(projection_authority=None)

    def test_missing_pinned_empty_object_uses_sealed_projection_authority(
        self,
    ) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        object_path = environment / build_contract.PINNED_EMPTY_PROJECT_ELF_OBJECT
        object_path.unlink()
        self.validate_static_compile_projection()
        self.assertTrue(
            environment.joinpath(
                build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE
            ).is_file()
        )
        self.assertFalse(object_path.exists())

    def test_missing_pinned_empty_artifacts_require_exact_projection_receipts(
        self,
    ) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        (environment / build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE).unlink()
        (environment / build_contract.PINNED_EMPTY_PROJECT_ELF_OBJECT).unlink()
        cases = {
            "build-ninja-digest": self.static_projection_authority(
                build_ninja_sha256="00" * 32
            ),
            "build-ninja-size": self.static_projection_authority(
                build_ninja_size=(environment / "build.ninja").stat().st_size + 1
            ),
            "compile-commands-digest": self.static_projection_authority(
                compile_commands_sha256="00" * 32
            ),
            "compile-commands-size": self.static_projection_authority(
                compile_commands_size=(
                    environment / "compile_commands.json"
                ).stat().st_size
                + 1
            ),
        }
        for label, authority in cases.items():
            with self.subTest(label=label), self.assertRaisesRegex(
                ProductionBuildContractError,
                "differs from its sealed phase receipt",
            ):
                self.validate_static_compile_projection(
                    projection_authority=authority
                )

    def test_missing_pinned_empty_artifacts_require_zero_trace_references(
        self,
    ) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        (environment / build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE).unlink()
        authority = self.static_projection_authority(
            pinned_project_elf_trace_reference_count=1
        )
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "referenced by the executed SCons trace",
        ):
            self.validate_static_compile_projection(
                projection_authority=authority
            )

    def test_absent_pinned_empty_source_requires_exact_compile_edge(self) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        source = environment / build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE
        source.unlink()
        graph = environment / "build.ninja"
        value = graph.read_text(encoding="utf-8")
        exact_rule = "C_COMPILER__firmware.2eelf_unscanned_"
        self.assertEqual(value.count(exact_rule), 1)
        _write(graph, value.replace(exact_rule, "C_COMPILER_UNAUDITED", 1))
        with self.assertRaisesRegex(
            ProductionBuildContractError,
            "exact sealed Ninja compile edge/source/output shape",
        ):
            self.validate("tampered-empty-source-compile-edge")

    def test_absent_pinned_empty_source_requires_final_link_closure(self) -> None:
        self.prepare()
        environment = (self.build_root / "rangelink_production").resolve(strict=True)
        source = environment / build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE
        object_path = environment / build_contract.PINNED_EMPTY_PROJECT_ELF_OBJECT
        source.unlink()
        graph = environment / "build.ninja"
        value = graph.read_text(encoding="utf-8")
        final_object = f" {object_path}\n  COMMAND"
        self.assertEqual(value.count(final_object), 1)
        _write(
            graph,
            value.replace(final_object, f" {environment / 'unbound.o'}\n  COMMAND", 1),
        )
        with self.assertRaisesRegex(
            ProductionBuildContractError, "outside the final Ninja link edge"
        ):
            self.validate("tampered-empty-source-final-closure")

    def test_absent_pinned_empty_source_requires_exact_generator_edge(self) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        (environment / build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE).unlink()
        graph = environment / "build.ninja"
        value = graph.read_text(encoding="utf-8")
        self.assertEqual(value.count(" -E touch "), 1)
        _write(graph, value.replace(" -E touch ", " -E echo ", 1))
        with self.assertRaisesRegex(
            ProductionBuildContractError, "source generator edge drifted"
        ):
            self.validate("tampered-empty-source-generator-edge")

    def test_absent_pinned_empty_source_requires_audited_generator_contract(
        self,
    ) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        (environment / build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE).unlink()
        generator = (
            self.core
            / "packages/framework-espidf/tools/cmake/project.cmake"
        )
        generator.write_bytes(
            generator.read_bytes()
            + build_contract.PINNED_EMPTY_PROJECT_ELF_GENERATOR
        )
        with self.assertRaisesRegex(
            ProductionBuildContractError, "source generator contract drifted"
        ):
            self.validate_static_compile_projection()

    def test_pinned_empty_source_requires_exact_absolute_lexical_identity(self) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        commands_path = environment / "compile_commands.json"
        commands = json.loads(commands_path.read_text(encoding="utf-8"))
        record = next(
            item
            for item in commands
            if item["file"].endswith(build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE)
        )
        absolute = record["file"]
        record["file"] = build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE
        record["command"] = record["command"].replace(
            f"-c {absolute}",
            f"-c {build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE}",
        )
        _write(commands_path, json.dumps(commands))
        with self.assertRaisesRegex(
            ProductionBuildContractError, "exact pinned lexical identity"
        ):
            self.validate("relative-pinned-empty-source")

    def test_present_pinned_project_elf_source_must_still_be_empty(self) -> None:
        self.prepare()
        source = (
            self.build_root
            / "rangelink_production"
            / build_contract.PINNED_EMPTY_PROJECT_ELF_SOURCE
        )
        _write(source, b"not-empty")
        with self.assertRaisesRegex(
            ProductionBuildContractError, "protected empty regular file"
        ):
            self.validate("nonempty-pinned-source")

    def test_any_other_missing_generated_source_is_rejected(self) -> None:
        self.prepare()
        environment = self.build_root / "rangelink_production"
        commands_path = environment / "compile_commands.json"
        commands = json.loads(commands_path.read_text(encoding="utf-8"))
        original_source = commands[0]["file"]
        missing_source = str(environment / "attacker_generated.c")
        commands[0]["file"] = missing_source
        commands[0]["command"] = commands[0]["command"].replace(
            f"-c {original_source}", f"-c {missing_source}"
        )
        _write(commands_path, json.dumps(commands))
        with self.assertRaisesRegex(
            ProductionBuildContractError, "source cannot be resolved safely"
        ):
            self.validate("other-missing-generated")

    def test_partition_table_exact_canonical_mutation_matrix(self) -> None:
        canonical = canonical_partition_table()
        build_contract._validate_partition_table(canonical)
        cases: dict[str, bytes] = {}
        for name, offset, changed in (
            ("type", 2, 0),
            ("flags", 28, 1),
            ("overlap-offset", build_contract.PARTITION_ENTRY.size * 6 + 4, 0),
            ("md5", 0x110, 0),
            ("padding", 0x120, 0),
        ):
            value = bytearray(canonical)
            value[offset] = changed if value[offset] != changed else (changed ^ 1)
            cases[name] = bytes(value)
        cases["truncated"] = canonical[:-1]
        cases["extended"] = canonical + b"\xff"
        for name, value in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(ProductionBuildContractError):
                    build_contract._validate_partition_table(value)

    def test_memory_and_role_evidence_reject_type_and_arithmetic_tamper(self) -> None:
        self.prepare()
        self.validate()
        spec, digest = parse_release_spec(self.spec)
        evidence_path = self.root / "output/production-build-contract.json"
        original = json.loads(evidence_path.read_bytes())
        cases = (
            ("memory-bool", ("memoryBudget", "staticDram", "headroomBytes"), True),
            ("memory-float", ("memoryBudget", "staticIram", "capacityBytes"), 131072.0),
            ("memory-arithmetic", ("memoryBudget", "staticDram", "headroomBytes"), 16385),
            ("role-bool", ("roleIsolation", "imageRole"), True),
        )
        for name, path, changed in cases:
            with self.subTest(name=name):
                record = json.loads(json.dumps(original))
                cursor = record
                for component in path[:-1]:
                    cursor = cursor[component]
                cursor[path[-1]] = changed
                tampered = self.work / f"{name}.json"
                _write(tampered, canonical_json(record))
                with self.assertRaises(OtaReleaseError):
                    load_build_evidence(
                        tampered, spec, digest, allow_preproduction=True
                    )

    def test_phase2_zero_or_floor_advance_fails(self) -> None:
        self.capture()
        for index, (source, target) in enumerate(((0, 0), (3, 4))):
            bad = dict(self.spec_value)
            bad["sourceSecureVersion"] = source
            bad["secureVersion"] = target
            path = self.work / f"bad-floor-{index}.json"
            _write(path, canonical_json(bad))
            with self.assertRaises(ProductionBuildContractError):
                configure_build_inputs(
                    path,
                    "rangelink_production",
                    self.snapshot_root / "firmware/platformio.ini",
                    self.snapshot_root / "firmware/sdkconfig.defaults",
                    self.build_root,
                    self.work / f"bad-{index}.ini",
                    self.work / f"bad-{index}.sdkconfig",
                    self.work / f"bad-{index}-trust-anchor.h",
                )


if __name__ == "__main__":
    unittest.main()
