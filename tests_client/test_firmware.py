# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Tests for local firmware import and partial target-dump persistence."""

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
import struct
from typing import Any
from unittest.mock import Mock

import pytest

from silicore_dashboard.app import SilicoreDashboardApp
from silicore_dashboard.firmware import (
    FirmwareError,
    FirmwareWorkspace,
    decode_dump_candidates,
    recorded_dump_segment_origin,
)


def _minimal_elf() -> bytes:
    entry = 0x08000001
    header = (
        b"\x7fELF"
        + bytes((1, 1, 1, 0, 0))
        + b"\x00" * 7
        + struct.pack(
            "<HHIIIIIHHHHHH",
            2,
            40,
            1,
            entry,
            52,
            0,
            0,
            52,
            32,
            1,
            0,
            0,
            0,
        )
    )
    segment = struct.pack("<8I", 1, 84, 0x08000000, 0x08000000, 4, 8, 5, 4)
    return header + segment + b"CODE"


class FakeDumpRpc:
    """Return exact scripted blocks and keep the request sequence."""

    def __init__(self, blocks: dict[int, bytes | str]) -> None:
        self.blocks = blocks
        self.requests: list[tuple[str, dict[str, Any]]] = []

    async def request(
        self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
    ) -> Any:
        del timeout
        params = dict(params or {})
        self.requests.append((method, params))
        if method != "firmware.dump.read":
            raise AssertionError(f"unexpected RPC method: {method}")
        address = 0x08000000 + params["offset"]
        block = self.blocks[params["offset"]]
        if isinstance(block, str):
            return {
                "schema_version": 1,
                "status": "unreadable",
                "address": address,
                "size": params["size"],
                "error": block,
            }
        return {
            "schema_version": 1,
            "status": "readable",
            "address": address,
            "size": params["size"],
            "content": base64.b64encode(block).decode("ascii"),
        }


def _candidate() -> dict[str, object]:
    return {
        "index": 3,
        "start": 0x08000000,
        "end": 0x0800000C,
        "kind": "flash",
        "source": "gdb-server",
        "name": "FLASH",
        "qualified": True,
        "qualification": "readable first and last endpoint samples",
    }


def test_imports_elf_metadata_and_hashes_without_a_target(tmp_path: Path) -> None:
    source = tmp_path / "firmware image.elf"
    content = _minimal_elf()
    source.write_bytes(content)

    image = FirmwareWorkspace(tmp_path / "workspace").import_image(source)

    assert image.manifest["target"]["architecture"] == "EM_ARM"
    assert image.manifest["entrypoint"] == 0x08000001
    artifact = image.manifest["artifacts"][0]
    assert artifact["size"] == len(content)
    assert artifact["sha256"] == hashlib.sha256(content).hexdigest()
    segment = image.manifest["regions"][0]["segments"][0]
    assert segment["start"] == 0x08000000
    assert segment["size"] == 4
    assert segment["physical_address"] == 0x08000000
    assert (image.directory / artifact["path"]).read_bytes() == content
    assert FirmwareWorkspace(tmp_path / "workspace").list_images()[0].image_id == image.image_id


def test_elf_import_rejects_invalid_and_truncated_files(tmp_path: Path) -> None:
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    source = tmp_path / "firmware.elf"
    source.write_bytes(b"not an ELF")
    with pytest.raises(FirmwareError, match="cannot import ELF"):
        workspace.import_image(source)

    source.write_bytes(_minimal_elf()[:-1])
    with pytest.raises(FirmwareError, match="invalid file or memory range"):
        workspace.import_image(source)

    data = bytearray(_minimal_elf())
    struct.pack_into("<H", data, 18, 4)
    source.write_bytes(data)
    with pytest.raises(FirmwareError, match="could not be fully decoded"):
        workspace.import_image(source)


@pytest.mark.parametrize(
    ("machine", "architecture"),
    [(3, "EM_386"), (19, "EM_960"), (164, "EM_QDSP6"), (65535, "65535")],
)
def test_elf_import_preserves_architecture_names(
    tmp_path: Path, machine: int, architecture: str
) -> None:
    data = bytearray(_minimal_elf())
    struct.pack_into("<H", data, 18, machine)
    source = tmp_path / "firmware.elf"
    source.write_bytes(data)
    image = FirmwareWorkspace(tmp_path / "workspace").import_image(source)
    assert image.manifest["target"]["architecture"] == architecture


def test_raw_bin_requires_explicit_address_and_imports_offline(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"\x01\x02\x03")
    workspace = FirmwareWorkspace(tmp_path / "workspace")

    with pytest.raises(FirmwareError, match="require --address"):
        workspace.import_image(source)

    image = workspace.import_image(source, 0x08001000)
    region = image.manifest["regions"][0]
    assert region["start"] == 0x08001000
    assert region["end"] == 0x08001003
    assert region["kind"] == "unknown"
    assert region["qualification"]["status"] == "not-applicable"


def test_firmware_indexes_persist_and_are_not_reused(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"firmware")
    root = tmp_path / "workspace"
    workspace = FirmwareWorkspace(root)
    first = workspace.import_image(source, 0x1000)
    second = workspace.import_image(source, 0x2000)

    with ThreadPoolExecutor(max_workers=2) as executor:
        listings = list(executor.map(lambda _: workspace.indexed_images(), range(2)))
    indexes = {image.image_id: index for index, image in listings[0]}
    assert indexes == {image.image_id: index for index, image in listings[1]}
    assert set(indexes.values()) == {1, 2}

    first.directory.rename(tmp_path / "removed-image")
    third = workspace.import_image(source, 0x3000)
    reopened = FirmwareWorkspace(root)
    updated = {image.image_id: index for index, image in reopened.indexed_images()}
    assert updated[second.image_id] == indexes[second.image_id]
    assert updated[third.image_id] == 3
    assert reopened.resolve_image(str(indexes[first.image_id])) is None
    assert reopened.resolve_image(str(updated[third.image_id])) == third
    assert reopened.resolve_image(second.image_id) == second
    assert reopened.resolve_image("0") is None
    assert reopened.resolve_image(str(2**63)) is None
    assert reopened.resolve_image("999") is None


def test_firmware_index_requires_list_and_rejects_symlink(tmp_path: Path) -> None:
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"firmware")
    workspace.import_image(source, 0x1000)
    with pytest.raises(FirmwareError, match="firmware list"):
        workspace.resolve_image("1")
    (workspace.root / "firmware-index.sqlite3").symlink_to(tmp_path / "external.sqlite3")
    with pytest.raises(FirmwareError, match="symbolic link"):
        workspace.indexed_images()
    with pytest.raises(FirmwareError, match="symbolic link"):
        workspace.resolve_image("1")


def test_dashboard_firmware_list_shows_stable_indexes(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"firmware")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = workspace.import_image(source, 0x1000)
    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=workspace.root)
    app._append_output = Mock()

    result = asyncio.run(app._execute_firmware_command("firmware list"))

    assert result is not None
    assert result["images"][0]["index"] == 1
    assert result["images"][0]["image_id"] == image.image_id
    assert result["images"][0]["created_at"] == image.manifest["created_at"]
    assert result["images"][0]["base_address"] == 0x1000
    assert result["images"][0]["source"] == "import, firmware.bin"
    assert result["images"][0]["selected"] is False
    assert any(
        call.args[0].startswith(f"1 · {image.image_id}")
        for call in app._append_output.call_args_list
    )


def test_firmware_selection_uses_stable_identity_and_preserves_explicit_overrides(
    tmp_path: Path,
) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"\x00\xbf" * 16)
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    first = workspace.import_image(source, 0x1000)
    second = workspace.import_image(source, 0x2000)
    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=workspace.root)
    app._append_output = Mock()

    async def run() -> None:
        listing = await app._execute_firmware_command("firmware list")
        assert listing is not None
        indexes = {item["image_id"]: item["index"] for item in listing["images"]}
        selected = await app._execute_firmware_command(f"firmware select {indexes[first.image_id]}")
        assert selected == {"image_id": first.image_id}
        listing = await app._execute_firmware_command("firmware list")
        assert listing is not None
        assert {image["image_id"]: image["selected"] for image in listing["images"]} == {
            first.image_id: True,
            second.image_id: False,
        }
        implicit = await app._execute_firmware_command("firmware architecture")
        explicit = await app._execute_firmware_command(
            f"firmware architecture {indexes[second.image_id]}"
        )
        assert implicit is not None and implicit["image_id"] == first.image_id
        assert explicit is not None and explicit["image_id"] == second.image_id
        with pytest.raises(ValueError, match="not found"):
            await app._execute_firmware_command("firmware select 999")
        assert app._selected_firmware == first.image_id

    asyncio.run(run())


def test_firmware_del_removes_image_and_retains_its_index(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"firmware")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = workspace.import_image(source, 0x1000)
    index = dict((item.image_id, number) for number, item in workspace.indexed_images())[
        image.image_id
    ]
    (image.directory / "analysis").mkdir()
    (image.directory / "analysis" / "result.json").write_text("{}")
    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=workspace.root)
    app._append_output = Mock()

    result = asyncio.run(app._execute_firmware_command(f"firmware del {index}"))

    assert result == {"image_id": image.image_id, "deleted": True}
    assert not image.directory.exists()
    assert workspace.resolve_image(str(index)) is None
    next_image = workspace.import_image(source, 0x2000)
    assert (
        dict((item.image_id, number) for number, item in workspace.indexed_images())[
            next_image.image_id
        ]
        > index
    )


def test_firmware_list_shows_dump_source_identity(tmp_path: Path) -> None:
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = asyncio.run(
        workspace.dump_region(
            FakeDumpRpc({0: b"ABCDEFGHIJKL"}),
            "a" * 64,
            _candidate(),
            {"board": "example-board", "fingerprint": {"vendor": "Acme", "soc": "M1"}},
        )
    )
    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=workspace.root)
    app._append_output = Mock()

    listing = asyncio.run(app._execute_firmware_command("firmware list"))
    assert listing is not None
    summary = listing["images"][0]
    assert summary["image_id"] == image.image_id
    assert summary["base_address"] == 0x08000000
    assert summary["source"] == "target-dump, board=example-board, vendor=Acme, soc=M1"
    output = app._append_output.call_args_list[0].args[0]
    assert image.manifest["created_at"] in output
    assert "0x8000000" in output and "example-board" in output


def test_manifest_rejects_artifact_paths_outside_the_image_directory(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"firmware")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = workspace.import_image(source, 0x08001000)
    manifest = json.loads(image.manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"][0]["path"] = "../../outside.bin"
    image.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(FirmwareError, match="unsafe artifact path"):
        workspace.list_images()


def test_manifest_rejects_artifact_digest_mismatch(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"firmware")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = workspace.import_image(source, 0x08001000)
    (image.directory / image.manifest["artifacts"][0]["path"]).write_bytes(b"modified")

    with pytest.raises(FirmwareError, match="digest does not match"):
        workspace.list_images()


def test_manifest_rejects_non_string_artifact_format(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"firmware")
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = workspace.import_image(source, 0x08001000)
    manifest = json.loads(image.manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"][0]["format"] = []
    image.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(FirmwareError, match="invalid artifact"):
        workspace.list_images()


def test_dump_saves_readable_runs_and_records_failed_blocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("silicore_dashboard.firmware.FIRMWARE_BLOCK_SIZE", 4)
    rpc = FakeDumpRpc({0: b"ABCD", 4: "flash read denied", 8: b"IJKL"})

    image = asyncio.run(
        FirmwareWorkspace(tmp_path / "workspace").dump_region(
            rpc,
            "a" * 64,
            _candidate(),
            {
                "architecture": "armv7-m",
                "architecture_variant": {
                    "value": "Armv7-M",
                    "source": "architecture-probe",
                    "unavailable_reason": None,
                },
                "gdb_byte_order": {
                    "value": "little",
                    "source": "gdb",
                    "unavailable_reason": None,
                },
                "fingerprint": None,
            },
        )
    )

    saved_target = FirmwareWorkspace(tmp_path / "workspace").list_images()[0].manifest["target"]
    assert saved_target["architecture_variant"]["value"] == "Armv7-M"
    assert saved_target["gdb_byte_order"]["value"] == "little"
    region = image.manifest["regions"][0]
    assert region["status"] == "partial"
    assert region["unreadable"] == [{"start": 0x08000004, "size": 4, "error": "flash read denied"}]
    assert [segment["start"] for segment in region["segments"]] == [
        0x08000000,
        0x08000008,
    ]
    assert [(image.directory / segment["path"]).read_bytes() for segment in region["segments"]] == [
        b"ABCD",
        b"IJKL",
    ]
    assert [segment["sha256"] for segment in region["segments"]] == [
        hashlib.sha256(b"ABCD").hexdigest(),
        hashlib.sha256(b"IJKL").hexdigest(),
    ]
    assert [params["offset"] for _, params in rpc.requests] == [0, 4, 8]


def test_failed_transport_does_not_publish_partial_workspace_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("silicore_dashboard.firmware.FIRMWARE_BLOCK_SIZE", 4)

    class FailedRpc:
        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            raise OSError("connection lost during transfer")

    workspace = FirmwareWorkspace(tmp_path / "workspace")
    with pytest.raises(OSError, match="connection lost"):
        asyncio.run(
            workspace.dump_region(
                FailedRpc(),
                "a" * 64,
                _candidate(),
                {"architecture": "armv7-m", "fingerprint": None},
            )
        )
    assert workspace.list_images() == ()


def test_candidate_response_rejects_malformed_regions() -> None:
    with pytest.raises(FirmwareError, match="region index must be a non-negative integer"):
        decode_dump_candidates(
            {
                "schema_version": 1,
                "context_token": "a" * 64,
                "target": {},
                "regions": [
                    {
                        "index": True,
                        "start": 0,
                        "end": 1,
                        "kind": "flash",
                        "source": "gdb-server",
                        "qualified": True,
                        "qualification": "verified",
                    }
                ],
            }
        )


def test_dashboard_import_command_is_available_without_server_connection(
    tmp_path: Path,
) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"offline")
    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=tmp_path / "workspace")
    app._append_output = Mock()

    asyncio.run(app.execute_command(f'firmware import "{source}" --address 0x8000000'))

    images = app._firmware_workspace.list_images()
    assert len(images) == 1
    assert images[0].manifest["regions"][0]["start"] == 0x08000000


def test_dashboard_reads_local_bin_without_server_connection(tmp_path: Path) -> None:
    source = tmp_path / "firmware image.bin"
    content = b"offline firmware"
    source.write_bytes(content)
    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=tmp_path / "workspace")
    app.client.request = Mock()
    app._append_output = Mock()

    asyncio.run(app.execute_command(f'firmware read "{source}" --address 0x8000000'))

    images = app._firmware_workspace.list_images()
    assert len(images) == 1
    image = images[0]
    assert image.manifest["regions"][0]["start"] == 0x08000000
    artifact = image.manifest["artifacts"][0]
    assert (image.directory / artifact["path"]).read_bytes() == content
    assert artifact["sha256"] == hashlib.sha256(content).hexdigest()
    app.client.request.assert_not_called()


def test_dashboard_reads_dump_segment_using_recorded_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("silicore_dashboard.firmware.FIRMWARE_BLOCK_SIZE", 4)
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = asyncio.run(
        workspace.dump_region(
            FakeDumpRpc({0: b"ABCD", 4: b"EFGH", 8: b"IJKL"}),
            "a" * 64,
            _candidate(),
            {
                "architecture": "armv7-m",
                "fingerprint": {"vendor": "Acme", "soc": "M1", "confidence": "inferred"},
            },
        )
    )
    segment = image.manifest["regions"][0]["segments"][0]
    source = image.directory / segment["path"]
    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=workspace.root)
    app._append_output = Mock()
    app.client.request = Mock()

    result = asyncio.run(app._execute_firmware_command(f'firmware read "{source}"'))

    assert result is not None
    imported = workspace.get_image(result["image_id"])
    assert imported is not None
    assert imported.manifest["regions"][0]["start"] == 0x08000000
    assert imported.manifest["origin"]["address_provenance"] == {
        "kind": "target-dump",
        "image_id": image.image_id,
        "segment_sha256": segment["sha256"],
    }
    assert result["address_source"] == "target-dump"
    assert result["load_address"] == 0x08000000
    listing = asyncio.run(app._execute_firmware_command("firmware list"))
    assert listing is not None
    imported_summary = next(
        item for item in listing["images"] if item["image_id"] == imported.image_id
    )
    assert "vendor=Acme" in imported_summary["source"]
    assert "confidence=inferred" in imported_summary["source"]
    app.client.request.assert_not_called()


def test_dashboard_read_requires_address_for_unidentified_raw_bin(tmp_path: Path) -> None:
    source = tmp_path / "firmware.bin"
    source.write_bytes(b"firmware")
    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=tmp_path / "workspace")
    app._append_output = Mock()

    asyncio.run(app.execute_command(f'firmware read "{source}"'))

    assert any(
        "BIN load address is unknown" in call.args[0] and call.kwargs.get("error")
        for call in app._append_output.call_args_list
    )
    assert app._firmware_workspace.list_images() == ()


def test_dashboard_read_explicit_zero_address_overrides_dump_metadata(tmp_path: Path) -> None:
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = asyncio.run(
        workspace.dump_region(
            FakeDumpRpc({0: b"ABCDEFGHIJKL"}),
            "a" * 64,
            _candidate(),
            {"architecture": "armv7-m", "fingerprint": None},
        )
    )
    source = image.directory / image.manifest["regions"][0]["segments"][0]["path"]
    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=workspace.root)
    app._append_output = Mock()

    result = asyncio.run(app._execute_firmware_command(f'firmware read "{source}" --address 0'))

    assert result is not None
    assert result["load_address"] == 0
    assert result["address_source"] == "operator"
    imported = workspace.get_image(result["image_id"])
    assert imported is not None and imported.manifest["regions"][0]["start"] == 0


def test_recorded_dump_segment_import_rejects_changed_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("silicore_dashboard.firmware.FIRMWARE_BLOCK_SIZE", 4)
    workspace = FirmwareWorkspace(tmp_path / "workspace")
    image = asyncio.run(
        workspace.dump_region(
            FakeDumpRpc({0: b"ABCD", 4: b"EFGH", 8: b"IJKL"}),
            "a" * 64,
            _candidate(),
            {"architecture": "armv7-m", "fingerprint": None},
        )
    )
    source = image.directory / image.manifest["regions"][0]["segments"][0]["path"]
    origin = recorded_dump_segment_origin(source)
    source.write_bytes(b"changed data")

    with pytest.raises(FirmwareError, match="dump segment changed"):
        workspace.import_image(source, origin.address, dump_origin=origin)
    assert len(workspace._directories()) == 1


@pytest.mark.parametrize(
    ("command", "error"),
    [
        ("firmware read firmware.elf --address 0x1000", "firmware read requires a .bin file"),
        ("firmware read missing.bin --address 0x1000", "Firmware image is not a file"),
        ("firmware read missing.bin --address invalid", "invalid literal for int()"),
    ],
)
def test_dashboard_read_rejects_invalid_input_offline(
    tmp_path: Path, command: str, error: str
) -> None:
    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=tmp_path / "workspace")
    app._append_output = Mock()

    asyncio.run(app.execute_command(command))

    assert any(
        error in str(call.args[0]) and call.kwargs.get("error") is True
        for call in app._append_output.call_args_list
    )
    assert app._firmware_workspace.list_images() == ()


def test_dashboard_requires_candidate_selection_before_target_dump(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("silicore_dashboard.firmware.FIRMWARE_BLOCK_SIZE", 4)

    class Rpc:
        def __init__(self) -> None:
            self.methods: list[str] = []

        async def request(
            self, method: str, params: Mapping[str, Any] | None = None, timeout: float = 60.0
        ) -> Any:
            del timeout
            self.methods.append(method)
            if method == "firmware.dump.candidates":
                return {
                    "schema_version": 1,
                    "context_token": "c" * 64,
                    "target": {"architecture": "armv7-m", "fingerprint": None},
                    "regions": [{**_candidate(), "end": 0x08000004}],
                }
            if method == "firmware.dump.read":
                parameters = dict(params or {})
                return {
                    "schema_version": 1,
                    "status": "readable",
                    "address": 0x08000000 + parameters["offset"],
                    "size": parameters["size"],
                    "content": base64.b64encode(b"DATA").decode("ascii"),
                }
            raise AssertionError(f"unexpected RPC method: {method}")

    app = SilicoreDashboardApp("ws://127.0.0.1:1234", firmware_workspace=tmp_path / "workspace")
    rpc = Rpc()
    app.client.request = rpc.request
    app._append_output = Mock()
    app._connected = True

    asyncio.run(app.execute_command("firmware dump 3"))
    assert rpc.methods == []

    asyncio.run(app.execute_command("firmware candidates"))
    asyncio.run(app.execute_command("firmware dump 3"))

    assert rpc.methods == ["firmware.dump.candidates", "firmware.dump.read"]
    image = app._firmware_workspace.list_images()[0]
    assert (
        image.directory / image.manifest["regions"][0]["segments"][0]["path"]
    ).read_bytes() == b"DATA"
