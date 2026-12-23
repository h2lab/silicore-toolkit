# SPDX-FileCopyrightText: 2026 H2Lab Development Team
# SPDX-License-Identifier: Apache-2.0

"""Load CMSIS-SVD register metadata without target-side dependencies."""

from pathlib import Path
import re
import xml.etree.ElementTree as ET


class SvdLoadError(ValueError):
    """A local SVD file could not be loaded for register correlation."""


def _integer(text: str | None, path: str, default: int = 0) -> int:
    if text is None or not text.strip():
        return default
    value = text.strip()
    try:
        if value.startswith("#"):
            return int(value[1:], 16)
        if value.lower().startswith("0x"):
            return int(value, 16)
        if value.lower().startswith("0b"):
            return int(value, 2)
        return int(value, 10)
    except ValueError as error:
        raise SvdLoadError(f"{path} is not a valid integer: {value!r}") from error


def _field_position(element: ET.Element, path: str) -> tuple[int, int]:
    bit_offset_text = element.findtext("bitOffset")
    bit_width_text = element.findtext("bitWidth")
    if bit_offset_text is not None and bit_offset_text.strip():
        return _integer(bit_offset_text, f"{path}.bitOffset"), _integer(
            bit_width_text, f"{path}.bitWidth", default=1
        )

    bit_range = element.findtext("bitRange")
    match = re.fullmatch(r"\[\s*(\d+)\s*:\s*(\d+)\s*\]", bit_range or "")
    if match is not None:
        most_significant_bit, least_significant_bit = (int(value) for value in match.groups())
        return least_significant_bit, most_significant_bit - least_significant_bit + 1

    least_significant_bit_text = element.findtext("lsb")
    most_significant_bit_text = element.findtext("msb")
    if least_significant_bit_text is not None and most_significant_bit_text is not None:
        least_significant_bit = _integer(least_significant_bit_text, f"{path}.lsb")
        most_significant_bit = _integer(most_significant_bit_text, f"{path}.msb")
        return least_significant_bit, most_significant_bit - least_significant_bit + 1
    return 0, 1


def _registers(element: ET.Element, default_size: int, path: str) -> list[dict[str, object]]:
    registers_element = element.find("registers")
    if registers_element is None:
        return []

    result: list[dict[str, object]] = []
    for register_index, register_element in enumerate(registers_element.findall("register")):
        register_path = f"{path}.registers[{register_index}]"
        size = register_element.findtext("size")
        fields_element = register_element.find("fields")
        fields: list[dict[str, object]] = []
        if fields_element is not None:
            for field_index, field_element in enumerate(fields_element.findall("field")):
                field_path = f"{register_path}.fields[{field_index}]"
                bit_offset, bit_width = _field_position(field_element, field_path)
                access = field_element.findtext("access")
                fields.append(
                    {
                        "name": (field_element.findtext("name") or "").strip(),
                        "bit_offset": bit_offset,
                        "bit_width": bit_width,
                        "access": access.strip() if access and access.strip() else None,
                    }
                )
        result.append(
            {
                "name": (register_element.findtext("name") or "").strip(),
                "address_offset": _integer(
                    register_element.findtext("addressOffset"),
                    f"{register_path}.addressOffset",
                ),
                "size": _integer(size, f"{register_path}.size", default=default_size),
                "fields": fields,
            }
        )
    return result


def load_svd_device(file_path: Path | str) -> dict[str, object]:
    """Load register and field metadata from a local CMSIS-SVD XML file.

    Parameters
    ----------
    file_path : Path | str
        Path to the SVD file.

    Returns
    -------
    dict[str, object]
        Device mapping accepted by :func:`correlate_mmio`.

    Raises
    ------
    SvdLoadError
        If the file cannot be read, the XML is malformed, or required device
        structure is missing.
    """
    path = Path(file_path)
    try:
        root = ET.fromstring(path.read_bytes())
    except OSError as error:
        raise SvdLoadError(f"cannot read SVD file {path}: {error}") from error
    except ET.ParseError as error:
        raise SvdLoadError(f"invalid SVD XML in {path}: {error}") from error

    device_name = (root.findtext("name") or "").strip()
    if not device_name:
        raise SvdLoadError("SVD document is missing <device><name>")
    peripherals_element = root.find("peripherals")
    if peripherals_element is None:
        raise SvdLoadError("SVD document is missing <peripherals>")

    default_size = _integer(root.findtext("size"), "device.size", default=32)
    raw_peripherals: dict[str, tuple[ET.Element, int, str | None]] = {}
    for peripheral_element in peripherals_element.findall("peripheral"):
        name = (peripheral_element.findtext("name") or "").strip()
        if not name:
            raise SvdLoadError("SVD peripheral is missing <name>")
        base_address = _integer(
            peripheral_element.findtext("baseAddress"),
            f"peripherals.{name}.baseAddress",
        )
        derived_from = peripheral_element.get("derivedFrom") or peripheral_element.findtext(
            "derivedFrom"
        )
        raw_peripherals[name] = (
            peripheral_element,
            base_address,
            derived_from.strip() if derived_from else None,
        )

    register_cache: dict[str, list[dict[str, object]]] = {}

    def get_registers(name: str, ancestry: frozenset[str] = frozenset()) -> list[dict[str, object]]:
        if name in register_cache:
            return register_cache[name]
        if name in ancestry:
            raise SvdLoadError(f"cyclic derivedFrom reference for peripheral {name!r}")
        element, _, parent_name = raw_peripherals[name]
        registers = _registers(element, default_size, f"peripherals.{name}")
        if parent_name in raw_peripherals:
            parent_registers = get_registers(parent_name, ancestry | {name})
            if not registers:
                registers = list(parent_registers)
            else:
                existing_names = {str(register["name"]).upper() for register in registers}
                registers.extend(
                    register
                    for register in parent_registers
                    if str(register["name"]).upper() not in existing_names
                )
        register_cache[name] = registers
        return registers

    peripherals: dict[str, object] = {}
    for name, (_, base_address, _) in raw_peripherals.items():
        peripherals[name] = {
            "name": name,
            "base_address": base_address,
            "registers": get_registers(name),
        }

    return {
        "name": device_name,
        "address_unit_bits": _integer(
            root.findtext("addressUnitBits"), "device.addressUnitBits", default=8
        ),
        "peripherals": peripherals,
    }
