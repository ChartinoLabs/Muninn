"""Shared ProCurve neighbor blocks and LLDP advertisements."""

from collections.abc import Iterator
from typing import Annotated

from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import blocks, fields, port, split_at
from muninn.patterns import SEPARATOR_DASH
from muninn.schema import SchemaDoc

ChassisId = Annotated[str, SchemaDoc("Advertised chassis ID.")]

CAPABILITIES = {
    "System Capabilities Supported": "system_capabilities_supported",
    "System Capabilities Enabled": "system_capabilities_enabled",
}


def neighbors(rows: list[str], label: str) -> Iterator[tuple[str, list[str]]]:
    """Read neighbors starting with a local port and separated by dashes."""
    for name, body in blocks(rows, rf"{label}\s*:\s*(\S+)"):
        body, tail = split_at(body, SEPARATOR_DASH)
        if len(tail) > 1:
            raise ValueError(f"Unexpected row after separator: {tail[1]}")
        if not body:
            raise ValueError(f"Missing neighbor on {name}")
        yield port(name, f"{label}: {name}"), body


def capabilities(data: dict[str, object]) -> None:
    """Split the advertised capabilities at commas."""
    for key in CAPABILITIES.values():
        value = data.get(key)
        if isinstance(value, str):
            data[key] = [
                word.strip() for word in value.split(",") if populated(word.strip())
            ]


def management(rows: list[str]) -> dict[str, object]:
    """Read the type and address in a management address section."""
    return fields(
        rows, {"Type": "management_address_type", "Address": "management_address"}
    )
