"""Read locations and signatures in IOS-XE system integrity reports."""

from collections.abc import Callable
from typing import Annotated, NotRequired, TypedDict, TypeVar

from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.schema import SchemaDoc

Chassis = Annotated[
    str, SchemaDoc("Chassis number, including -1 for standalone output.")
]
Slot = Annotated[str, SchemaDoc("Slot number within the chassis.")]
_T = TypeVar("_T")


class Location(TypedDict):
    """FRU and position within a chassis slot."""

    fru: str
    bay: str
    node: str


class Signature(TypedDict):
    """Printed signature with an optional quote."""

    version: NotRequired[int]
    quote: NotRequired[str]
    value: str


def signature(lines: Lines) -> Signature:
    """Read a signature, keeping the hex strings intact."""
    lines.expect("Signature:")
    version = lines.number(r"Version:\s*(.+)")
    quote = lines.expect("[0-9A-Fa-f]+")[0] if lines.take("Quote:") else None
    lines.expect("Value:")
    result = Signature(value=lines.expect("[0-9A-Fa-f]+")[0])
    if version is not None:
        result["version"] = version
    if quote:
        result["quote"] = quote
    return result


def locations(
    output: str, read: Callable[[Lines, Location], _T]
) -> dict[Chassis, dict[Slot, _T]]:
    """Separate stacked chassis and slots sharing a chassis number."""
    lines = Lines("\n".join(cli_lines(output)))
    chassis: dict[str, dict[str, _T]] = {}
    while lines.rows:
        lines.expect("-+")
        header = lines.expect(
            r"LOCATION FRU=(\S+) SLOT=(\S+) BAY=(\S+) CHASSIS=(-?\d+) NODE=(\S+)"
        )
        lines.expect("-+")
        location = Location(fru=header[1], bay=header[3], node=header[5])
        add(
            chassis.setdefault(header[4], {}),
            header[2],
            read(lines, location),
            header[0],
        )
    if not chassis:
        raise ValueError("Missing integrity location")
    return chassis
