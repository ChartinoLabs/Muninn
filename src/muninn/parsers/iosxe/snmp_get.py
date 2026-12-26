"""Parse IOS-XE SNMP get and get-bulk responses."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import IP_ADDRESS, NUMBER, Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.snmp_get import SnmpGetResultWithNulls

ObjectId = Annotated[str, SchemaDoc("SNMP object identifier including its instance.")]


class SnmpGetResult(TypedDict, total=False):
    """Response header and variable bindings, or an explicit timeout."""

    timeout: bool
    reqid: int
    errstat: int
    erridx: int
    bindings: dict[ObjectId, int | str]


_OCTETS = r"[\da-fA-F]{2}(?:\s+[\da-fA-F]{2})*"


def _bindings(lines: Lines) -> dict[str, int | str]:
    bindings: dict[str, int | str] = {}
    seen: set[str] = set()
    while lines.rows:
        row = lines.expect(r"(\S+)\s+=(?:\s+(.+))?")
        oid, value = row.groups()
        if oid in seen:
            raise ValueError(f"Duplicate SNMP object: {row[0]}")
        seen.add(oid)
        if value is None:
            octets = lines.expect(_OCTETS)[0].split()
            while more := lines.take(_OCTETS):
                octets.extend(more[0].split())
            bindings[oid] = " ".join(octets)
        elif has_value(value):
            bindings[oid] = int(value) if value.isdecimal() else value
    return bindings


@register(
    OS.CISCO_IOSXE,
    rf"snmp get v(?P<version>[\w.]+) (?P<address>{IP_ADDRESS})"
    r" (?P<community>[^\s|]+) oid (?P<oid>[^\s|]+)",
    doc_template="snmp get v<version> <address> <community> oid <oid>",
)
@register(
    OS.CISCO_IOSXE,
    rf"snmp get-bulk v(?P<version>[\w.]+) (?P<address>{IP_ADDRESS})"
    r"(?: vrf (?P<vrf>[^\s|]+))? (?P<community>[^\s|]+)"
    r" non-repeaters (?P<non_repeaters>\d+) max-repetitions (?P<max_repetitions>\d+)"
    r" oid (?P<oid>[^\s|]+)",
    doc_template=(
        "snmp get-bulk v<version> <address> [vrf <vrf>] <community>"
        " non-repeaters <non-repeaters> max-repetitions <max-repetitions> oid <oid>"
    ),
)
class SnmpGetParser(BaseParser[SnmpGetResult, "SnmpGetResultWithNulls"]):
    """Read both single and bulk SNMP replies."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> SnmpGetResult:
        """Keep decimal values numeric and preserve hexadecimal notation."""
        lines = Lines(output, r"snmp get(?:-bulk)? .+")
        if lines.take("Timeout"):
            lines.finish()
            return {"timeout": True}
        header = lines.expect(
            rf"SNMP Response: reqid {NUMBER}, errstat {NUMBER}, erridx {NUMBER}"
        )
        result = SnmpGetResult()
        if header[1]:
            result["reqid"] = int(header[1])
        if header[2]:
            result["errstat"] = int(header[2])
        if header[3]:
            result["erridx"] = int(header[3])
        if lines.rows:
            result["bindings"] = _bindings(lines)
        return result
