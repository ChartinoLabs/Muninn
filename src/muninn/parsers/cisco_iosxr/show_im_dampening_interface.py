"""Parse IOS-XR show im dampening interface output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    check_new,
    placeholder,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._system_tables import integers
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_im_dampening_interface import (
        ShowImDampeningInterfaceResultWithNulls,
    )


ProtocolName = Annotated[str, SchemaDoc("Protocol shown for the interface.")]
Capsulation = Annotated[str, SchemaDoc("Capsulation shown for the protocol.")]


class ProtocolState(TypedDict):
    """Suppression and underlying state for one protocol."""

    penalty: NotRequired[int]
    suppression: NotRequired[str]
    remaining_seconds: NotRequired[int]
    underlying_state: NotRequired[str]


class DampeningDetail(TypedDict):
    """Dampening configuration and current suppression."""

    handle: NotRequired[str]
    dampening_enabled: bool
    penalty: NotRequired[int]
    suppression: NotRequired[str]
    remaining_seconds: NotRequired[int]
    underlying_state: NotRequired[str]
    half_life: NotRequired[int]
    reuse: NotRequired[int]
    suppress: NotRequired[int]
    max_suppress_time: NotRequired[int]
    restart_penalty: NotRequired[int]
    protocols: NotRequired[dict[ProtocolName, dict[Capsulation, ProtocolState]]]


class ShowImDampeningInterfaceResult(TypedDict):
    """Dampening details by interface."""

    interfaces: dict[InterfaceName, DampeningDetail]


def _settings(lines: Lines) -> DampeningDetail:
    state = lines.require(
        r"Dampening enabled: Penalty (\S+), ([^()]+?)(?: \((\S+) secs remaining\))?"
    )
    entry = cast(
        DampeningDetail,
        integers(state[0], penalty=state[1], remaining_seconds=state[3] or ""),
    )
    entry["dampening_enabled"] = True
    if not placeholder(state[2]):
        entry["suppression"] = state[2]
    if underlying := lines.take(r"(?i)underlying[- ]state:\s+(.+)"):
        if not placeholder(underlying[1]):
            entry["underlying_state"] = underlying[1]
    for pattern in (
        r"half-life:\s+(?P<half_life>\S+)\s+reuse:\s+(?P<reuse>\S+)",
        r"suppress:\s+(?P<suppress>\S+)\s+max-suppress-time:\s+(?P<max_suppress_time>\S+)",
        r"restart-penalty:\s+(?P<restart_penalty>\S+)",
    ):
        if row := lines.take(pattern):
            cast(dict[str, object], entry).update(integers(row[0], **row.groupdict()))
    return entry


def _protocols(lines: Lines) -> dict[str, dict[str, ProtocolState]]:
    protocols: dict[str, dict[str, ProtocolState]] = {}
    while lines.line:
        row = lines.require(
            r"(\S+)\s+(\S+)\s+(\S+)\s+(?:(?!\S+s\s+remaining)(\S+))?"
            r"(?:\s*(\S+)s\s+remaining)?(?:\s+(.+))?"
        )
        caps = protocols.setdefault(row[1], {})
        check_new(caps, row[2], row[0])
        state = cast(
            ProtocolState,
            integers(row[0], penalty=row[3], remaining_seconds=row[5] or ""),
        )
        if row[4] and not placeholder(row[4]):
            state["suppression"] = row[4]
        if row[6] and not placeholder(row[6]):
            state["underlying_state"] = row[6]
        caps[row[2]] = state
    if not protocols:
        raise ValueError("No protocol dampening rows")
    return protocols


@register(
    OS.CISCO_IOSXR,
    rf"show im dampening interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show im dampening interface <interface>",
)
class ShowImDampeningInterfaceParser(
    BaseParser[
        ShowImDampeningInterfaceResult, "ShowImDampeningInterfaceResultWithNulls"
    ]
):
    """Parse show im dampening interface on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowImDampeningInterfaceResult:
        """Return im dampening interface data from the CLI output."""
        lines = Lines(without_prompt(output))
        header = lines.require(rf"({INTERFACE_ARGUMENT})(?: \((0x[\da-fA-F]+)\))?")
        name = canonical_interface_name(header[1].replace(" ", ""), os=OS.CISCO_IOSXR)
        entry = _settings(lines)
        if header[2]:
            entry["handle"] = header[2]
        if lines.take(r"Protocol\s+Capsulation\s+Pen\s+Suppression\s+U-L State"):
            lines.require(r"[- ]+")
            entry["protocols"] = _protocols(lines)
        if lines.line:
            raise ValueError(lines.line)
        return {"interfaces": {name: entry}}
