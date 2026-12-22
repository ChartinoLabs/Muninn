"""Parse IOS-XR show bfd [<afi>] session destination <ip-address>."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bfd_session_destination import ResultWithNulls

Destination = Annotated[str, SchemaDoc("Destination IP address.")]


class Session(TypedDict):
    """Detection times as printed, including interval and multiplier."""

    state: str
    hardware_offload: str
    npu: NotRequired[str]
    echo: NotRequired[str]
    async_timer: NotRequired[str]


class Result(TypedDict):
    """Sessions by destination and interface."""

    destinations: dict[Destination, dict[InterfaceName, Session]]


def _session(fields: list[str], continuation: list[str]) -> Session:
    if fields:
        hardware, npu = continuation
    else:
        hardware, npu, *fields = continuation
    echo, async_timer, *state = fields
    if not all(
        re.fullmatch(r"\d+[a-z]+(?:\(\d+[a-z]+\*\d+\))?|n/a|-|none", timer, re.I)
        for timer in (echo, async_timer)
    ):
        raise ValueError("Invalid BFD detection time")
    if len(state) != 1 and not (
        len(state) == 2 and (state[0].lower() == "admin" or state[1].lower() == "damp")
    ):
        raise ValueError("Invalid BFD state")
    session = Session(state=" ".join(state), hardware_offload=hardware)
    if npu.lower() not in {"n/a", "-", "none"}:
        session["npu"] = npu
    if echo.lower() not in {"n/a", "-", "none"}:
        session["echo"] = echo
    if async_timer.lower() not in {"n/a", "-", "none"}:
        session["async_timer"] = async_timer
    return session


@register(
    OS.CISCO_IOSXR,
    r"show bfd(?: (?P<afi>ipv6))? session destination (?P<ip_address>[\da-f.:]+)",
    doc_template="show bfd [<afi>] session destination <ip-address>",
)
class ShowBfdSessionDestinationParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show bfd [<afi>] session destination <ip-address>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING, ParserTag.BFD})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(destinations={})
        pending = None
        header = False
        for line in map(str.strip, output.splitlines()):
            if line.startswith("Interface") and "Dest Addr" in line:
                header = True
            elif header and line and INTERFACE_NAME_RE.fullmatch(line.split()[0]):
                if pending is not None:
                    raise ValueError("Missing BFD hardware row")
                interface, address, *fields = line.split()
                if not re.fullmatch(r"[\da-fA-F.:]+", address):
                    raise ValueError(line)
                pending = canonical_interface_name(interface, os=OS.CISCO_IOSXR)
            elif pending is not None and re.match(
                r"[\w-]+(?:\s{2,}\S+|\s+(?:n/a|none|-|\d\S*)(?:\s|$))", line, re.I
            ):
                if pending in result["destinations"].get(address, {}):
                    raise ValueError("Duplicate BFD session")
                result["destinations"].setdefault(address, {})[pending] = _session(
                    fields, line.split()
                )
                pending = None
        if not header or pending is not None:
            raise ValueError("Incomplete BFD session table")
        return result
