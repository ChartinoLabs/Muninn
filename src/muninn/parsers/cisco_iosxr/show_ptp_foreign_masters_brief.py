"""Parse IOS-XR show ptp foreign-masters brief."""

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
    from muninn.nulls.cisco_iosxr.show_ptp_foreign_masters_brief import MastersWithNulls

MasterAddress = Annotated[str, SchemaDoc("Foreign master's transport address.")]


class Master(TypedDict):
    """Foreign clock on a PTP interface."""

    transport: str
    configured_priority: NotRequired[int]
    priority1: int
    state: NotRequired[list[str]]


class Masters(TypedDict):
    """Clocks by interface and address."""

    interfaces: dict[InterfaceName, dict[MasterAddress, Master]]


@register(OS.CISCO_IOSXR, "show ptp foreign-masters brief")
class ShowPtpForeignMastersBriefParser(BaseParser[Masters, "MastersWithNulls"]):
    """Parse show ptp foreign-masters brief."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> Masters:
        """Read IOS-XR ptp foreign-masters brief output."""
        interfaces: dict[str, dict[str, Master]] = {}
        header = False
        output = re.sub(
            r"(?m)^([ \t]*\S+[ \t]+\S+[ \t]+[\da-fA-F]*:[\da-fA-F:]+)[ \t]*\r?\n[ \t]+",
            r"\1 ",
            output,
        )
        output = re.sub(r",\r?\n[ \t]+(?=[A-Z]+(?:,|\s|$))", ",", output)
        for line in output.splitlines():
            if line.split() == "Interface Transport Address Cfg-Pri Pri1 State".split():
                header = True
            elif (
                header and line.split() and INTERFACE_NAME_RE.fullmatch(line.split()[0])
            ):
                name, transport, address, configured, priority, state = line.split()
                clocks = interfaces.setdefault(
                    canonical_interface_name(name, os=OS.CISCO_IOSXR), {}
                )
                if address in clocks:
                    raise ValueError(f"Duplicate clock: {line}")
                clock = Master(transport=transport, priority1=int(priority))
                if state.lower() not in {"none", "-", "n/a"}:
                    clock["state"] = state.split(",")
                if configured.lower() not in {"none", "-", "n/a"}:
                    clock["configured_priority"] = int(configured)
                clocks[address] = clock
        if not header and not interfaces:
            raise ValueError("No PTP master table")
        return {"interfaces": interfaces}
