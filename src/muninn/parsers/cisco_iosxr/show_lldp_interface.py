"""Parse IOS-XR `show lldp interface`."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lldp_interface import (
        ShowLldpInterfaceResultWithNulls,
    )


class Interface(TypedDict, total=False):
    """LLDP transmission and reception."""

    tx: str
    rx: str
    tx_state: str
    rx_state: str


class ShowLldpInterfaceResult(TypedDict):
    """LLDP settings by interface."""

    interfaces: dict[InterfaceName, Interface]


def _is_interface(name: str) -> bool:
    return bool(
        INTERFACE_NAME_RE.fullmatch(name)
        or re.fullmatch(r"[A-Za-z-]+\d+(?:/[\w.]+)+", name)
    )


@register(
    OS.CISCO_IOSXR,
    r"show lldp interface(?: (?P<interface>[a-zA-Z-]+ ?\d\S*))?",
    doc_template="show lldp interface [<interface>]",
)
class ShowLldpInterfaceParser(
    BaseParser[ShowLldpInterfaceResult, "ShowLldpInterfaceResultWithNulls"]
):
    """Parse show lldp interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpInterfaceResult:
        """Extract lldp interface data."""
        interfaces: dict[str, Interface] = {}
        current: Interface | None = None
        for raw in output.splitlines():
            line = raw.strip()
            label, _, value = line.partition(":")
            if line.endswith(":") and _is_interface(line[:-1]):
                label = line[:-1]
                name = canonical_interface_name(label, os=OS.CISCO_IOSXR)
                current = interfaces.setdefault(name, {})
            elif line.endswith(":") and label not in {
                "Tx",
                "Rx",
                "Tx state",
                "Rx state",
            }:
                current = None
            elif current is not None and (value := value.strip()) not in {
                "",
                "-",
                "N/A",
                "None",
            }:
                if label == "Tx":
                    current["tx"] = value
                elif label == "Rx":
                    current["rx"] = value
                elif label == "Tx state":
                    current["tx_state"] = value
                elif label == "Rx state":
                    current["rx_state"] = value
        if not interfaces or not all(interfaces.values()):
            raise ValueError("Missing LLDP interface settings")
        return {"interfaces": interfaces}
