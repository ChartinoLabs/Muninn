"""Parse IOS-XE show lldp custom-information."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SwitchNumber
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._switching import reported

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lldp_custom_information import (
        ShowLldpCustomInformationResultWithNulls,
    )


class ShowLldpCustomInformationResult(TypedDict, total=False):
    """Optional management settings and system names by switch ID."""

    management_vlan: int
    custom_network_hash: str
    management_ipv4: str
    management_ipv6: str
    system_names: dict[SwitchNumber, str]


_LABELS = {
    "Management VLAN": "management_vlan",
    "Custom network hash": "custom_network_hash",
    "Management IP": "management_ipv4",
    "Management IPv4": "management_ipv4",
    "Management IPv6": "management_ipv6",
}


@register(OS.CISCO_IOSXE, "show lldp custom-information")
class ShowLldpCustomInformationParser(
    BaseParser[
        ShowLldpCustomInformationResult, "ShowLldpCustomInformationResultWithNulls"
    ]
):
    """Parse show lldp custom-information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpCustomInformationResult:
        """Read only the custom information present in the output."""
        data: dict = {}
        for line in cli_lines(output):
            label, sep, value = line.partition(":")
            value = value.strip()
            if not sep:
                raise ValueError(f"Invalid LLDP custom information: {line}")
            if match := re.fullmatch(r"Switch-id\s+(\d+) system-name", label):
                if reported(value):
                    add(data.setdefault("system_names", {}), match[1], value, line)
            elif key := _LABELS.get(" ".join(label.split())):
                if reported(value):
                    if key == "management_vlan" and not value.isdecimal():
                        raise ValueError(f"Invalid management VLAN: {line}")
                    add(
                        data,
                        key,
                        int(value) if key == "management_vlan" else value,
                        line,
                    )
            else:
                raise ValueError(f"Unexpected LLDP custom information: {line}")
        if not data:
            raise ValueError("No LLDP custom information")
        return cast(ShowLldpCustomInformationResult, data)
