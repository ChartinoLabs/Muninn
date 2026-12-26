"""Parse Cisco ASA ``show failover interface``."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._fields import is_placeholder
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_failover_interface import (
        ShowFailoverInterfaceResultWithNulls,
    )


class FailoverInterface(TypedDict):
    """Interface and failover addresses."""

    interface: str
    system_ip_address: NotRequired[str]
    my_ip_address: NotRequired[str]
    other_ip_address: NotRequired[str]


class ShowFailoverInterfaceResult(TypedDict):
    """Failover links by logical name."""

    interfaces: dict[InterfaceName, FailoverInterface]


@register(OS.CISCO_ASA, "show failover interface")
class ShowFailoverInterfaceParser(
    BaseParser[ShowFailoverInterfaceResult, "ShowFailoverInterfaceResultWithNulls"]
):
    """Parser for Cisco ASA ``show failover interface``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.REDUNDANCY})

    @classmethod
    def parse(cls, output: str) -> ShowFailoverInterfaceResult:
        """Parse ``show failover interface`` CLI output."""
        interfaces: dict[str, FailoverInterface] = {}
        entry = None
        for line in cli_lines(output):
            if m := re.fullmatch(r"interface (\S+) (\S+)", line):
                if m[1] in interfaces:
                    raise ValueError(f"Repeated link: {line}")
                entry = interfaces[m[1]] = FailoverInterface(
                    interface=canonical_interface_name(m[2], os=cls.os)
                )
            elif entry and (
                m := re.fullmatch(r"(System|My|Other) IP Address\s*:\s*(\S+)", line)
            ):
                key = m[1].lower() + "_ip_address"
                if key in entry:
                    raise ValueError(f"Repeated address: {line}")
                if not is_placeholder(m[2]):
                    cast(dict, entry)[key] = m[2]
            else:
                raise ValueError(f"Invalid failover interface row: {line}")
        if not interfaces:
            raise ValueError("No failover interfaces")
        return {"interfaces": interfaces}
