"""Parse Huawei VRP 'display ip vpn-instance' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated, unwrap_names
from muninn.parsers.huawei_vrp._vrp_fields import count, insert, lines
from muninn.registry import register
from muninn.schema import AddressFamily, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_ip_vpn_instance import (
        DisplayIpVpnInstanceResultWithNulls,
    )


class Family(TypedDict):
    """Route distinguisher for this family."""

    rd: NotRequired[str]


class DisplayIpVpnInstanceResult(TypedDict):
    """VPN instances by name and address family, with reported counts."""

    vpn_instances: dict[VrfName, dict[AddressFamily, Family]]
    total: NotRequired[int]
    total_ipv4: NotRequired[int]
    total_ipv6: NotRequired[int]


@register(OS.HUAWEI_VRP, "display ip vpn-instance")
class DisplayIpVpnInstanceParser(
    BaseParser[DisplayIpVpnInstanceResult, "DisplayIpVpnInstanceResultWithNulls"]
):
    """Parse 'display ip vpn-instance'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VRF, ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> DisplayIpVpnInstanceResult:
        """Parse the output of 'display ip vpn-instance'."""
        rows = lines(output, aligned=True)
        result = DisplayIpVpnInstanceResult(vpn_instances={})
        while rows and (
            match := re.fullmatch(
                r"Total (?:(IPv[46]) )?VPN-Instances configured\s*:\s*(\S+)",
                rows[0].strip(),
            )
        ):
            key = "total_" + match[1].lower() if match[1] else "total"
            if (value := count(match[2], rows.pop(0))) is not None:
                insert(cast(dict, result), key, value, match[0])
        if (
            not rows
            or " ".join(rows[0].split()) != "VPN-Instance Name RD Address-family"
        ):
            raise ValueError(f"Invalid VPN heading: {rows[:1]}")
        for row in unwrap_names(rows[1:]):
            parts = row.split()
            if len(parts) == 2 and row.rfind(parts[1]) >= rows[0].index(
                "Address-family"
            ):
                parts.insert(1, "")
            if len(parts) != 3:
                raise ValueError(f"Invalid VPN row: {row}")
            name, rd, family = parts
            entry = Family()
            if populated(rd) and ":" not in rd:
                raise ValueError(f"Invalid route distinguisher: {row}")
            if populated(rd):
                entry["rd"] = rd
            insert(result["vpn_instances"].setdefault(name, {}), family, entry, row)
        return result
