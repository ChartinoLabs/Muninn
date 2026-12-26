"""Parse IOS-XE show ip nat bpa output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_nat_bpa import ShowIpNatBpaResultWithNulls


class PairedAddressPooling(TypedDict):
    """PAP limit."""

    local_addresses_per_global_address: NotRequired[int]


class BulkPortAllocation(TypedDict, total=False):
    """Port set allocation parameters."""

    port_set_size: int
    port_step_size: int
    single_set: bool


class ShowIpNatBpaResult(TypedDict):
    """PAP and BPA settings."""

    paired_address_pooling: PairedAddressPooling
    bulk_port_allocation: BulkPortAllocation


@register(OS.CISCO_IOSXE, "show ip nat bpa")
class ShowIpNatBpaParser(BaseParser[ShowIpNatBpaResult, "ShowIpNatBpaResultWithNulls"]):
    """Read paired address pooling and bulk port allocation settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowIpNatBpaResult:
        """Parse show ip nat bpa output."""
        lines = Lines("\n".join(cli_lines(output)))
        lines.expect(r"Paired Address Pooling \(PAP\)")
        limit = lines.expect(rf"Limit:\s+{NUMBER} local addresses per global address")
        lines.expect(r"Bulk Port Allocation \(BPA\)")
        size = lines.expect(
            rf"Port set size:\s+{NUMBER} ports in each port set allocation"
        )
        step = lines.number(r"Port step size:\s+(.+)")
        single = lines.value(rf"Single set:\s+(True|False|{PLACEHOLDER})")
        lines.finish()
        pap = PairedAddressPooling()
        bpa = BulkPortAllocation()
        if limit[1]:
            pap["local_addresses_per_global_address"] = int(limit[1])
        if size[1]:
            bpa["port_set_size"] = int(size[1])
        if step is not None:
            bpa["port_step_size"] = step
        if single:
            bpa["single_set"] = single == "True"
        return ShowIpNatBpaResult(paired_address_pooling=pap, bulk_port_allocation=bpa)
