"""Parse OneAccess OneOS 'show vrrp interface' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    blocks,
    fields,
    insert,
    lines,
    port,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_vrrp_interface import (
        ShowVrrpInterfaceResultWithNulls,
    )

GroupId = Annotated[str, SchemaDoc("VRRP group number.")]


class Group(TypedDict):
    """VRRP election and address information."""

    state: NotRequired[str]
    version: NotRequired[int]
    virtual_ip: NotRequired[str]
    netmask: NotRequired[str]
    address_flag: NotRequired[int]
    virtual_mac: NotRequired[str]
    advertisement_interval_seconds: NotRequired[int]
    preemption: NotRequired[str]
    min_delay_seconds: NotRequired[int]
    priority: NotRequired[int]
    master_router: NotRequired[str]
    master_location: NotRequired[str]
    master_priority: NotRequired[int]


class ShowVrrpInterfaceResult(TypedDict):
    """VRRP groups by interface."""

    interfaces: dict[InterfaceName, dict[GroupId, Group]]


_GROUP = {
    r"State is (.+)": ("state",),
    r"Version (\S+)": ("version",),
    r"Virtual IP address (\S+), Netmask (\S+) \((\S+)\)": (
        "virtual_ip",
        "netmask",
        "address_flag",
    ),
    r"Virtual MAC address is (\S+)": ("virtual_mac",),
    r"Advertisement interval is (\S+) sec": ("advertisement_interval_seconds",),
    r"Preemption is (\S+), min delay is (\S+) sec": ("preemption", "min_delay_seconds"),
    r"Priority (\S+)": ("priority",),
    r"Master router is (\S+) \((.+)\), priority is (\S+)": (
        "master_router",
        "master_location",
        "master_priority",
    ),
}
_NUMBERS = dict.fromkeys(
    (
        "version",
        "address_flag",
        "advertisement_interval_seconds",
        "min_delay_seconds",
        "priority",
        "master_priority",
    ),
    int,
)


@register(OS.ONEACCESS_ONEOS, "show vrrp interface")
class ShowVrrpInterfaceParser(
    BaseParser[ShowVrrpInterfaceResult, "ShowVrrpInterfaceResultWithNulls"]
):
    """Parse 'show vrrp interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP})

    @classmethod
    def parse(cls, output: str) -> ShowVrrpInterfaceResult:
        """Read VRRP groups by interface."""
        result = ShowVrrpInterfaceResult(interfaces={})
        for head, rows in blocks(lines(output, cls.command), r"(.+) - Group (\d+)"):
            group = fields(rows, _GROUP, _NUMBERS)
            if not group:
                raise ValueError(f"Missing VRRP details: {head[0]}")
            insert(
                result["interfaces"].setdefault(port(head[1]), {}),
                head[2],
                cast(Group, group),
                head[0],
            )
        return result
