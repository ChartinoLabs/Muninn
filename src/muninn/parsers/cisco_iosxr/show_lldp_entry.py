"""Parse IOS-XR `show lldp entry *`."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_lldp_neighbors_detail import (
    read_neighbors,
)
from muninn.registry import register
from muninn.schema import LocalInterface, PortId, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lldp_entry import ShowLldpEntryResultWithNulls

ChassisId = Annotated[str, SchemaDoc("Neighbor's chassis ID.")]


class Advertisement(TypedDict, total=False):
    """Properties of a remote LLDP port."""

    parent_interface: str
    port_description: str
    system_name: str
    system_description: str
    time_remaining_seconds: int
    hold_time_seconds: int
    age_seconds: int
    system_capabilities: str
    enabled_capabilities: str
    management_addresses: list[str]
    peer_mac_address: str


class ShowLldpEntryResult(TypedDict):
    """Advertisements by local interface, chassis and remote port."""

    neighbors: dict[LocalInterface, dict[ChassisId, dict[PortId, Advertisement]]]
    total_entries: NotRequired[int]


@register(OS.CISCO_IOSXR, "show lldp entry *")
class ShowLldpEntryParser(
    BaseParser[ShowLldpEntryResult, "ShowLldpEntryResultWithNulls"]
):
    """Read all LLDP entries on each interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpEntryResult:
        """Group remote ports without changing the neighbor detail schema."""
        entries, total = read_neighbors(output)
        result = ShowLldpEntryResult(neighbors={})
        if total is not None:
            result["total_entries"] = total
        for local, entry in entries:
            ports = (
                result["neighbors"]
                .setdefault(local, {})
                .setdefault(entry["chassis_id"], {})
            )
            properties = {
                key + "_seconds"
                if key in {"time_remaining", "hold_time", "age"}
                else key: value
                for key, value in entry.items()
                if key not in {"chassis_id", "port_id"} and value != "N/A"
            }
            ports[entry["port_id"]] = cast(Advertisement, properties)
        return result
