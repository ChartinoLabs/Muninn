"""Descriptions for the types in a parser's ``TypedDict``.

``SchemaDoc`` describes a dictionary key, or a field whose name is ambiguous. The other
names are ready-made key types for identifiers that mean the same in every parser:

    interfaces: dict[InterfaceName, InterfaceEntry]

Declare the key type in the parser's own module when none of them fits.
"""

from dataclasses import dataclass
from typing import Annotated, Any


@dataclass(frozen=True)
class SchemaDoc:
    """Description attached to a type with ``typing.Annotated``.

    It has no effect on parsing. The generated types, their JSON schema and the parser
    library show it.
    """

    text: str

    def __get_pydantic_json_schema__(self, core_schema: Any, handler: Any) -> Any:  # noqa: ANN401
        """Add the text to the JSON schema Pydantic makes for the type."""
        return {**handler(core_schema), "description": self.text}


InterfaceName = Annotated[str, SchemaDoc("Interface name.")]
LocalInterface = Annotated[str, SchemaDoc("Local interface the neighbor is seen on.")]
DeviceId = Annotated[str, SchemaDoc("Neighbor's device ID, usually its hostname.")]
PortId = Annotated[str, SchemaDoc("Neighbor's port the link connects to.")]
NeighborAddress = Annotated[str, SchemaDoc("Neighbor's IP address.")]
VrfName = Annotated[str, SchemaDoc("VRF name.")]
VrfNameOrDefault = Annotated[
    str, SchemaDoc("VRF name or `default` when no VRF name is shown.")
]
VlanId = Annotated[str, SchemaDoc("VLAN ID.")]
AreaId = Annotated[str, SchemaDoc("OSPF area ID, as a number or dotted decimal.")]
OspfProcessId = Annotated[str, SchemaDoc("OSPF process name or number.")]
NeighborRouterId = Annotated[str, SchemaDoc("Neighbor's OSPF router ID.")]
AdvertisingRouter = Annotated[str, SchemaDoc("Advertising router's OSPF router ID.")]
LinkStateId = Annotated[str, SchemaDoc("OSPF link state ID.")]
IsisInstance = Annotated[str, SchemaDoc("IS-IS instance name or number.")]
LdpPeerId = Annotated[
    str, SchemaDoc("Peer LDP router ID and label space ID separated by a colon.")
]
Evi = Annotated[str, SchemaDoc("EVPN instance number.")]
AddressFamily = Annotated[str, SchemaDoc("Address family, such as `IPv4 Unicast`.")]
Prefix = Annotated[str, SchemaDoc("IPv4 or IPv6 prefix, such as `10.0.0.0/8`.")]
SourceAddress = Annotated[str, SchemaDoc("Source IP address.")]
GroupAddress = Annotated[str, SchemaDoc("Multicast group address.")]
SequenceNumber = Annotated[str, SchemaDoc("Entry sequence number.")]
SwitchNumber = Annotated[str, SchemaDoc("Switch number.")]
ModuleNumber = Annotated[str, SchemaDoc("Module number.")]
NodeLocation = Annotated[str, SchemaDoc("Node location.")]
SensorName = Annotated[str, SchemaDoc("Sensor name.")]
TrustpointName = Annotated[str, SchemaDoc("Trustpoint name.")]
