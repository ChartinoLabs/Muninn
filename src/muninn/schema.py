"""Descriptions for the types in a parser's ``TypedDict``.

``SchemaDoc`` describes a dictionary key, or a field whose name is ambiguous. The other
names are ready-made key types for identifiers that mean the same in every parser:

    interfaces: dict[InterfaceName, InterfaceEntry]

Declare the key type in the parser's own module when a more specific description helps,
such as which end of a link an interface is on.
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
VrfName = Annotated[str, SchemaDoc("VRF name.")]
VlanId = Annotated[str, SchemaDoc("VLAN ID.")]
AreaId = Annotated[str, SchemaDoc("OSPF area ID, as a number or dotted decimal.")]
AddressFamily = Annotated[
    str, SchemaDoc("Address family as printed, such as `IPv4 Unicast`.")
]
Prefix = Annotated[str, SchemaDoc("IPv4 or IPv6 prefix, such as `10.0.0.0/8`.")]
