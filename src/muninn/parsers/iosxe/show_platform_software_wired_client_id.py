"""Parse IOS-XE 'show platform software wired-client' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import read_fields
from ._security import Lines
from .show_platform_software_wired_client import ClientId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_wired_client_id import (
        ShowPlatformSoftwareWiredClientIdResultWithNulls,
    )


class ClientDetail(TypedDict, total=False):
    """Interface, authentication, and policy for a wired client."""

    mac_address: str
    physical_interface_dpidx: str
    authentication_state: str
    vlan_id: int
    open_access: str
    client_forward: str
    dynamic_policy_template: str


class ShowPlatformSoftwareWiredClientIdResult(TypedDict):
    """Wired client detail keyed by ID."""

    clients: dict[ClientId, ClientDetail]


_LABELS = {
    "MAC address": "mac_address",
    "Physical interface dpidx": "physical_interface_dpidx",
    "Authentication state": "authentication_state",
    "VLAN ID": "vlan_id",
    "Open Access": "open_access",
    "Client Forward": "client_forward",
    "Dynamic policy template": "dynamic_policy_template",
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software wired-client (?P<switch>[^\s|]+) "
    r"(?P<state>[^\s|]+) r0 id (?P<iif_id>[^\s|]+)",
    doc_template="show platform software wired-client <switch> <state> r0 id <iif-id>",
)
class ShowPlatformSoftwareWiredClientIdParser(
    BaseParser[
        ShowPlatformSoftwareWiredClientIdResult,
        "ShowPlatformSoftwareWiredClientIdResultWithNulls",
    ]
):
    """Parse 'show platform software wired-client' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareWiredClientIdResult:
        """Keep the printed ID and omit empty policy fields."""
        lines = Lines(output, r"show platform software wired-client .+ r0 id \S+")
        client = lines.expect(r"ID\s*:\s*(0x[\da-fA-F]+)")[1]
        fields = read_fields(
            list(lines.rows), _LABELS, {"vlan_id"}, strict=True, unique_labels=True
        )
        return {"clients": {client: cast(ClientDetail, fields)}}
