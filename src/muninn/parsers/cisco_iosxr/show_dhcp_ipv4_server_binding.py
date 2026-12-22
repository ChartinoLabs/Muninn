"""Parse IOS-XR show dhcp ipv4 server binding."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS_RE, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_dhcp_ipv4_server_binding import BindingsWithNulls

ClientMac = Annotated[str, SchemaDoc("Client's MAC address.")]
ClientAddress = Annotated[str, SchemaDoc("IPv4 address assigned to the DHCP client.")]


class Binding(TypedDict):
    """Lease for a client MAC address."""

    state: str
    lease_remaining: int | str
    interface: str
    sublabel: NotRequired[str]


class Bindings(TypedDict):
    """Bindings by VRF, MAC address and leased IP."""

    vrfs: dict[VrfName, dict[ClientMac, dict[ClientAddress, Binding]]]


_HEADER = "MAC Address IP Address State Remaining Interface VRF Sublabel".split()


@register(
    OS.CISCO_IOSXR,
    r"show dhcp ipv4 server binding(?: interface (?P<interface>\S+))?",
    doc_template="show dhcp ipv4 server binding [interface <interface>]",
)
class ShowDhcpIpv4ServerBindingParser(BaseParser[Bindings, "BindingsWithNulls"]):
    """Parse show dhcp ipv4 server binding."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> Bindings:
        """Read IOS-XR dhcp ipv4 server binding output."""
        vrfs: dict[str, dict[str, dict[str, Binding]]] = {}
        header = False
        for line in output.splitlines():
            if line.split() == _HEADER:
                header = True
            elif MAC_ADDRESS_RE.match(line.strip()):
                mac, ip, state, lease, interface, vrf, label = line.split()
                leases = vrfs.setdefault(vrf, {}).setdefault(mac, {})
                if (
                    ip in leases
                    or not MAC_ADDRESS_RE.fullmatch(mac)
                    or not IPV4_ADDRESS_RE.fullmatch(ip)
                ):
                    raise ValueError(f"Invalid or duplicate lease: {line}")
                leases[ip] = Binding(
                    state=state,
                    lease_remaining=int(lease) if lease.isdigit() else lease,
                    interface=canonical_interface_name(interface, os=OS.CISCO_IOSXR),
                )
                if label.lower() not in {"none", "n/a", "-"}:
                    leases[ip]["sublabel"] = label
        if not header and not vrfs:
            raise ValueError("No DHCP bindings")
        return {"vrfs": vrfs}
