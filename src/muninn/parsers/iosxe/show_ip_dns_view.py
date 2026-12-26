"""Parse IOS-XE show ip dns view output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines
from ._security import IP_ADDRESS, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dns_view import ShowIpDnsViewResultWithNulls


ViewName = Annotated[str, SchemaDoc("DNS view name.")]


class NameServer(TypedDict):
    """An address in resolver preference order and its optional VRF."""

    address: str
    vrf: NotRequired[str]


class Resolver(TypedDict, total=False):
    """Lookup settings and ordered server addresses."""

    domain_lookup: str
    default_domain_name: str
    domain_search_list: list[str]
    name_servers: list[NameServer]


class Server(TypedDict, total=False):
    """DNS query forwarding settings."""

    forwarding_of_queries: str
    forwarder_addresses: list[str]


class View(TypedDict):
    """Resolver and server parameters of a DNS view."""

    resolver: NotRequired[Resolver]
    server: NotRequired[Server]


class ShowIpDnsViewResult(TypedDict):
    """Global views and views scoped to a VRF."""

    views: NotRequired[dict[ViewName, View]]
    vrfs: NotRequired[dict[VrfName, dict[ViewName, View]]]


def _resolver(lines: Lines) -> Resolver:
    result = Resolver()
    if lookup := lines.value(r"Domain lookup is (.+)"):
        result["domain_lookup"] = lookup
    if domain := lines.value(r"Default domain name:\s*(.*)"):
        result["default_domain_name"] = domain
    if lines.take("Domain search list:"):
        result["domain_search_list"] = []
    if lines.take("Domain name-servers:"):
        result["name_servers"] = []
        while match := lines.take(rf"({IP_ADDRESS})(?: \(vrf (\S+)\))?"):
            server = NameServer(address=match[1])
            if match[2]:
                server["vrf"] = match[2]
            result["name_servers"].append(server)
    return result


def _view(rows: list[str]) -> View:
    lines = Lines("\n".join(rows))
    view = View()
    if lines.take("DNS Resolver settings:"):
        view["resolver"] = _resolver(lines)
    if lines.take("DNS Server settings:"):
        server = Server()
        if forwarding := lines.value(r"Forwarding of queries is (.+)"):
            server["forwarding_of_queries"] = forwarding
        if lines.take("Forwarder addresses:"):
            server["forwarder_addresses"] = []
            while address := lines.take(IP_ADDRESS):
                server["forwarder_addresses"].append(address[0])
        view["server"] = server
    lines.finish()
    if not view:
        raise ValueError("Missing DNS view parameters")
    return view


@register(OS.CISCO_IOSXE, "show ip dns view")
class ShowIpDnsViewParser(
    BaseParser[ShowIpDnsViewResult, "ShowIpDnsViewResultWithNulls"]
):
    """Read global and VRF-specific DNS views."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.CONNECTIVITY, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpDnsViewResult:
        """Parse show ip dns view output."""
        result = ShowIpDnsViewResult()
        for header, rows in blocks(
            cli_lines(output), r"DNS View (\S+)(?: vrf (\S+))? parameters:"
        ):
            if header[2]:
                views = result.setdefault("vrfs", {}).setdefault(header[2], {})
            else:
                views = result.setdefault("views", {})
            add(views, header[1], _view(rows), header[0])
        if not result:
            raise ValueError("Missing DNS views")
        return result
