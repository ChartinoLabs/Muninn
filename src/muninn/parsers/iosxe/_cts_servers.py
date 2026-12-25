"""Read server records shared by IOS-XE TrustSec commands."""

import re
from typing import Annotated, NotRequired, TypedDict

from muninn.parsers.iosxe._security import (
    IP_ADDRESS,
    NUMBER,
    PLACEHOLDER,
    Lines,
    has_value,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.schema import AddressFamily, SchemaDoc

ServerName = Annotated[str, SchemaDoc("CTS server name.")]
ServerAddress = Annotated[str, SchemaDoc("Server IP address.")]
ServerPort = Annotated[str, SchemaDoc("RADIUS server port.")]
ListName = Annotated[str, SchemaDoc("Installed CTS server list name.")]


class Address(TypedDict):
    """A server address may have no reachability annotation."""

    reachability: NotRequired[str]


class HttpEndpoint(TypedDict):
    """Address and trust settings shared by HTTP and policy servers."""

    families: NotRequired[dict[AddressFamily, dict[ServerAddress, Address]]]
    domain_name: NotRequired[str]
    domain_reachability: NotRequired[str]
    trustpoint: NotRequired[str]
    port: NotRequired[int]
    trustpoint_chain: NotRequired[str]


def read_endpoint(lines: Lines, entry: HttpEndpoint) -> None:
    """Keep the original case of each family and reachability value."""
    while row := lines.take(
        rf"(?i)(IPv[46]) address\s*:\s*(?:({IP_ADDRESS})(?: \((.+)\))?|{PLACEHOLDER})"
    ):
        if not row[2]:
            continue  # A placeholder reports no endpoint.
        addresses = entry.setdefault("families", {}).setdefault(row[1], {})
        if row[2] in addresses:
            raise ValueError(f"Duplicate server address: {row[0]}")
        address = Address()
        if row[3] and has_value(row[3]):
            address["reachability"] = row[3]
        addresses[row[2]] = address
    if domain := lines.take(r"(?i)domain-name\s*:\s*(\S+)(?: \((.+)\))?"):
        if has_value(domain[1]):
            entry["domain_name"] = domain[1]
        if domain[2] and has_value(domain[2]):
            entry["domain_reachability"] = domain[2]
    if trustpoint := lines.value(r"(?i)trustpoint\s*:\s*(.+)"):
        entry["trustpoint"] = trustpoint
    if (port := lines.number(r"(?i)port-num\s*:\s*(.+)")) is not None:
        entry["port"] = port


class RadiusServer(TypedDict):
    """Authority and liveness settings for one RADIUS endpoint."""

    a_id: NotRequired[str]
    marked: NotRequired[Annotated[bool, SchemaDoc("An asterisk precedes Server.")]]
    status: NotRequired[str]
    auto_test: NotRequired[str]
    keywrap_enable: NotRequired[str]
    idle_time_minutes: NotRequired[int]
    deadtime_seconds: NotRequired[int]


class ServerList(TypedDict):
    """Reported list size and members by address and port."""

    server_count: NotRequired[int]
    servers: dict[ServerAddress, dict[ServerPort, RadiusServer]]


def _settings(lines: Lines, server: RadiusServer) -> None:
    if status := lines.value("Status = (.+)"):
        server["status"] = status
    if not lines.next_line.startswith("auto-test"):
        return
    text = lines.comma_list(lines.expect(".+")[0])
    settings = re.fullmatch(
        r"auto-test = ([^,]+), (?:keywrap-enable = ([^,]+), )?"
        rf"idle-time = {NUMBER} mins, deadtime = {NUMBER} secs",
        text,
    )
    if not settings:
        raise ValueError(f"Invalid server settings: {text}")
    if has_value(settings[1]):
        server["auto_test"] = settings[1]
    if settings[2] and has_value(settings[2]):
        server["keywrap_enable"] = settings[2]
    if settings[3]:
        server["idle_time_minutes"] = int(settings[3])
    if settings[4]:
        server["deadtime_seconds"] = int(settings[4])


def read_servers(lines: Lines, count: str | None) -> ServerList:
    """Read one list without inferring its size from the visible members."""
    result = ServerList(servers={})
    if count:
        result["server_count"] = int(count)
    while row := lines.take(rf"(\*)?Server: ({IPV4_ADDRESS}), port (\d+), A-ID (\S+)"):
        ports = result["servers"].setdefault(row[2], {})
        if row[3] in ports:
            raise ValueError(f"Duplicate RADIUS server: {row[0]}")
        server = RadiusServer()
        if has_value(row[4]):
            server["a_id"] = row[4]
        if row[1]:
            server["marked"] = True
        _settings(lines, server)
        ports[row[3]] = server
    return result


def installed_lists(lines: Lines) -> dict[ListName, ServerList]:
    """Read consecutive installed lists by name."""
    lists: dict[str, ServerList] = {}
    while header := lines.take(rf"Installed list: (\S+), {NUMBER} server\(s\):"):
        if header[1] in lists:
            raise ValueError(f"Duplicate server list: {header[0]}")
        lists[header[1]] = read_servers(lines, header[2])
    return lists
