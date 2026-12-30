"""Parse IPsec associations and details on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines, is_reported
from muninn.patterns import INTERFACE_ARGUMENT, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_crypto_ipsec_sa_detail import (
        ShowCryptoIpsecSaDetailResultWithNulls,
    )

CounterName = Annotated[str, SchemaDoc("IPsec packet or error counter name.")]
Spi = Annotated[
    str,
    SchemaDoc("Hexadecimal SA SPI or decimal connection ID if SPI is unavailable."),
]
LocalIdentity = Annotated[
    str, SchemaDoc("Local traffic selector in address/mask/protocol/port order.")
]
RemoteIdentity = Annotated[
    str, SchemaDoc("Remote traffic selector in address/mask/protocol/port order.")
]


class EspAssociation(TypedDict):
    """An ESP or AH association keyed by SPI or connection ID."""

    spi_decimal: NotRequired[int]
    transform: NotRequired[str]
    settings: NotRequired[str]
    conn_id: NotRequired[int]
    flow_id: NotRequired[str]
    sibling_flags: NotRequired[str]
    crypto_map: NotRequired[str]
    initiator: NotRequired[bool]
    remaining_key_lifetime: NotRequired[str]
    remaining_key_lifetime_seconds: NotRequired[int]
    volume_rekey_disabled: NotRequired[bool]
    iv_size_bytes: NotRequired[int]
    replay_detection_support: NotRequired[str]
    replay_window_size: NotRequired[int]
    status: NotRequired[str]


class Selector(TypedDict):
    """Traffic selected by a local and remote identity."""

    protected_vrf: NotRequired[str]
    replay_window_size: NotRequired[int]
    peer: NotRequired[str]
    port: NotRequired[int]
    action: NotRequired[str]
    flags: NotRequired[str]
    counters: NotRequired[dict[CounterName, int]]
    local_crypto_endpt: NotRequired[str]
    remote_crypto_endpt: NotRequired[str]
    plaintext_mtu: NotRequired[int]
    path_mtu: NotRequired[int]
    ip_mtu: NotRequired[int]
    ip_mtu_idb: NotRequired[str]
    ipv6_mtu: NotRequired[int]
    ipv6_mtu_idb: NotRequired[str]
    current_outbound_spi: NotRequired[str]
    pfs: NotRequired[str]
    dh_group: NotRequired[str]
    pqc_key_exchange: NotRequired[str]
    inbound_ah_sas: NotRequired[dict[Spi, EspAssociation]]
    outbound_ah_sas: NotRequired[dict[Spi, EspAssociation]]
    inbound_esp_sas: NotRequired[dict[Spi, EspAssociation]]
    outbound_esp_sas: NotRequired[dict[Spi, EspAssociation]]


SelectorTable = dict[LocalIdentity, dict[RemoteIdentity, Selector]]


class InterfaceEntry(TypedDict):
    """IPsec configuration and traffic selectors for one interface."""

    crypto_map: NotRequired[str]
    local_address: NotRequired[str]
    ipsecv6_policy_name: NotRequired[str]
    selectors: NotRequired[SelectorTable]


class ShowCryptoIpsecSaDetailResult(TypedDict):
    """IPsec associations grouped by interface."""

    interfaces: dict[InterfaceName, InterfaceEntry]


_SYSLOG = re.compile(r"%[\w-]+-\d-[\w-]+:")
_PROMPT_OR_ECHO = re.compile(
    r"[^\s#>]+[#>](?:\s*sh(?:ow)?\s+.*)?"
    r"|sh(?:ow)?\s+crypto\s+ipsec\s+sa\s+detail\b.*",
    re.IGNORECASE,
)
_CONNECTION = re.compile(
    r"conn id: (\d+), flow_id: (\S+), sibling_flags (\S+), crypto map: ([^,]+)"
    r"(?:, initiator : (True|False))?"
)
_MAP = re.compile(r"Crypto map tag: (.+?), local addr (\S+)")
_WINDOW = re.compile(r"replay window size: (\d+)$")
_SECTION = re.compile(r"(inbound|outbound) (esp|ah|pcp) sas:")


_LOCAL = re.compile(r"local +ident \(addr/mask/prot/port\): (\S+)")
_REMOTE = re.compile(r"remote ident \(addr/mask/prot/port\): (\S+)")
_ERROR_KEYS = {"#send errors": "send_errors", "#recv errors": "recv_errors"}
_COUNTER = re.compile(r"(#+pkts [^,:]+?|#send errors|#recv errors):? (\d+)(?:, |$)")


_IPV6_CONNECTION = re.compile(
    rf"conn id: {NUMBER}, flow_id: (\S+), sibling_flags (\S+), crypto map: ([^,]+)"
    rf"(?:, initiator : (True|False|{PLACEHOLDER}))?"
)
_SPI = rf"spi: (?:(0x[\da-fA-F]+)\((\d+)\)|\[Not Available\]|{PLACEHOLDER})"
_IDENTITY = r"ident \(addr/mask/prot/port\): (\([^/\s]+/[^/\s]+/[^/\s]+/[^/\s]+\))"
_IPV6_COUNTER = re.compile(rf"(#+pkts [^,:]+?|#send errors|#recv errors):?\s+{NUMBER}")
_IPV6_MTU = re.compile(
    rf"plaintext mtu {NUMBER}, path mtu {NUMBER}, ipv6 mtu {NUMBER}, ipv6 mtu idb (\S+)"
)
_IPV6_REPORT = re.compile(
    r"ipv6 mtu |local addr [\da-fA-F]*:|ident \(addr/mask/prot/port\): \([^/\s]*:"
)


def _esp_field(line: str, sa: EspAssociation, *, ipv6: bool = False) -> None:
    if match := re.fullmatch(r"transform: (.+) ,", line):
        if not ipv6 or is_reported(match[1]):
            sa["transform"] = match[1]
    elif match := re.fullmatch(r"in use settings =\{(.+)\}", line):
        settings = match[1].rstrip(", ")
        if not ipv6 or is_reported(settings):
            sa["settings"] = settings
    elif line == "Kilobyte Volume Rekey has been disabled":
        sa["volume_rekey_disabled"] = True
    elif match := re.fullmatch(r"Status: (.+)", line):
        if not ipv6 or is_reported(match[1]):
            sa["status"] = match[1]
    elif ipv6:
        _ipv6_esp_field(line, sa)
    else:
        _ipv4_esp_field(line, sa)


def _ipv4_esp_field(line: str, sa: EspAssociation) -> None:
    if match := _CONNECTION.fullmatch(line):
        sa["conn_id"] = int(match[1])
        sa["flow_id"] = match[2]
        sa["sibling_flags"] = match[3]
        sa["crypto_map"] = match[4]
        if match[5]:
            sa["initiator"] = match[5] == "True"
    elif match := re.fullmatch(r"sa timing: remaining key lifetime (.+)", line):
        sa["remaining_key_lifetime"] = match[1]
    elif match := re.fullmatch(r"IV size: (\d+) bytes", line):
        sa["iv_size_bytes"] = int(match[1])
    else:
        _esp_replay(line, sa)


def _esp_replay(line: str, sa: EspAssociation) -> None:
    """The window size may follow the support flag or occupy its own line."""
    if match := re.match(r"replay detection support: (\S+)", line):
        sa["replay_detection_support"] = match[1]
    if window := _WINDOW.search(line):
        sa["replay_window_size"] = int(window[1])


def _selector_field(line: str, selector: Selector) -> None:
    if (match := re.fullmatch(r"protected vrf:\s*(.+)", line)) and match[1] != "(none)":
        selector["protected_vrf"] = match[1]
    elif match := re.fullmatch(r"current_peer (\S+) port (\d+)", line):
        selector["peer"] = match[1]
        selector["port"] = int(match[2])
    elif match := re.fullmatch(r"([^,]+), flags=\{(.*)\}", line):
        selector["action"] = match[1]
        flags = match[2].removesuffix(",")
        if flags:
            selector["flags"] = flags
    elif match := _WINDOW.fullmatch(line):
        selector["replay_window_size"] = int(match[1])
    elif counters := _COUNTER.findall(line):
        selector.setdefault("counters", {}).update(
            {_ERROR_KEYS.get(label, label): int(count) for label, count in counters}
        )
    elif match := re.fullmatch(
        r"local crypto endpt\.: (\S+), remote crypto endpt\.: (\S+)", line
    ):
        selector["local_crypto_endpt"] = match[1]
        selector["remote_crypto_endpt"] = match[2]
    elif match := re.fullmatch(
        r"plaintext mtu (\d+), path mtu (\d+), ip mtu (\d+), ip mtu idb (\S+)", line
    ):
        selector["plaintext_mtu"] = int(match[1])
        selector["path_mtu"] = int(match[2])
        selector["ip_mtu"] = int(match[3])
        selector["ip_mtu_idb"] = canonical_interface_name(match[4], os=OS.CISCO_IOS)
    elif match := re.fullmatch(r"current outbound spi: (\S+)", line):
        selector["current_outbound_spi"] = match[1]
    else:
        _pfs(line, selector)


def _pfs(line: str, selector: Selector, *, ipv6: bool = False) -> None:
    if match := re.fullmatch(
        r"PFS \(Y/N\): ([^,]+), DH group: ([^,]+)(?:, PQC Key Exchange: (\S+))?", line
    ):
        if not ipv6 or is_reported(match[1]):
            selector["pfs"] = match[1]
        group = match[2].strip()
        if group and group.lower() != "none" and (not ipv6 or is_reported(group)):
            selector["dh_group"] = group
        if match[3] and (not ipv6 or is_reported(match[3])):
            selector["pqc_key_exchange"] = match[3]
    elif ipv6:
        raise ValueError(f"Unexpected IPsec selector row: {line}")


def _parse_selector(lines: list[str], table: SelectorTable) -> None:
    """Collect recognized rows without relying on their line offsets."""
    selector: Selector = {}
    local = remote = direction = ""
    sa: EspAssociation | None = None
    for line in lines:
        if match := _LOCAL.fullmatch(line):
            local = match[1]
        elif match := _REMOTE.fullmatch(line):
            remote = match[1]
        elif match := _SECTION.fullmatch(line):
            direction = match[1] if match[2] == "esp" else ""
            sa = None
            continue
        elif direction and (
            match := re.fullmatch(r"spi: (0x[\da-fA-F]+)\((\d+)\)", line)
        ):
            sa = EspAssociation(spi_decimal=int(match[2]))
            if direction == "inbound":
                selector.setdefault("inbound_esp_sas", {})[match[1]] = sa
            else:
                selector.setdefault("outbound_esp_sas", {})[match[1]] = sa
        elif sa is not None:
            _esp_field(line, sa)
        else:
            _selector_field(line, selector)
    if local and remote:
        peers = table.setdefault(local, {})
        if remote in peers:
            msg = f"Duplicate IPsec selector {local} -> {remote}"
            raise ValueError(msg)
        peers[remote] = selector


def _parse_interface(lines: list[str], entry: InterfaceEntry) -> None:
    """Keep shared header values and parse each protected VRF block separately."""
    starts = []
    for i, line in enumerate(lines):
        if match := _MAP.fullmatch(line):
            if "crypto_map" in entry and (
                entry["crypto_map"] != match[1]
                or entry.get("local_address") != match[2]
            ):
                msg = "Conflicting IPsec crypto maps or local addresses"
                raise ValueError(msg)
            entry["crypto_map"] = match[1]
            entry["local_address"] = match[2]
        elif line.startswith("protected vrf:"):
            starts.append(i)

    table = entry.get("selectors", {})
    for start, end in zip(starts, [*starts[1:], len(lines)], strict=False):
        _parse_selector(lines[start:end], table)
    if table:
        entry["selectors"] = table


def _ipv6_connection(match: re.Match[str], sa: EspAssociation) -> None:
    if match[1]:
        sa["conn_id"] = int(match[1])
    if is_reported(match[2]):
        sa["flow_id"] = match[2]
    if is_reported(match[3]):
        sa["sibling_flags"] = match[3]
    if is_reported(match[4]):
        sa["crypto_map"] = match[4]
    if match[5] and is_reported(match[5]):
        sa["initiator"] = match[5] == "True"


def _ipv6_esp_field(line: str, sa: EspAssociation) -> None:
    if match := _IPV6_CONNECTION.fullmatch(line):
        _ipv6_connection(match, sa)
    elif match := re.fullmatch(
        rf"sa timing: remaining key lifetime \(sec\): {NUMBER}", line
    ):
        if match[1]:
            sa["remaining_key_lifetime_seconds"] = int(match[1])
    elif line == "sa timing: remaining key lifetime is not applicable":
        return
    elif match := re.fullmatch(rf"IV size: {NUMBER} bytes", line):
        if match[1]:
            sa["iv_size_bytes"] = int(match[1])
    elif match := re.fullmatch(r"replay detection support: (\S+)", line):
        if is_reported(match[1]):
            sa["replay_detection_support"] = match[1]
    else:
        raise ValueError(f"Unexpected IPsec association row: {line}")


def _ipv6_associations(
    lines: Lines, table: dict[str, EspAssociation], protocol: str
) -> None:
    """Wait for the connection ID before indexing an SA with a hidden SPI."""
    while spi := lines.take(_SPI):
        sa = EspAssociation()
        if spi[1]:
            sa["spi_decimal"] = int(spi[2])
        while lines.rows and not lines.next_line.startswith(
            ("spi:", "inbound ", "outbound ", "protected vrf:", "local ")
        ):
            line = lines.rows.popleft()
            fields = EspAssociation()
            _esp_field(line, fields, ipv6=True)
            if fields.keys() & sa.keys():
                raise ValueError(f"Duplicate IPsec field: {line}")
            sa.update(fields)
        if not spi[1] and "conn_id" not in sa:
            raise ValueError(f"Missing connection ID for {spi[0]}")
        key = spi[1] or str(sa.pop("conn_id"))
        if key in table:
            raise ValueError(f"Duplicate {protocol} association {key}: {spi[0]}")
        table[key] = sa


def _counters(line: str, selector: Selector) -> None:
    for part in line.split(","):
        match = _IPV6_COUNTER.fullmatch(part.strip())
        if not match:
            raise ValueError(f"Invalid IPsec counter: {line}")
        key = _ERROR_KEYS.get(match[1], match[1])
        if key in selector.get("counters", {}):
            raise ValueError(f"Duplicate IPsec counter: {line}")
        if match[2]:
            selector.setdefault("counters", {})[key] = int(match[2])


def _ipv6_mtu(match: re.Match[str], selector: Selector) -> None:
    if match[1]:
        selector["plaintext_mtu"] = int(match[1])
    if match[2]:
        selector["path_mtu"] = int(match[2])
    if match[3]:
        selector["ipv6_mtu"] = int(match[3])
    if is_reported(match[4]):
        selector["ipv6_mtu_idb"] = canonical_interface_name(match[4], os=OS.CISCO_IOSXE)


def _ipv6_selector_field(line: str, selector: Selector) -> None:
    if match := re.fullmatch(rf"current_peer (\S+) port {NUMBER}", line):
        if is_reported(match[1]):
            selector["peer"] = match[1]
        if match[2]:
            selector["port"] = int(match[2])
    elif match := _IPV6_MTU.fullmatch(line):
        _ipv6_mtu(match, selector)
    elif match := re.fullmatch(r"local crypto endpt\.: (\S+),", line):
        if is_reported(match[1]):
            selector["local_crypto_endpt"] = match[1]
    elif match := re.fullmatch(r"remote crypto endpt\.: (\S+)", line):
        if is_reported(match[1]):
            selector["remote_crypto_endpt"] = match[1]
    else:
        _ipv6_crypto_parameters(line, selector)


def _ipv6_crypto_parameters(line: str, selector: Selector) -> None:
    if match := re.fullmatch(r"([^,]+), flags=\{(.*)\}", line):
        if is_reported(match[1]):
            selector["action"] = match[1]
        flags = match[2].removesuffix(",")
        if is_reported(flags):
            selector["flags"] = flags
    elif match := re.fullmatch(r"current outbound spi: (\S+|\[Not Available\])", line):
        if match[1] != "[Not Available]" and is_reported(match[1]):
            selector["current_outbound_spi"] = match[1]
    else:
        _pfs(line, selector, ipv6=True)


def _association_section(
    lines: Lines, selector: Selector, section: re.Match[str]
) -> None:
    if section[2] == "pcp" or not lines.next_line.startswith("spi:"):
        return
    if section[2] == "ah":
        key = "inbound_ah_sas" if section[1] == "inbound" else "outbound_ah_sas"
    else:
        key = "inbound_esp_sas" if section[1] == "inbound" else "outbound_esp_sas"
    _ipv6_associations(lines, selector.setdefault(key, {}), section[2].upper())


def _parse_ipv6_selector(lines: Lines, table: SelectorTable) -> None:
    """Consume the selector and its association sections up to the next VRF."""
    vrf = lines.value(r"protected vrf:\s*(.+)")
    local = lines.expect("local +" + _IDENTITY)[1]
    remote = lines.expect("remote " + _IDENTITY)[1]
    peers = table.setdefault(local, {})
    if remote in peers:
        raise ValueError(f"Duplicate IPsec selector {local} -> {remote}")
    selector = Selector()
    if vrf and vrf != "(none)":
        selector["protected_vrf"] = vrf
    while lines.rows and not re.match(r"protected vrf:|local +ident ", lines.next_line):
        if section := lines.take(_SECTION.pattern):
            _association_section(lines, selector, section)
        elif lines.next_line.startswith("#"):
            _counters(lines.rows.popleft(), selector)
        else:
            line = lines.rows.popleft()
            fields = Selector()
            _ipv6_selector_field(line, fields)
            if fields.keys() & selector.keys():
                raise ValueError(f"Duplicate IPsec selector field: {line}")
            selector.update(fields)
    peers[remote] = selector


def _parse_ipv6_interface(lines: Lines, entry: InterfaceEntry) -> None:
    if match := lines.take(_MAP.pattern):
        if is_reported(match[1]):
            if entry.get("crypto_map", match[1]) != match[1]:
                raise ValueError(f"Conflicting IPsec crypto map: {match[0]}")
            entry["crypto_map"] = match[1]
        if is_reported(match[2]):
            if entry.get("local_address", match[2]) != match[2]:
                raise ValueError(f"Conflicting IPsec local address: {match[0]}")
            entry["local_address"] = match[2]
    if policy := lines.value(r"IPsecv6 policy name: (\S+)"):
        if entry.get("ipsecv6_policy_name", policy) != policy:
            raise ValueError(f"Conflicting IPsecv6 policy name: {policy}")
        entry["ipsecv6_policy_name"] = policy
    while lines.rows:
        _parse_ipv6_selector(lines, entry.setdefault("selectors", {}))


@register(OS.CISCO_IOSXE, "show crypto ipsec sa ipv6 detailed")
@register(
    OS.CISCO_IOSXE,
    rf"show crypto ipsec sa peer (?P<peer>{IPV4_ADDRESS}) detail",
    doc_template="show crypto ipsec sa peer <peer> detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"show crypto ipsec sa interface (?P<interface>{INTERFACE_ARGUMENT})",
)
@register(OS.CISCO_IOSXE, rf"show crypto ipsec sa peer (?P<peer>{IPV4_ADDRESS})")
@register(OS.CISCO_IOSXE, "show crypto ipsec sa")
@register(OS.CISCO_IOSXE, "show crypto ipsec sa detail")
@register(OS.CISCO_IOS, "show crypto ipsec sa detail")
class ShowCryptoIpsecSaDetailParser(
    BaseParser[ShowCryptoIpsecSaDetailResult, "ShowCryptoIpsecSaDetailResultWithNulls"]
):
    """Parser for 'show crypto ipsec sa detail' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIpsecSaDetailResult:
        """Parse IPsec associations grouped by traffic selector."""
        interfaces: dict[str, InterfaceEntry] = {}
        for block in re.split(r"(?im)^interface:[ \t]+", output)[1:]:
            name, _, body = block.partition("\n")
            # The released layouts tolerate unrecognized rows and partial blocks.
            if _IPV6_REPORT.search(body):
                if not name.strip():
                    raise ValueError("Missing IPsec interface name after interface:")
                iface = canonical_interface_name(name.strip(), os=OS.CISCO_IOSXE)
                rows = Lines(body)
                if rows.rows and re.fullmatch(r"\S+[#>]", rows.rows[-1]):
                    rows.rows.pop()
                _parse_ipv6_interface(rows, interfaces.setdefault(iface, {}))
                continue
            if not name.strip():
                continue
            iface = canonical_interface_name(name.strip(), os=OS.CISCO_IOS)
            lines = [
                line
                for line in map(str.strip, body.splitlines())
                if line
                and not _SYSLOG.search(line)
                and not _PROMPT_OR_ECHO.fullmatch(line)
            ]
            _parse_interface(lines, interfaces.setdefault(iface, {}))
        if not interfaces:
            msg = "No IPsec SA interface sections parsed"
            raise ValueError(msg)
        return ShowCryptoIpsecSaDetailResult(interfaces=interfaces)
