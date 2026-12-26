"""Parse IPsec associations and details on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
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
Spi = Annotated[str, SchemaDoc("ESP security parameter index in hexadecimal.")]
LocalIdentity = Annotated[
    str, SchemaDoc("Local traffic selector in address/mask/protocol/port order.")
]
RemoteIdentity = Annotated[
    str, SchemaDoc("Remote traffic selector in address/mask/protocol/port order.")
]


class EspAssociation(TypedDict):
    """An ESP association keyed by hexadecimal SPI."""

    spi_decimal: NotRequired[int]
    transform: NotRequired[str]
    settings: NotRequired[str]
    conn_id: NotRequired[int]
    flow_id: NotRequired[str]
    sibling_flags: NotRequired[str]
    crypto_map: NotRequired[str]
    initiator: NotRequired[bool]
    remaining_key_lifetime: NotRequired[str]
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
    current_outbound_spi: NotRequired[str]
    pfs: NotRequired[str]
    dh_group: NotRequired[str]
    pqc_key_exchange: NotRequired[str]
    inbound_esp_sas: NotRequired[dict[Spi, EspAssociation]]
    outbound_esp_sas: NotRequired[dict[Spi, EspAssociation]]


SelectorTable = dict[LocalIdentity, dict[RemoteIdentity, Selector]]


class InterfaceEntry(TypedDict):
    """IPsec configuration and traffic selectors for one interface."""

    crypto_map: NotRequired[str]
    local_address: NotRequired[str]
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


def _esp_field(line: str, sa: EspAssociation) -> None:
    if match := _CONNECTION.fullmatch(line):
        sa["conn_id"] = int(match[1])
        sa["flow_id"] = match[2]
        sa["sibling_flags"] = match[3]
        sa["crypto_map"] = match[4]
        if match[5]:
            sa["initiator"] = match[5] == "True"
    elif match := re.fullmatch(r"transform: (.+) ,", line):
        sa["transform"] = match[1]
    elif match := re.fullmatch(r"in use settings =\{(.+)\}", line):
        sa["settings"] = match[1].rstrip(", ")
    elif match := re.fullmatch(r"sa timing: remaining key lifetime (.+)", line):
        sa["remaining_key_lifetime"] = match[1]
    elif line == "Kilobyte Volume Rekey has been disabled":
        sa["volume_rekey_disabled"] = True
    elif match := re.fullmatch(r"IV size: (\d+) bytes", line):
        sa["iv_size_bytes"] = int(match[1])
    elif match := re.fullmatch(r"Status: (.+)", line):
        sa["status"] = match[1]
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


def _pfs(line: str, selector: Selector) -> None:
    if match := re.fullmatch(
        r"PFS \(Y/N\): ([^,]+), DH group: ([^,]+)(?:, PQC Key Exchange: (\S+))?", line
    ):
        selector["pfs"] = match[1]
        group = match[2].strip()
        if group and group.lower() != "none":
            selector["dh_group"] = group
        if match[3]:
            selector["pqc_key_exchange"] = match[3]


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
