"""Parse crypto sessions and session details on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_crypto_session_detail import (
        ShowCryptoSessionDetailResultWithNulls,
    )

LocalAddress = Annotated[str, SchemaDoc("Local IKE endpoint's IP address.")]
LocalPort = Annotated[str, SchemaDoc("Local IKE port number.")]
RemoteAddress = Annotated[str, SchemaDoc("Remote IKE endpoint's IP address.")]
RemotePort = Annotated[str, SchemaDoc("Remote IKE port number.")]
CounterName = Annotated[str, SchemaDoc("IPsec packet or error counter name.")]
Spi = Annotated[str, SchemaDoc("ESP security parameter index in hexadecimal.")]
FlowRule = Annotated[str, SchemaDoc("Access rule defining the IPsec flow.")]
PeerAddress = Annotated[str, SchemaDoc("Crypto peer's IP address.")]


class IkeSaEntry(TypedDict):
    """Schema for an IKE Security Association."""

    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    sa_status: str
    preceding_sa_statuses: NotRequired[list[str]]
    version: NotRequired[str]
    capabilities: NotRequired[str]
    connid: NotRequired[int]
    lifetime: NotRequired[str]


IkeSaTree = dict[
    LocalAddress, dict[LocalPort, dict[RemoteAddress, dict[RemotePort, IkeSaEntry]]]
]


class IpsecSaEntry(TypedDict):
    """Schema for an IPsec Security Association (inbound or outbound)."""

    spi: str
    transform: NotRequired[str]
    in_use_settings: NotRequired[str]
    conn_id: NotRequired[int]
    flow_id: NotRequired[str]
    spi_decimal: NotRequired[int]
    sibling_flags: NotRequired[str]
    remaining_key_lifetime: NotRequired[str]
    replay_detection_support: NotRequired[str]


class FlowTraffic(TypedDict):
    """Directional packet counts and remaining lifetime."""

    packets: int
    drops: int
    lifetime_seconds: int
    lifetime_kb: NotRequired[int]
    volume_rekey_disabled: NotRequired[bool]


class IpsecFlowEntry(TypedDict):
    """Schema for an IPsec flow within a crypto session."""

    active_sas: NotRequired[int]
    origin: NotRequired[str]
    inbound: NotRequired[FlowTraffic]
    outbound: NotRequired[FlowTraffic]
    counters: NotRequired[dict[CounterName, int]]
    ip_mtu_idb: NotRequired[str]
    pkts_encaps: NotRequired[int]
    pkts_encrypt: NotRequired[int]
    pkts_digest: NotRequired[int]
    pkts_decaps: NotRequired[int]
    pkts_decrypt: NotRequired[int]
    pkts_verify: NotRequired[int]
    local_crypto_endpt: NotRequired[str]
    remote_crypto_endpt: NotRequired[str]
    path_mtu: NotRequired[int]
    ip_mtu: NotRequired[int]
    current_outbound_spi: NotRequired[str]
    inbound_esp_sas: NotRequired[dict[Spi, IpsecSaEntry]]
    outbound_esp_sas: NotRequired[dict[Spi, IpsecSaEntry]]


class CryptoSessionEntry(TypedDict):
    """Schema for a single crypto session."""

    peer_address: str
    peer_port: int
    session_id: NotRequired[int]
    status: NotRequired[str]
    interface: NotRequired[str]
    uptime: NotRequired[str]
    session_status: NotRequired[str]
    fvrf: NotRequired[str]
    phase1_id: NotRequired[str]
    desc: NotRequired[str]
    username: NotRequired[str]
    group: NotRequired[str]
    assigned_address: NotRequired[str]
    system_ip: NotRequired[str]
    system_interface: NotRequired[str]
    profile: NotRequired[str]
    ivrf: NotRequired[str]
    ike_sa: NotRequired[IkeSaTree]
    ipsec_flow: NotRequired[dict[FlowRule, IpsecFlowEntry]]


class ShowCryptoSessionDetailResult(TypedDict):
    """Schema for 'show crypto session detail' parsed output."""

    sessions: dict[PeerAddress, CryptoSessionEntry]


# --- Regex patterns ---

_CRYPTO_SESSION_HEADER_RE = re.compile(r"^\s*Crypto session current status\s*$")

_INTERFACE_RE = re.compile(r"^\s*Interface:\s+(\S+)\s*$")

_UPTIME_RE = re.compile(r"^\s*Uptime:\s+(.+?)\s*$")

_PEER_RE = re.compile(
    r"^\s*Peer:\s+(\S+)\s+port\s+(\d+)(?:\s+fvrf: (\S+) ivrf: (\S+))?\s*$"
)
TRAFFIC_PATTERN = (
    r"^\s*(Inbound|Outbound):\s+#pkts (?:dec|enc)'ed ({number}) drop ({number}) "
    r"life \(KB/Sec\) ({number}|KB Vol Rekey Disabled)/({number})\s*$"
)
_TRAFFIC_RE = re.compile(TRAFFIC_PATTERN.format(number=r"\d+"))

_STATUS_RE = re.compile(r"^\s*Status:\s+(.+?)\s*$")

_SESSION_STATUS_RE = re.compile(r"^\s*Session status:\s+(.+?)\s*$")

_FVRF_RE = re.compile(r"^\s*FVRF:\s+(?!none\s*$)(\S+)\s*$")

_IVRF_RE = re.compile(r"^\s*IVRF:\s+(?!none\s*$)(\S+)\s*$")

_PHASE1_ID_RE = re.compile(r"^\s*Phase1_id:\s+(\S+)\s*$")

_DESC_RE = re.compile(r"^\s*Desc:\s+(.+?)\s*$")

_USERNAME_RE = re.compile(r"^\s*Username:\s+(.+?)\s*$")

_PROFILE_RE = re.compile(r"^\s*Profile:\s+(.+?)\s*$")

# IKE SA: local 10.0.0.1/500 remote 10.1.1.1/500 Active
IKE_SA_RE = re.compile(
    r"^\s*IKE(v\d+)?\s+SA:\s+local\s+(\S+)/(\d+)"
    r"\s+remote\s+(\S+)/(\d+)\s+(.+?)\s*$",
    re.IGNORECASE,
)

# Capabilities:D connid:1001 lifetime:23:55:10
_IKE_DETAIL_RE = re.compile(
    r"^\s*Capabilities:(\S*)\s+connid:(\d+)\s+lifetime:(\S+)\s*$"
)

# IPSEC FLOW: permit ip ...
IPSEC_FLOW_RE = re.compile(r"^\s*IPSEC FLOW:\s+(.+?)\s*$", re.IGNORECASE)

_ACTIVE_SAS_RE = re.compile(r"^\s*Active SAs:\s+(\d+),\s+origin:\s+(.+?)\s*$")

_PACKET_FIELDS = {
    "#pkts encaps": "pkts_encaps",
    "#pkts encrypt": "pkts_encrypt",
    "#pkts digest": "pkts_digest",
    "#pkts decaps": "pkts_decaps",
    "#pkts decrypt": "pkts_decrypt",
    "#pkts verify": "pkts_verify",
}

_LOCAL_REMOTE_ENDPT_RE = re.compile(
    r"^\s*local crypto endpt\.?:\s+(\S+),"
    r"\s+remote crypto endpt\.?:\s+(\S+)\s*$"
)

_PATH_MTU_RE = re.compile(
    r"^\s*path mtu\s+(\d+),\s+ip mtu\s+(\d+)(?:,\s+ip mtu idb (\S+))?"
)

_OUTBOUND_SPI_RE = re.compile(r"^\s*current outbound spi:\s+(0x[0-9A-Fa-f]+)")

_INBOUND_ESP_HEADER_RE = re.compile(r"^\s*inbound esp sas:\s*$")
_OUTBOUND_ESP_HEADER_RE = re.compile(r"^\s*outbound esp sas:\s*$")
_INBOUND_AH_HEADER_RE = re.compile(r"^\s*inbound ah sas:\s*$")
_OUTBOUND_AH_HEADER_RE = re.compile(r"^\s*outbound ah sas:\s*$")
_INBOUND_PCP_HEADER_RE = re.compile(r"^\s*inbound pcp sas:\s*$")
_OUTBOUND_PCP_HEADER_RE = re.compile(r"^\s*outbound pcp sas:\s*$")

# All SA section headers for boundary detection
_SA_SECTION_HEADERS = (
    _INBOUND_ESP_HEADER_RE,
    _OUTBOUND_ESP_HEADER_RE,
    _INBOUND_AH_HEADER_RE,
    _OUTBOUND_AH_HEADER_RE,
    _INBOUND_PCP_HEADER_RE,
    _OUTBOUND_PCP_HEADER_RE,
)

_SPI_RE = re.compile(r"^\s*spi:\s+(0x[0-9A-Fa-f]+)(?:\((\d+)\))?")

_SA_TRANSFORM_RE = re.compile(r"^\s*transform:\s+(.+?)\s*$")

_SA_IN_USE_RE = re.compile(r"^\s*in use settings\s*=\s*\{(.+?)\}\s*$")

_SA_CONN_ID_RE = re.compile(
    r"^\s*conn\s+id:\s*(\d+),\s*flow_id:\s*([^,\s]+)(?:,\s+sibling_flags (\S+))?"
)

# Mapping of simple peer-level fields to their regex and dict key
_PEER_FIELD_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (_SESSION_STATUS_RE, "session_status"),
    (_STATUS_RE, "status"),
    (_FVRF_RE, "fvrf"),
    (_IVRF_RE, "ivrf"),
    (_PHASE1_ID_RE, "phase1_id"),
    (_DESC_RE, "desc"),
    (_USERNAME_RE, "username"),
    (_PROFILE_RE, "profile"),
]


def _normalize_spi(raw: str) -> str:
    """Normalize an SPI hex string to canonical 0x uppercase form."""
    return raw.upper().replace("0X", "0x")


def _is_sa_section_header(line: str) -> bool:
    """Check if line is any SA section header (esp/ah/pcp)."""
    return any(p.match(line) for p in _SA_SECTION_HEADERS)


def _split_session_blocks(output: str) -> list[list[str]]:
    """Split output into per-session blocks.

    Each block starts at an Interface: line and contains all lines
    through the next Interface: or end of output. Lines before the
    first Interface: that contain a Peer: are also captured.
    """
    lines = output.splitlines()
    blocks: list[list[str]] = []
    current: list[str] = []

    for line in lines:
        if _CRYPTO_SESSION_HEADER_RE.match(line):
            if current:
                blocks.append(current)
                current = []
            continue

        if _INTERFACE_RE.match(line):
            if current:
                blocks.append(current)
                current = []
            current.append(line)
            continue

        if line.strip():
            current.append(line)

    if current:
        blocks.append(current)

    return blocks


def _parse_sa_field(line: str, sa: IpsecSaEntry) -> None:
    """Attach details to the current ESP association."""
    m = _SA_TRANSFORM_RE.match(line)
    if m:
        sa["transform"] = m.group(1)
        return

    m = _SA_IN_USE_RE.match(line)
    if m:
        sa["in_use_settings"] = m.group(1).strip().rstrip(",")
        return

    m = _SA_CONN_ID_RE.match(line)
    if m:
        sa["conn_id"] = int(m.group(1))
        sa["flow_id"] = m.group(2)
        if m[3]:
            sa["sibling_flags"] = m[3]
        return
    if timing := re.fullmatch(
        r"sa timing: remaining key lifetime \(k/sec\): (\(\d+/\d+\))", line.strip()
    ):
        sa["remaining_key_lifetime"] = timing[1]
        return
    if replay := re.fullmatch(r"replay detection support: (\S+)", line.strip()):
        sa["replay_detection_support"] = replay[1]
        return


def _parse_ipsec_sa_block(
    lines: list[str], idx: int, flow: dict, direction: str
) -> int:
    """Parse an ESP section up to the next flow or association header."""
    sa: IpsecSaEntry | None = None
    while idx < len(lines):
        line = lines[idx]
        if (
            _is_sa_section_header(line)
            or IKE_SA_RE.match(line)
            or IPSEC_FLOW_RE.match(line)
        ):
            break
        if match := _SPI_RE.match(line):
            spi = _normalize_spi(match[1])
            sa = IpsecSaEntry(spi=spi)
            sas = flow.setdefault(f"{direction}_esp_sas", {})
            if spi in sas:
                msg = f"Duplicate {direction} ESP SPI {spi}"
                raise ValueError(msg)
            sas[spi] = sa
            if match[2]:
                sa["spi_decimal"] = int(match[2])
        elif sa is not None:
            _parse_sa_field(line, sa)
        idx += 1
    return idx


class ReportedTraffic(TypedDict, total=False):
    """DMVPN can omit individual values in the directional counters."""

    packets: int
    drops: int
    lifetime_seconds: int
    lifetime_kb: int
    volume_rekey_disabled: bool


def flow_traffic(traffic: re.Match[str]) -> ReportedTraffic:
    """Read packet counts and lifetime from one directional IPsec row."""
    values = ReportedTraffic()
    if traffic[2].isdecimal():
        values["packets"] = int(traffic[2])
    if traffic[3].isdecimal():
        values["drops"] = int(traffic[3])
    if traffic[5].isdecimal():
        values["lifetime_seconds"] = int(traffic[5])
    if traffic[4].isdecimal():
        values["lifetime_kb"] = int(traffic[4])
    elif traffic[4] == "KB Vol Rekey Disabled":
        values["volume_rekey_disabled"] = True
    return values


def _try_parse_flow_counters(line: str, flow: dict) -> bool:
    """Attempt to parse packet/byte counter lines into flow dict.

    Returns True if the line was consumed.
    """
    if traffic := _TRAFFIC_RE.match(line):
        flow[traffic[1].lower()] = flow_traffic(traffic)
        return True
    counters = re.findall(r"(#(?:pkts |send |recv )[^#:,]+):\s*(\d+)", line)
    for name, value in counters:
        field = _PACKET_FIELDS.get(name)
        target = flow if field else flow.setdefault("counters", {})
        key = field or name
        target[key] = int(value)
    return bool(counters)


def _try_parse_flow_metadata(line: str, flow: dict) -> bool:
    """Attempt to parse flow metadata fields.

    Returns True if the line was consumed.
    """
    m = _LOCAL_REMOTE_ENDPT_RE.match(line)
    if m:
        flow["local_crypto_endpt"] = m.group(1)
        flow["remote_crypto_endpt"] = m.group(2)
        return True

    m = _PATH_MTU_RE.match(line)
    if m:
        flow["path_mtu"] = int(m.group(1))
        flow["ip_mtu"] = int(m.group(2))
        if m[3]:
            flow["ip_mtu_idb"] = canonical_interface_name(m[3], os=OS.CISCO_IOS)
        return True

    m = _OUTBOUND_SPI_RE.match(line)
    if m:
        flow["current_outbound_spi"] = _normalize_spi(m.group(1))
        return True

    return False


def _try_parse_esp_sas(
    line: str, lines: list[str], idx: int, flow: dict
) -> tuple[bool, int]:
    """Try to parse ESP SA sections or skip other SA headers.

    Returns:
        Tuple of (consumed, next line index).
    """
    if _INBOUND_ESP_HEADER_RE.match(line):
        return True, _parse_ipsec_sa_block(lines, idx + 1, flow, "inbound")
    if _OUTBOUND_ESP_HEADER_RE.match(line):
        return True, _parse_ipsec_sa_block(lines, idx + 1, flow, "outbound")

    if _is_sa_section_header(line):
        return True, idx + 1

    return False, idx


def _parse_ipsec_flow(lines: list[str], start: int) -> tuple[IpsecFlowEntry, int]:
    """Parse an IPSEC FLOW block including sub-SA details.

    Returns:
        Tuple of (flow entry, next line index).
    """
    idx = start
    flow: dict = {}

    while idx < len(lines):
        line = lines[idx]

        if IKE_SA_RE.match(line) or IPSEC_FLOW_RE.match(line):
            break

        m = _ACTIVE_SAS_RE.match(line)
        if m:
            flow["active_sas"] = int(m.group(1))
            flow["origin"] = m.group(2)
            idx += 1
            continue

        if _try_parse_flow_counters(line, flow):
            idx += 1
            continue

        if _try_parse_flow_metadata(line, flow):
            idx += 1
            continue

        consumed, idx = _try_parse_esp_sas(line, lines, idx, flow)
        if consumed:
            continue

        idx += 1

    return cast(IpsecFlowEntry, flow), idx


def _parse_context_lines(lines: list[str], peer_idx: int, entry: dict) -> None:
    """Parse Interface/Uptime/Session status lines before the Peer: line."""
    for line in lines[:peer_idx]:
        m = _INTERFACE_RE.match(line)
        if m:
            entry["interface"] = canonical_interface_name(m.group(1), os=OS.CISCO_IOS)
            continue

        if user := _USERNAME_RE.match(line):
            entry["username"] = user[1]
        elif group := re.fullmatch(r"Group: (.+)", line.strip()):
            entry["group"] = group[1]
        elif address := re.fullmatch(r"Assigned address: (\S+)", line.strip()):
            entry["assigned_address"] = address[1]
        elif profile := _PROFILE_RE.match(line):
            entry["profile"] = profile[1]
            continue
        m = _UPTIME_RE.match(line)
        if m:
            entry["uptime"] = m.group(1)
            continue

        m = _SESSION_STATUS_RE.match(line)
        if m:
            entry["status"] = m.group(1)
            continue


def _try_parse_peer_field(line: str, entry: dict, *, inline_vrfs: bool) -> bool:
    """Attempt to parse a simple peer-level field.

    Returns True if the line was consumed.
    """
    if system := re.fullmatch(r"System IP: (\S+) +Interface: (\S+)", line.strip()):
        entry["system_ip"] = system[1]
        entry["system_interface"] = canonical_interface_name(system[2], os=OS.CISCO_IOS)
        return True
    if session_id := re.fullmatch(r"Session ID: (\d+)", line.strip()):
        entry["session_id"] = int(session_id[1])
        return True
    for pattern, key in _PEER_FIELD_PATTERNS:
        m = pattern.match(line)
        if m:
            if not inline_vrfs or m[1] != "(none)":
                entry[key] = m.group(1)
            return True
    return False


def _store_ike_sa(ike_sas: IkeSaTree, ike_entry: IkeSaEntry) -> None:
    """Store an IKE SA using nested endpoint hierarchy keys."""
    local = ike_sas.setdefault(ike_entry["local_address"], {})
    remotes = local.setdefault(str(ike_entry["local_port"]), {})
    ports = remotes.setdefault(ike_entry["remote_address"], {})
    remote_port_key = str(ike_entry["remote_port"])
    if previous := ports.get(remote_port_key):
        statuses = previous.get("preceding_sa_statuses", [])
        ike_entry["preceding_sa_statuses"] = [*statuses, previous["sa_status"]]
    ports[remote_port_key] = ike_entry


def ike_sa_entry(m: re.Match[str]) -> IkeSaEntry:
    """Read IKE endpoints, version, and status."""
    entry = IkeSaEntry(
        local_address=m[2],
        local_port=int(m[3]),
        remote_address=m[4],
        remote_port=int(m[5]),
        sa_status=m[6],
    )
    if m[1]:
        entry["version"] = m[1]
    return entry


def _parse_ike_sa(
    lines: list[str], idx: int, ike_sas: IkeSaTree, *, inline_vrfs: bool
) -> int:
    """Parse an IKE SA line and optional detail line.

    Returns the next line index.
    """
    m = IKE_SA_RE.match(lines[idx])
    if not m:
        return idx + 1

    ike_entry = ike_sa_entry(m)
    while idx + 1 < len(lines):
        following = lines[idx + 1]
        if IKE_SA_RE.match(following) or IPSEC_FLOW_RE.match(following):
            break
        if dm := _IKE_DETAIL_RE.match(following):
            if not inline_vrfs or dm[1] not in {"", "(none)"}:
                ike_entry["capabilities"] = dm[1]
            ike_entry["connid"] = int(dm.group(2))
            ike_entry["lifetime"] = dm.group(3)
            idx += 1
            break
        if any(
            pattern.match(following) for pattern, _ in _PEER_FIELD_PATTERNS
        ) or following.strip().startswith("Session ID:"):
            break
        idx += 1

    _store_ike_sa(ike_sas, ike_entry)
    return idx + 1


def _parse_peer_body(
    lines: list[str], start: int, entry: dict, *, inline_vrfs: bool
) -> None:
    """Parse lines after the Peer: header, populating entry in-place."""
    idx = start
    ike_sas: IkeSaTree = {}
    ipsec_flows: dict[str, IpsecFlowEntry] = {}

    while idx < len(lines):
        line = lines[idx]

        if _try_parse_peer_field(line, entry, inline_vrfs=inline_vrfs):
            idx += 1
            continue

        if IKE_SA_RE.match(line):
            idx = _parse_ike_sa(lines, idx, ike_sas, inline_vrfs=inline_vrfs)
            continue

        m = IPSEC_FLOW_RE.match(line)
        if m:
            flow_entry, idx = _parse_ipsec_flow(lines, idx + 1)
            if flow_entry:
                ipsec_flows[m[1]] = flow_entry
            continue

        idx += 1

    if ike_sas:
        entry["ike_sa"] = ike_sas
    if ipsec_flows:
        entry["ipsec_flow"] = ipsec_flows


def join_wrapped_endpoints(lines: list[str]) -> None:
    """Join IPv6 endpoints even when a log interrupts the pair."""
    pending = None
    for i, line in enumerate(lines):
        if line.lstrip().startswith("IKE"):
            pending = i if not IKE_SA_RE.match(line) else None
        elif pending is not None and line.lstrip().startswith("remote "):
            joined = lines[pending] + " " + line.strip()
            if IKE_SA_RE.match(joined):
                lines[pending] = joined
                lines[i] = ""
            pending = None
        elif IPSEC_FLOW_RE.match(line):
            pending = None


def _parse_session_block(
    lines: list[str],
) -> CryptoSessionEntry | None:
    """Parse a single session block into a CryptoSessionEntry."""
    if not lines:
        return None

    peer_idx = next(
        (i for i, line in enumerate(lines) if _PEER_RE.match(line)),
        -1,
    )
    if peer_idx < 0:
        return None

    header = _PEER_RE.match(lines[peer_idx])
    if not header:
        return None

    entry: dict = {
        "peer_address": header.group(1),
        "peer_port": int(header.group(2)),
    }
    for key, value in zip(("fvrf", "ivrf"), header.groups()[2:], strict=True):
        if value and value != "(none)":
            entry[key] = value

    _parse_context_lines(lines, peer_idx, entry)
    join_wrapped_endpoints(lines)
    # The original peer format retained literal placeholders in peer and IKE fields.
    _parse_peer_body(lines, peer_idx + 1, entry, inline_vrfs=header[3] is not None)

    return cast(CryptoSessionEntry, entry)


@register(
    OS.CISCO_IOSXE,
    rf"show crypto session local (?P<local>{IPV4_ADDRESS}) detail",
    doc_template="show crypto session local <local> detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"show crypto session local (?P<local>{IPV4_ADDRESS})",
    doc_template="show crypto session local <local>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show crypto session remote (?P<remote>{IPV4_ADDRESS})",
    doc_template="show crypto session remote <remote>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show crypto session interface (?P<interface>{INTERFACE_ARGUMENT}) detail",
)
@register(
    OS.CISCO_IOSXE, rf"show crypto session remote (?P<remote>{IPV4_ADDRESS}) detail"
)
@register(OS.CISCO_IOS, "show crypto session")
@register(OS.CISCO_IOSXE, "show crypto session")
@register(OS.CISCO_IOSXE, "show crypto session detail")
@register(OS.CISCO_IOS, "show crypto session detail")
class ShowCryptoSessionDetailParser(
    BaseParser[ShowCryptoSessionDetailResult, "ShowCryptoSessionDetailResultWithNulls"],
):
    """Parser for 'show crypto session detail' on IOS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoSessionDetailResult:
        """Parse 'show crypto session detail' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed crypto session details keyed by peer address.

        Raises:
            ValueError: If no crypto session entries found in output.
        """
        blocks = _split_session_blocks(output)
        sessions: dict[str, CryptoSessionEntry] = {}

        for block_lines in blocks:
            result = _parse_session_block(block_lines)
            if result is None:
                continue
            peer_key = result["peer_address"]
            sessions[peer_key] = result

        if not sessions:
            msg = "No crypto session detail entries found in output"
            raise ValueError(msg)

        return {"sessions": sessions}
