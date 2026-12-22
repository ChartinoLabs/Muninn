"""Parser for 'show mka sessions detail' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mka_sessions_detail import (
        ShowMkaSessionsDetailResultWithNulls,
    )

MemberIdentifier = Annotated[str, SchemaDoc("MKA peer member identifier (MI).")]
CakName = Annotated[str, SchemaDoc("Connectivity association key name (CKN).")]


class MkaSak(TypedDict):
    """The latest or old Secure Association Key (SAK) of a session.

    ``ki`` is only present when the device printed a real key identifier. When it
    printed a word instead, such as ``RETIRED`` or ``FIRST-SAK``, that word is in
    ``ki_placeholder``. The device still prints an AN and a key number then.
    """

    status: NotRequired[str]
    an: NotRequired[int]
    ki: NotRequired[str]
    ki_placeholder: NotRequired[str]
    kn: NotRequired[int]


class MkaTimer(TypedDict):
    """A timer as printed, such as ``0s``, and the remark in parentheses."""

    time: NotRequired[str]
    detail: NotRequired[str]


class MkaPeer(TypedDict):
    """One peer row. Older releases do not print the RxSA and SSCI columns."""

    message_number: int
    rx_sci: str
    key_server_priority: int
    rx_sa_installed: NotRequired[str]
    ssci: NotRequired[str]


class MkaSessionDetail(TypedDict):
    """One MKA session. Peer lists are keyed by the member identifier (MI).

    ``eap_role`` is omitted when the device prints ``NA``, and the SAK cipher suite
    when it prints ``(NULL)`` because none has been negotiated.
    """

    status: str
    status_detail: NotRequired[str]
    tx_ssci: NotRequired[str]
    local_tx_sci: NotRequired[str]
    mac_address: NotRequired[str]
    port_id: NotRequired[int]
    audit_session_id: NotRequired[str]
    member_identifier: NotRequired[str]
    message_number: NotRequired[int]
    eap_role: NotRequired[str]
    key_server: NotRequired[str]
    mka_cipher_suite: NotRequired[str]
    latest_sak: NotRequired[MkaSak]
    old_sak: NotRequired[MkaSak]
    sak_transmit_wait_time: NotRequired[MkaTimer]
    sak_retire_time: NotRequired[MkaTimer]
    sak_rekey_time: NotRequired[MkaTimer]
    policy_name: NotRequired[str]
    key_server_priority: NotRequired[int]
    delay_protection: NotRequired[str]
    delay_protection_timer: NotRequired[MkaTimer]
    replay_protection: NotRequired[str]
    replay_window_size: NotRequired[int]
    confidentiality_offset: NotRequired[int]
    algorithm_agility: NotRequired[str]
    sak_rekey_on_live_peer_loss: NotRequired[str]
    send_secure_announcement: NotRequired[str]
    sci_based_ssci_computation: NotRequired[str]
    psk_probing: NotRequired[str]
    probe_count: NotRequired[int]
    sak_cipher_suite: NotRequired[str]
    sak_cipher_suite_id: NotRequired[str]
    macsec_capability: NotRequired[int]
    macsec_capability_detail: NotRequired[str]
    macsec_desired: NotRequired[str]
    macsec_capable_live_peers: NotRequired[int]
    macsec_capable_live_peers_responded: NotRequired[int]
    live_peers: NotRequired[dict[MemberIdentifier, MkaPeer]]
    potential_peers: NotRequired[dict[MemberIdentifier, MkaPeer]]
    dormant_peers: NotRequired[dict[MemberIdentifier, MkaPeer]]


class ShowMkaSessionsDetailResult(TypedDict):
    """Schema for 'show mka sessions detail' parsed output.

    ``sessions`` is keyed by canonical interface name, then by CAK name (CKN). An
    interface with a primary and a fallback pre-shared key has one session for
    each, and only the CKN and the member identifier tell them apart. The member
    identifier is random and changes when a session restarts; the CKN does not.
    """

    sessions: dict[InterfaceName, dict[CakName, MkaSessionDetail]]


_ABSENT = {"", "-", "--", "N/A"}
_TEXT_FIELDS = {
    "TX-SSCI": "tx_ssci",
    "Local Tx-SCI": "local_tx_sci",
    "Interface MAC Address": "mac_address",
    "Audit Session ID": "audit_session_id",
    "Member Identifier (MI)": "member_identifier",
    "EAP Role": "eap_role",
    "Key Server": "key_server",
    "MKA Cipher Suite": "mka_cipher_suite",
    "MKA Policy Name": "policy_name",
    "Delay Protection": "delay_protection",
    "Replay Protection": "replay_protection",
    "Algorithm Agility": "algorithm_agility",
    "SAK Rekey On Live Peer Loss": "sak_rekey_on_live_peer_loss",
    "Send Secure Announcement": "send_secure_announcement",
    "SCI Based SSCI Computation": "sci_based_ssci_computation",
    "PSK Probing": "psk_probing",
    "MACsec Desired": "macsec_desired",
}
_INT_FIELDS = {
    "MKA Port Identifier": "port_id",
    "Message Number (MN)": "message_number",
    "Key Server Priority": "key_server_priority",
    "Replay Window Size": "replay_window_size",
    "Confidentiality Offset": "confidentiality_offset",
    "Probe Count": "probe_count",
    "# of MACsec Capable Live Peers": "macsec_capable_live_peers",
    "# of MACsec Capable Live Peers Responded": "macsec_capable_live_peers_responded",
}
_TIMER_FIELDS = {
    "SAK Transmit Wait Time": "sak_transmit_wait_time",
    "SAK Retire Time": "sak_retire_time",
    "SAK Rekey Time": "sak_rekey_time",
    "Delay Protection Timer": "delay_protection_timer",
}

_BANNER_RE = re.compile(r"^\s*MKA Detailed Status for MKA Session\s*$", re.M)
_STATUS_RE = re.compile(r"^Status:\s*(?P<status>\S+)(?:\s+-\s+(?P<detail>.+))?$")
_FIELD_RE = re.compile(r"^(?P<label>[^.]+)\.+(?:\s+(?P<value>.+))?$")
_PEER_LIST_RE = re.compile(r"^(?P<kind>Live|Potential|Dormant) Peers List:$")
_PEER_START_RE = re.compile(r"^[\dA-F]{24}\b", re.I)
_PEER_RE = re.compile(
    r"^(?P<mi>[\dA-F]{24})\s+(?P<mn>\d+)\s+(?P<rx_sci>\S+/\S+)\s+(?P<priority>\d+)"
    r"(?:\s+(?P<rx_sa>\S+)\s+(?P<ssci>\S+))?$",
    re.I,
)
_KI_RE = re.compile(r"^(?P<ki>\S.*?)\s*\((?P<kn>\d+)\)$")
_KEY_RE = re.compile(r"[\dA-F]+", re.I)
# "<value> (<remark>)", where either part can be missing.
_REMARK_RE = re.compile(r"^(?P<value>[^\s(]*)\s*(?:\((?P<remark>.*)\))?$")


def _split_remark(text: str) -> tuple[str, str | None]:
    """Split ``0s (Not enabled)`` into its value and remark."""
    match = _REMARK_RE.match(text)
    return (match["value"], match["remark"]) if match else (text, None)


def _parse_sak(fields: dict[str, str], age: str) -> MkaSak:
    """Build the ``Latest`` or ``Old`` SAK from its three lines."""
    sak: MkaSak = {}
    if status := fields.get(f"{age} SAK Status"):
        sak["status"] = status
    if an := fields.get(f"{age} SAK AN"):
        sak["an"] = int(an)
    if text := fields.get(f"{age} SAK KI (KN)"):
        match = _KI_RE.match(text)
        if not match:
            msg = f"Unrecognized {age} SAK KI (KN): {text}"
            raise ValueError(msg)
        if _KEY_RE.fullmatch(match["ki"]):
            sak["ki"] = match["ki"]
        else:
            sak["ki_placeholder"] = match["ki"]
        sak["kn"] = int(match["kn"])
    return sak


def _parse_timer(text: str) -> MkaTimer:
    time, remark = _split_remark(text)
    timer: MkaTimer = {}
    if time:
        timer["time"] = time
    if remark:
        timer["detail"] = remark
    return timer


def _add_peer(peers: dict[str, MkaPeer], line: str) -> None:
    """Add a peer row; headings, separators and prompts are not rows."""
    if not _PEER_START_RE.match(line):
        return
    match = _PEER_RE.match(line)
    if not match or match["mi"] in peers:
        msg = f"Unrecognized or repeated MKA peer: {line}"
        raise ValueError(msg)
    peer: MkaPeer = {
        "message_number": int(match["mn"]),
        "rx_sci": match["rx_sci"],
        "key_server_priority": int(match["priority"]),
    }
    if match["rx_sa"] and match["rx_sa"] not in _ABSENT:
        peer["rx_sa_installed"] = match["rx_sa"]
    if match["ssci"] and match["ssci"] not in _ABSENT:
        peer["ssci"] = match["ssci"]
    peers[match["mi"]] = peer


def _add_field(fields: dict[str, str], label: str, value: str | None) -> None:
    """Store a value; a session without its banner must not replace another."""
    if label in fields:
        msg = f"Repeated '{label}' in one MKA session"
        raise ValueError(msg)
    fields[label] = value or ""


def _read_block(block: str) -> tuple[dict[str, str], dict[str, dict[str, MkaPeer]]]:
    """Collect the labelled values and the peer lists of one session."""
    fields: dict[str, str] = {}
    lists: dict[str, dict[str, MkaPeer]] = {}
    peers: dict[str, MkaPeer] | None = None
    for line in map(str.strip, block.splitlines()):
        if match := _PEER_LIST_RE.match(line):
            peers = lists.setdefault(f"{match['kind'].lower()}_peers", {})
        elif match := _STATUS_RE.match(line):
            _add_field(fields, "Status", match["status"])
            _add_field(fields, "Status detail", match["detail"])
        elif match := _FIELD_RE.match(line):
            _add_field(fields, match["label"], match["value"])
        elif peers is not None:
            _add_peer(peers, line)
    # A blank or "-" means the device has no value for the field.
    return {k: v for k, v in fields.items() if v not in _ABSENT}, lists


def _add_split_fields(entry: dict[str, object], fields: dict[str, str]) -> None:
    """Add the cipher suite and capability, which carry a description."""
    if suite := fields.get("SAK Cipher Suite"):
        suite_id, name = _split_remark(suite)
        if suite_id:
            entry["sak_cipher_suite_id"] = suite_id
            if name:
                entry["sak_cipher_suite"] = name
    if capability := fields.get("MACsec Capability"):
        level, detail = _split_remark(capability)
        entry["macsec_capability"] = int(level)
        if detail:
            entry["macsec_capability_detail"] = detail


def _build_session(
    fields: dict[str, str], lists: dict[str, dict[str, MkaPeer]]
) -> MkaSessionDetail:
    """Convert the values of one session, leaving out what was not printed."""
    entry: dict[str, object] = {"status": fields["Status"], **lists}
    if detail := fields.get("Status detail"):
        entry["status_detail"] = detail
    if fields.get("EAP Role") == "NA":
        del fields["EAP Role"]
    entry |= {k: fields[label] for label, k in _TEXT_FIELDS.items() if label in fields}
    entry |= {
        k: int(fields[label]) for label, k in _INT_FIELDS.items() if label in fields
    }
    entry |= {
        k: _parse_timer(fields[label])
        for label, k in _TIMER_FIELDS.items()
        if label in fields
    }
    for age in ("Latest", "Old"):
        if sak := _parse_sak(fields, age):
            entry[f"{age.lower()}_sak"] = sak
    _add_split_fields(entry, fields)
    return cast(MkaSessionDetail, entry)


@register(
    OS.CISCO_IOSXE,
    r"show mka sessions?(?: interface (?P<interface>[A-Za-z][A-Za-z-]* ?\d\S*))?"
    r" details?",
    doc_template="show mka sessions [interface <interface>] detail",
)
class ShowMkaSessionsDetailParser(
    BaseParser[ShowMkaSessionsDetailResult, "ShowMkaSessionsDetailResultWithNulls"]
):
    """Parser for 'show mka sessions [interface <interface>] detail' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMkaSessionsDetailResult:
        """Parse 'show mka sessions detail' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            MKA sessions keyed by canonical interface name and CKN.

        Raises:
            ValueError: If no session is found, or if a session cannot be
                identified or told apart from another one.
        """
        sessions: dict[str, dict[str, MkaSessionDetail]] = {}
        for block in _BANNER_RE.split(output)[1:]:
            fields, lists = _read_block(block)
            missing = {"Status", "Interface Name", "CAK Name (CKN)"} - fields.keys()
            if missing:
                msg = f"MKA session without {', '.join(sorted(missing))}"
                raise ValueError(msg)
            interface = canonical_interface_name(
                fields["Interface Name"], os=OS.CISCO_IOSXE
            )
            ckn = fields["CAK Name (CKN)"]
            by_ckn = sessions.setdefault(interface, {})
            if ckn in by_ckn:
                msg = f"Two MKA sessions with CKN {ckn} on {interface}"
                raise ValueError(msg)
            by_ckn[ckn] = _build_session(fields, lists)
        if not sessions:
            msg = "No MKA sessions found in output"
            raise ValueError(msg)
        return {"sessions": sessions}
