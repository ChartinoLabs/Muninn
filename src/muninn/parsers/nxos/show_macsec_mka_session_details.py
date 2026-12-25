"""Parse NX-OS 'show macsec mka session details' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.parsers.nxos._fields import add_field, field_value, interface_blocks
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_macsec_mka_session_details import (
        ShowMacsecMkaSessionDetailsResultWithNulls,
    )


PeerMi = Annotated[str, SchemaDoc("Peer member identifier.")]


class MkaPeer(TypedDict, total=False):
    """Remote secure channel and most recent MKPDU."""

    rx_sci: str
    peer_cak: str
    latest_rx_mkpdu: str


class MkaDetails(TypedDict, total=False):
    """Local session settings, operational status, and peer details."""

    session_status: str
    session_description: str
    local_tx_sci: str
    local_tx_ssci: int
    mka_port_identifier: int
    cak_name: str
    ca_authentication_mode: str
    member_identifier: str
    message_number: int
    mka_policy_name: str
    key_server_priority: int
    key_server: str
    include_icv: str
    sak_cipher_suite: str
    operational_sak_cipher_suite: str
    replay_window_size: int
    confidentiality_offset: str
    operational_confidentiality_offset: str
    latest_sak_status: str
    latest_sak_an: int
    latest_sak_ki: str
    latest_sak_kn: int
    last_sak_key_time: str
    ca_peer_count: int
    eapol_dest_mac: str
    ether_type: str
    peers: dict[PeerMi, MkaPeer]


class ShowMacsecMkaSessionDetailsResult(TypedDict):
    """MKA sessions by interface."""

    interfaces: dict[InterfaceName, MkaDetails]


_FIELDS = {
    "CAK Name (CKN)": "cak_name",
    "Member Identifier (MI)": "member_identifier",
    "Message Number (MN)": "message_number",
    "SAK Cipher Suite (Operational)": "operational_sak_cipher_suite",
    "Confidentiality Offset (Operational)": "operational_confidentiality_offset",
    "RxSCI": "rx_sci",
}


def _session(rows: list[str]) -> MkaDetails:
    session: dict[str, object] = {}
    peers: dict[str, MkaPeer] = {}
    peer: dict[str, object] | None = None
    for line in rows:
        label, value = field_value(line)
        field = _FIELDS.get(label, label.lower().replace("-", "_").replace(" ", "_"))
        if line == "Peer Status:":
            session["peers"] = peers
            peer = None
        elif label == "Peer MI" and "peers" in session and not placeholder(value):
            peer = {}
            insert(peers, value, cast(MkaPeer, peer), line)
        elif peer is not None:
            add_field(peer, MkaPeer, field, value, line)
        elif label == "Session Status":
            status, _, description = value.partition(" - ")
            add_field(session, MkaDetails, field, status, line)
            add_field(session, MkaDetails, "session_description", description, line)
        elif label != "Last SAK key time" or value != "Not Applicable":
            add_field(session, MkaDetails, field, value, line)
    if not session:
        raise ValueError("Empty MKA session")
    return cast(MkaDetails, session)


@register(
    OS.CISCO_NXOS,
    r"show macsec mka session interface "
    rf"(?P<interface>(?!.*[|]){INTERFACE_ARGUMENT}) details",
    doc_template="show macsec mka session interface <interface> details",
)
@register(OS.CISCO_NXOS, "show macsec mka session details")
class ShowMacsecMkaSessionDetailsParser(
    BaseParser[
        ShowMacsecMkaSessionDetailsResult, "ShowMacsecMkaSessionDetailsResultWithNulls"
    ]
):
    """Parse 'show macsec mka session details'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacsecMkaSessionDetailsResult:
        """Read the CLI output."""
        interfaces: dict[str, MkaDetails] = {}
        echo = (
            r"show\s+macsec\s+mka\s+session"
            rf"(?:\s+interface\s+{INTERFACE_ARGUMENT})?\s+details"
        )
        rows = lines(output, echo)
        heading = next(rows, "")
        if heading != "Detailed Status for MKA Session":
            raise ValueError(f"Missing MKA detail heading: {heading}")
        for name, block in interface_blocks(rows, r"Interface Name\s*:\s*(\S+)"):
            insert(interfaces, name, _session(block), name)
        return {"interfaces": interfaces}
