"""Parse IOS-XE show system integrity all trust_chain nonce <nonce> output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._system_integrity import (
    Chassis,
    Location,
    Signature,
    Slot,
    locations,
    signature,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_system_integrity_all_trust_chain_nonce import (
        ShowSystemIntegrityAllTrustChainNonceResultWithNulls,
    )


CertificateName = Annotated[str, SchemaDoc("Certificate name in the trust chain.")]


class TrustChain(Location):
    """Named certificates and signature for a single location."""

    certificates: dict[CertificateName, str]
    signature: Signature


def _read_trust_chain(lines: Lines, location: Location) -> TrustChain:
    certificates: dict[str, str] = {}
    while row := lines.take(r"Certificate Name:\s+(.+)"):
        pem = [lines.expect("-----BEGIN CERTIFICATE-----")[0]]
        while part := lines.take(r"[a-zA-Z0-9+/]+=*"):
            pem.append(part[0])
        pem.append(lines.expect("-----END CERTIFICATE-----")[0])
        add(certificates, row[1], "\n".join(pem), row[0])
    if not certificates:
        raise ValueError(f"Missing certificate: {lines.next_line}")
    return TrustChain(**location, certificates=certificates, signature=signature(lines))


class ShowSystemIntegrityAllTrustChainNonceResult(TypedDict):
    """Integrity data by chassis and slot."""

    chassis: dict[Chassis, dict[Slot, TrustChain]]


@register(
    OS.CISCO_IOSXE,
    r"show system integrity all trust_chain nonce (?P<nonce>\d+)",
    doc_template="show system integrity all trust_chain nonce <nonce>",
)
class ShowSystemIntegrityAllTrustChainNonceParser(
    BaseParser[
        ShowSystemIntegrityAllTrustChainNonceResult,
        "ShowSystemIntegrityAllTrustChainNonceResultWithNulls",
    ]
):
    """Parse show system integrity all trust_chain nonce <nonce>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowSystemIntegrityAllTrustChainNonceResult:
        """Read show system integrity all trust_chain nonce <nonce> output."""
        return {"chassis": locations(output, _read_trust_chain)}
