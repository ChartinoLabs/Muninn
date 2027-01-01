"""Parser for 'show crypto isakmp key' command on Cisco IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_isakmp_key import (
        ShowCryptoIsakmpKeyResultWithNulls,
    )

KeyringName = Annotated[str, SchemaDoc("ISAKMP keyring name.")]
PeerIdentity = Annotated[
    str, SchemaDoc("Peer hostname or IP address with an optional slash and mask.")
]

# Column header line:
#   "Keyring      Hostname/Address                            Preshared Key"
_HEADER_RE = re.compile(
    r"^\s*Keyring\s+(?P<peer>Hostname/Address)\s+Preshared\s+Key\s*$",
    re.IGNORECASE,
)

# Entry row. Three whitespace-separated columns: keyring name, hostname or
# address, preshared key. The preshared key may contain spaces only if the
# device wraps it (rare); we treat the third column as the remainder of the
# line so embedded whitespace inside the key value is preserved.
_ENTRY_RE = re.compile(
    r"^\s*(?P<keyring>\S+)\s+(?P<hostname_or_address>\S+)\s+"
    r"(?:\[(?P<mask>[^]]+)\]\s+)?(?P<preshared_key>\S.*?)\s*$"
)


# The keyring column is blank on subsequent IPv6 wildcard rows.
_CONTINUATION_RE = re.compile(
    r"^\s+(?P<hostname_or_address>[\da-fA-F:]*:[\da-fA-F:]+)\s+"
    rf"(?:/(?P<mask>{NUMBER})\s+)?(?P<preshared_key>[^/\s].*?)\s*$"
)


class IsakmpKeyEntry(TypedDict):
    """Schema for a single ISAKMP preshared key entry."""

    keyring: str
    hostname_or_address: str
    mask: NotRequired[str]
    preshared_key: str


class ShowCryptoIsakmpKeyResult(TypedDict):
    """Schema for 'show crypto isakmp key' parsed output.

    Preshared keys are scoped by keyring and identified by the peer's
    hostname or IP address. The output is therefore modeled as a
    mapping by keyring then peer (including the mask if present). When no
    keys are configured the device prints only the column header; in that
    case ``keys`` is an empty dictionary.
    """

    keys: dict[KeyringName, dict[PeerIdentity, IsakmpKeyEntry]]


def _align_keyring(line: str, column: int, wrapped: str) -> str:
    """Separate the first two columns even when the keyring fills its width."""
    if not re.match(rf"{IPV4_ADDRESS}(?:\s|$)", line[column:]):
        return line
    name = line[:column].strip() or wrapped
    if not re.fullmatch(r"\S+", name):
        return line
    if IPV4_ADDRESS_RE.fullmatch(line[column:].rstrip()):
        raise ValueError(f"Missing key for {line.strip()}")
    return f"{name} {line[column:]}"


def _named_key(line: str) -> re.Match[str] | None:
    """Exclude diagnostic labels without dropping compact hostname rows."""
    match = _ENTRY_RE.match(line)
    if not match:
        return None
    peer = match["hostname_or_address"]
    if peer.startswith("["):
        raise ValueError(f"Missing peer for keyring {match['keyring']}")
    if peer.endswith(":") and "::" not in peer:
        return None
    if (
        not IPV4_ADDRESS_RE.fullmatch(peer)
        and not re.search(r"\S\s{2,}\S", line)
        and " " in match["preshared_key"]
    ):
        return None
    if not match["mask"] and re.fullmatch(r"\[[\d.]+\]", match["preshared_key"]):
        raise ValueError(f"Missing key for {match['keyring']} {peer}")
    return match


def _key_row(line: str, keyring: str | None) -> IsakmpKeyEntry | None:
    if match := _CONTINUATION_RE.match(line):
        if keyring is None:
            raise ValueError(f"Missing keyring for {match[1]}")
    elif re.match(r"^\s+[\da-fA-F:]*:[\da-fA-F:]+\s+/", line):
        raise ValueError(f"Invalid prefix for {line.split()[0]}")
    elif match := _named_key(line):
        keyring = match["keyring"]
    else:
        return None

    entry = IsakmpKeyEntry(
        keyring=keyring,
        hostname_or_address=match["hostname_or_address"],
        preshared_key=match["preshared_key"],
    )
    if (mask := match["mask"]) and not is_unset(mask):
        if not re.fullmatch(r"[\d.]+", mask):
            raise ValueError(
                f"Invalid mask for {keyring} {match['hostname_or_address']}"
            )
        entry["mask"] = mask
    return entry


@register(OS.CISCO_IOSXE, "show crypto isakmp key")
class ShowCryptoIsakmpKeyParser(
    BaseParser[ShowCryptoIsakmpKeyResult, "ShowCryptoIsakmpKeyResultWithNulls"]
):
    """Parser for 'show crypto isakmp key' on Cisco IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoIsakmpKeyResult:
        """Parse 'show crypto isakmp key' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed structure with a ``keys`` mapping of keyring name to a
            nested mapping of hostname-or-address to entry. When no
            preshared keys are configured the mapping is empty.

        Raises:
            ValueError: If the expected column-header line is not present
                in the output (indicates the input is not from this
                command).
        """
        rows = iter(output.splitlines())
        header = next((m for line in rows if (m := _HEADER_RE.match(line))), None)
        if not header:
            raise ValueError(
                "Expected 'Keyring  Hostname/Address  Preshared Key' header"
            )

        keys: dict[str, dict[str, IsakmpKeyEntry]] = {}
        keyring = None
        column = header.start("peer")
        wrapped = ""
        for line in rows:
            if _HEADER_RE.match(line):
                keyring = None
                wrapped = ""
                continue
            if len(line) >= column and re.fullmatch(r"\S+", line):
                wrapped = line
                continue
            line = _align_keyring(line, column, wrapped)
            wrapped = ""
            if not (entry := _key_row(line, keyring)):
                continue
            keyring = entry["keyring"]
            peer = entry["hostname_or_address"]
            if "mask" in entry:
                peer += "/" + entry["mask"]
            ring = keys.setdefault(keyring, {})
            if peer in ring:
                raise ValueError(f"Duplicate peer {peer} in keyring {keyring}")
            ring[peer] = entry
        return {"keys": keys}
