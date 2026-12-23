"""Parse IOS-XE crypto maps."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, SequenceNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_map import ShowCryptoMapResultWithNulls

TransformSetName = Annotated[str, SchemaDoc("IPsec transform set name.")]
MapName = Annotated[str, SchemaDoc("Crypto map name.")]


class CryptoMap(TypedDict):
    """One sequence in a named crypto map."""

    type: NotRequired[str]
    warning: NotRequired[str]
    peers: NotRequired[list[str]]
    ikev2_profile: NotRequired[str]
    access_list_ss_dynamic: NotRequired[bool | str]
    access_list: NotRequired[str]
    access_list_entries: NotRequired[list[str]]
    matching_address_list_set: NotRequired[bool]
    access_check_in: NotRequired[str]
    current_peer: NotRequired[str]
    lifetime_kilobytes: NotRequired[int]
    lifetime_seconds: NotRequired[int]
    dualstack: NotRequired[str]
    responder_only: NotRequired[str]
    pfs: NotRequired[str]
    mixed_mode: NotRequired[str]
    transform_sets: NotRequired[dict[TransformSetName, str]]
    interfaces: NotRequired[list[str]]


class ShowCryptoMapResult(TypedDict):
    """Maps by address family, name and sequence."""

    maps: dict[AddressFamily, dict[MapName, dict[SequenceNumber, CryptoMap]]]


_HEADER = re.compile(r'Crypto Map (IPv[46]) "([^"]+)" (\d+)(?: (\S+))?')
_LIFETIME = re.compile(r"Security association lifetime: (\d+) kilobytes/(\d+) seconds")
_ACCESS_LIST_ENTRY = re.compile(r"access-list\s+((?:permit|deny) .+)")
_TRANSFORM = re.compile(r"((?!%)\S+):\s+\{([^}]+)\}\s*,")


def _policy(line: str, entry: CryptoMap) -> None:
    if line == "Transform sets={":
        entry.setdefault("transform_sets", {})
    elif line.startswith("Security association lifetime:"):
        lifetime = _LIFETIME.fullmatch(line)
        if not lifetime:
            raise ValueError("Invalid security association lifetime")
        entry["lifetime_kilobytes"] = int(lifetime[1])
        entry["lifetime_seconds"] = int(lifetime[2])
    else:
        _access_list(line, entry)


def _access_list(line: str, entry: CryptoMap) -> None:
    if line.startswith("Access-List SS dynamic:"):
        value = line.partition(":")[2].strip()
        if not value:
            raise ValueError("Invalid dynamic access-list flag")
        if value.lower() in {"true", "false"}:
            entry["access_list_ss_dynamic"] = value.lower() == "true"
        elif value.lower() not in {"none", "n/a", "-"}:
            entry["access_list_ss_dynamic"] = value
    elif line == "No matching address list set.":
        entry["matching_address_list_set"] = False
    elif rule := _ACCESS_LIST_ENTRY.fullmatch(line):
        entry.setdefault("access_list_entries", []).append(rule[1])


_MapField = Literal[
    "dualstack",
    "responder_only",
    "pfs",
    "mixed_mode",
    "access_list",
    "access_check_in",
    "current_peer",
    "ikev2_profile",
]
_LABELS: dict[str, _MapField] = {
    "Dualstack (Y/N):": "dualstack",
    "Responder-Only (Y/N):": "responder_only",
    "PFS (Y/N):": "pfs",
    "Mixed-mode :": "mixed_mode",
    "Extended IP access list": "access_list",
    "Extended IP access check IN list": "access_check_in",
    "Current peer:": "current_peer",
    "IKEv2 Profile:": "ikev2_profile",
}


def _labelled_field(line: str, entry: CryptoMap) -> bool:
    for label, key in _LABELS.items():
        if line == label:
            raise ValueError(f"Missing crypto map value for {label}")
        if line.startswith(label + " "):
            value = line[len(label) :].strip()
            if value.lower() not in {"none", "-", "n/a"}:
                entry[key] = value
            return True
    return False


def _fields(line: str, entry: CryptoMap) -> None:
    # SD-WAN tunnels use an access list without a name.
    if line == "Extended IP access list" or _labelled_field(line, entry):
        return
    if line.startswith("WARNING: "):
        entry["warning"] = line.removeprefix("WARNING: ")
    elif line.startswith("(missing ") and "warning" in entry:
        entry["warning"] += " " + line
    elif line.startswith("Peer ="):
        peer = line.removeprefix("Peer =").strip()
        if not peer:
            raise ValueError("Missing crypto map peer")
        peers = entry.setdefault("peers", [])
        if peer.lower() not in {"none", "-", "n/a"}:
            peers.append(peer)
    elif transform := _TRANSFORM.fullmatch(line):
        name, algorithms = transform[1], transform[2].strip()
        sets = entry.setdefault("transform_sets", {})
        if not algorithms or name in sets:
            raise ValueError("Empty or duplicate crypto transform set")
        sets[name] = algorithms
    elif re.match(r"(?!%)\S+:\s+\{", line):
        raise ValueError("Malformed crypto transform set")
    else:
        _policy(line, entry)


@register(OS.CISCO_IOSXE, "show crypto map")
class ShowCryptoMapParser(
    BaseParser[ShowCryptoMapResult, "ShowCryptoMapResultWithNulls"]
):
    """Parse crypto maps and interface bindings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VPN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoMapResult:
        """Collect crypto map sequences."""
        result = ShowCryptoMapResult(maps={})
        entry = None
        interfaces = False
        for line in map(str.strip, output.splitlines()):
            if line.startswith("Crypto Map "):
                header = _HEADER.fullmatch(line)
                if not header:
                    raise ValueError("Invalid crypto map header")
                sequences = (
                    result["maps"].setdefault(header[1], {}).setdefault(header[2], {})
                )
                if header[3] in sequences:
                    raise ValueError("Duplicate crypto map sequence")
                entry = CryptoMap(type=header[4]) if header[4] else CryptoMap()
                sequences[header[3]] = entry
                interfaces = False
            elif line.startswith("Interfaces using crypto map "):
                if entry is not None:
                    entry.setdefault("interfaces", [])
                interfaces = True
            elif entry is not None:
                if interfaces and INTERFACE_NAME_RE.fullmatch(line):
                    entry["interfaces"].append(
                        canonical_interface_name(line, os=OS.CISCO_IOSXE)
                    )
                else:
                    _fields(line, entry)
        if not result["maps"]:
            raise ValueError("No crypto maps found")
        return result
