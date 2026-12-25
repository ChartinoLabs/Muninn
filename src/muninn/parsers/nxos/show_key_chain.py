"""Parse NX-OS 'show key chain' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_key_chain import ShowKeyChainResultWithNulls

ChainName = Annotated[str, SchemaDoc("Key chain name.")]
KeyId = Annotated[str, SchemaDoc("Key identifier within the chain.")]


class Key(TypedDict):
    """Text format, algorithm, and send lifetime of a key."""

    text_type: NotRequired[int]
    text: NotRequired[str]
    cryptographic_algorithm: NotRequired[str]
    send_lifetime: NotRequired[str]
    send_status: NotRequired[str]


class KeyChain(TypedDict):
    """Keys belonging to a chain."""

    type: str
    keys: NotRequired[dict[KeyId, Key]]
    youngest_active_send_key: NotRequired[str]


class ShowKeyChainResult(TypedDict):
    """Key chains by name."""

    key_chains: dict[ChainName, KeyChain]


def _key(row: re.Match[str]) -> Key:
    key: Key = {}
    if not placeholder(row[2]):
        if not row[2].isdecimal():
            raise ValueError(f"Invalid key text type: {row[0]}")
        key["text_type"] = int(row[2])
    if row[3] and row[3] != "*****":
        key["text"] = row[3]
    return key


def _detail(key: Key | None, line: str) -> None:
    if key is None:
        raise ValueError(f"Missing key for {line}")
    if algorithm := re.fullmatch(r"cryptographic-algorithm (\S+)", line):
        if "cryptographic_algorithm" in key:
            raise ValueError(f"Duplicate key algorithm: {line}")
        key["cryptographic_algorithm"] = algorithm[1]
    elif lifetime := re.fullmatch(r"send lifetime \((.+)\) \[(.+)\]", line):
        if "send_lifetime" in key:
            raise ValueError(f"Duplicate key lifetime: {line}")
        key["send_lifetime"] = lifetime[1]
        key["send_status"] = lifetime[2]
    else:
        raise ValueError(f"Invalid key detail: {line}")


@register(
    OS.CISCO_NXOS,
    r"show key chain (?P<name>[^\s|]+) mode decrypt",
    doc_template="show key chain <name> mode decrypt",
)
@register(
    OS.CISCO_NXOS,
    r"show key chain (?P<name>(?!detail$|mode$)[^\s|]+)",
    doc_template="show key chain <name>",
)
@register(OS.CISCO_NXOS, "show key chain mode decrypt")
@register(OS.CISCO_NXOS, "show key chain detail")
@register(OS.CISCO_NXOS, "show key chain")
class ShowKeyChainParser(BaseParser[ShowKeyChainResult, "ShowKeyChainResultWithNulls"]):
    """Parse 'show key chain'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.MACSEC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowKeyChainResult:
        """Read the CLI output."""
        chains: dict[str, KeyChain] = {}
        chain: KeyChain | None = None
        key: Key | None = None
        for line in lines(output, r"show key chain(?: \S+)?(?: mode decrypt)?"):
            if header := re.fullmatch(r"Key-Chain (\S+) (\S+)", line):
                chain = {"type": header[2]}
                insert(chains, header[1], chain, line)
                key = None
            elif chain is None:
                raise ValueError(f"Missing key chain for {line}")
            elif row := re.fullmatch(r'Key (\S+) -- text (\S+) "(.*)"', line):
                key = _key(row)
                insert(chain.setdefault("keys", {}), row[1], key, line)
            elif youngest := re.fullmatch(r"youngest active send key: (\S+)", line):
                if "youngest_active_send_key" in chain:
                    raise ValueError(f"Duplicate youngest key: {line}")
                if not placeholder(youngest[1]):
                    chain["youngest_active_send_key"] = youngest[1]
                key = None
            else:
                _detail(key, line)
        if not chains:
            raise ValueError("No key chains found")
        return {"key_chains": chains}
