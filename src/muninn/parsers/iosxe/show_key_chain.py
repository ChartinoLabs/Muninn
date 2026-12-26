"""Parse IOS-XE 'show key chain' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_key_chain import KeyChainResultWithNulls


MktField = Annotated[str, SchemaDoc("TCP master key tuple field, such as `send_id`.")]
KeyId = Annotated[
    str, SchemaDoc("Key identifier as printed, including any leading zeros.")
]
ChainName = Annotated[str, SchemaDoc("Key chain name.")]


class Lifetime(TypedDict):
    """Key validity window."""

    start: str
    end: str
    valid_now: NotRequired[bool]


class Key(TypedDict):
    """Key material and lifetime information."""

    text: str
    cryptographic_algorithm: NotRequired[str]
    lifetime: NotRequired[Lifetime]
    accept_lifetime: NotRequired[Lifetime]
    send_lifetime: NotRequired[Lifetime]
    send_id: NotRequired[int]
    recv_id: NotRequired[int]
    include_tcp_options: NotRequired[bool]
    accept_ao_mismatch: NotRequired[bool]
    mkt: NotRequired[dict[MktField, int | bool]]


class KeyChain(TypedDict):
    """Chain properties and named keys."""

    type: NotRequired[str]
    preferred_mkt_id: NotRequired[int]
    keys: NotRequired[dict[KeyId, Key]]


class KeyChainResult(TypedDict):
    """Key chains by name."""

    key_chains: dict[ChainName, KeyChain]


_LIFETIME = re.compile(
    r"(?:(accept|send) )?lifetime \(([^)]+)\) - \(([^)]+)\)( \[valid now\])?"
)
_KEY = re.compile(r'key (\S+) -- text "(.*)"')


def _parse_key(line: str) -> tuple[str, Key]:
    m = _KEY.fullmatch(line)
    if not m:
        raise ValueError("Malformed key entry")
    return m[1], {"text": m[2]}


def _key_field(line: str, key: Key) -> None:
    if line.startswith("cryptographic-algorithm: "):
        key["cryptographic_algorithm"] = line.removeprefix("cryptographic-algorithm: ")
    elif match := _LIFETIME.fullmatch(line):
        lifetime: Lifetime = {"start": match[2], "end": match[3]}
        if match[4]:
            lifetime["valid_now"] = True
        if match[1] == "accept":
            key["accept_lifetime"] = lifetime
        elif match[1] == "send":
            key["send_lifetime"] = lifetime
        else:
            key["lifetime"] = lifetime
    elif line.startswith(("accept lifetime ", "send lifetime ", "lifetime ")):
        raise ValueError(f"Invalid key lifetime: {line}")
    else:
        _tcp_field(line, key)


def _tcp_field(line: str, key: Key) -> None:
    if line.startswith("send-id - "):
        key["send_id"] = int(line.split()[-1])
    elif line.startswith("recv-id - "):
        key["recv_id"] = int(line.split()[-1])
    elif line == "include-tcp-options":
        key["include_tcp_options"] = True
    elif line == "accept-ao-mismatch":
        key["accept_ao_mismatch"] = True
    elif line.startswith("MKT "):
        name, value = line[4:].split(" - ")
        field = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
        key.setdefault("mkt", {})[field] = (
            value == "true" if value in {"true", "false"} else int(value)
        )


@register(OS.CISCO_IOS, "show key chain")
@register(OS.CISCO_IOSXE, "show key chain")
class ShowKeyChainParser(BaseParser[KeyChainResult, "KeyChainResultWithNulls"]):
    """Parse key chains, including MacSEC and TCP chains."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> KeyChainResult:
        """Keep key identifiers and quoted text exactly as printed."""
        chains: dict[str, KeyChain] = {}
        chain: KeyChain | None = None
        key: Key | None = None
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Key-chain "):
                m = re.fullmatch(r"Key-chain (\S+):", line)
                if not m:
                    raise ValueError("Malformed key chain header")
                chain = {}
                chains[m[1]] = chain
                key = None
            elif chain is None:
                continue
            elif re.fullmatch(
                r"[\w-]+ key chain", line
            ) and not line.lower().startswith("show "):
                chain["type"] = line.removesuffix(" key chain")
            elif line.startswith("Preferred MKT id - "):
                chain["preferred_mkt_id"] = int(line.split()[-1])
            elif re.match(r"key \S+ --", line):
                key_id, key = _parse_key(line)
                chain.setdefault("keys", {})[key_id] = key
            elif key is not None:
                _key_field(line, key)
        if not chains:
            raise ValueError("No key chains")
        return {"key_chains": chains}
