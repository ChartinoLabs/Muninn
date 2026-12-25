"""Parser for 'show esmc detail' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_esmc_detail import ShowEsmcDetailResultWithNulls

SettingLabel = Annotated[str, SchemaDoc("ESMC administrative setting label.")]
StatusLabel = Annotated[str, SchemaDoc("ESMC operational status field label.")]


class EsmcInterfaceDetail(TypedDict):
    """ESMC detail for one interface."""

    name: str
    administrative_configurations: NotRequired[dict[SettingLabel, str]]
    operational_status: NotRequired[dict[StatusLabel, str]]


class ShowEsmcDetailResult(TypedDict):
    """Schema for 'show esmc detail' parsed output."""

    interfaces: dict[InterfaceName, EsmcInterfaceDetail]


_IF_RE = re.compile(r"^Interface:\s+(.+)$")
_KV_RE = re.compile(r"^\s{2}(.+?):\s+(.*)$")


def _flush_block(
    name: str | None,
    admin: dict[str, str] | None,
    oper: dict[str, str] | None,
    out: dict[str, EsmcInterfaceDetail],
) -> None:
    if name:
        entry = EsmcInterfaceDetail(name=name)
        if admin is not None:
            entry["administrative_configurations"] = admin.copy()
        if oper is not None:
            entry["operational_status"] = oper.copy()
        out[name] = entry


def _esmc_store_kv(
    subsection: Literal["admin", "oper"] | None,
    current_name: str | None,
    admin: dict[str, str] | None,
    oper: dict[str, str] | None,
    k: str,
    v: str,
) -> None:
    if not subsection or not current_name:
        return
    if v == "-":
        return
    if subsection == "admin" and admin is not None:
        admin[k] = v
    elif subsection == "oper" and oper is not None:
        oper[k] = v


def _parse_esmc_detail(output: str) -> ShowEsmcDetailResult:
    interfaces: dict[str, EsmcInterfaceDetail] = {}
    current_name: str | None = None
    admin: dict[str, str] | None = None
    oper: dict[str, str] | None = None
    subsection: Literal["admin", "oper"] | None = None
    for line in output.splitlines():
        im = _IF_RE.match(line.rstrip())
        if im:
            _flush_block(current_name, admin, oper, interfaces)
            current_name = im.group(1).strip()
            admin = None
            oper = None
            subsection = None
            continue
        if "Administrative configurations:" in line:
            subsection = "admin"
            if admin is None:
                admin = {}
            continue
        if "Operational status:" in line:
            subsection = "oper"
            if oper is None:
                oper = {}
            continue
        km = _KV_RE.match(line.rstrip())
        if km:
            _esmc_store_kv(
                subsection,
                current_name,
                admin,
                oper,
                km.group(1).strip(),
                km.group(2).strip(),
            )
    _flush_block(current_name, admin, oper, interfaces)
    if not interfaces:
        msg = "No ESMC interface detail parsed"
        raise ValueError(msg)
    return {"interfaces": interfaces}


@register(
    OS.CISCO_IOSXE,
    rf"show esmc interface (?P<interface>(?!.*\|){INTERFACE_ARGUMENT}) detail",
    doc_template="show esmc interface <interface> detail",
)
@register(OS.CISCO_IOSXE, "show esmc detail")
class ShowEsmcDetailParser(
    BaseParser[ShowEsmcDetailResult, "ShowEsmcDetailResultWithNulls"]
):
    """Parser for 'show esmc detail' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowEsmcDetailResult:
        """Parse 'show esmc detail' output."""
        return _parse_esmc_detail(output)
