"""Parser for 'show sdwan tenant-summary' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_tenant_summary import (
        ShowSdwanTenantSummaryResultWithNulls,
    )

OrganizationName = Annotated[str, SchemaDoc("Tenant organization name.")]


class SdwanTenantRow(TypedDict):
    """One tenant row."""

    org_name: str
    id: int
    uuid: str


class ShowSdwanTenantSummaryResult(TypedDict):
    """Schema for 'show sdwan tenant-summary' parsed output."""

    max_tenants: NotRequired[int]
    num_active_tenants: NotRequired[int]
    tenants: NotRequired[dict[OrganizationName, SdwanTenantRow]]


_MAX_RE = re.compile(r"^tenants-summary\s+max-tenants\s+(\d+)\s*$", re.I)
_ACTIVE_RE = re.compile(r"^tenants-summary\s+num-active-tenants\s+(\d+)\s*$", re.I)
_TENANT_ROW_RE = re.compile(
    r"^(?P<name>\S+)\s+(?P<tid>\d+)\s+(?P<uid>[0-9a-fA-F-]{36})\s*$"
)


def _parse_tenant_line(line: str) -> SdwanTenantRow | None:
    m = _TENANT_ROW_RE.match(line.strip())
    if not m:
        return None
    return SdwanTenantRow(
        org_name=m.group("name"),
        id=int(m.group("tid")),
        uuid=m.group("uid").lower(),
    )


class _SdwanTenantAcc:
    """Mutable state for SD-WAN tenant-summary parse."""

    __slots__ = ("max_t", "active", "tenants")

    def __init__(self) -> None:
        self.max_t: int | None = None
        self.active: int | None = None
        self.tenants: dict[str, SdwanTenantRow] = {}

    def feed(self, line: str) -> None:
        s = line.rstrip()
        if not s.strip():
            return
        mm = _MAX_RE.match(s.strip())
        if mm:
            self.max_t = int(mm.group(1))
            return
        ma = _ACTIVE_RE.match(s.strip())
        if ma:
            self.active = int(ma.group(1))
            return
        if "----" in s or s.upper().startswith("ORG NAME"):
            return
        row = _parse_tenant_line(s)
        if row:
            self.tenants[row["org_name"]] = row

    def result(self) -> ShowSdwanTenantSummaryResult:
        if not self.tenants and self.max_t is None and self.active is None:
            msg = "No SD-WAN tenant summary data"
            raise ValueError(msg)
        result = ShowSdwanTenantSummaryResult()
        if self.max_t is not None:
            result["max_tenants"] = self.max_t
        if self.active is not None:
            result["num_active_tenants"] = self.active
        if self.tenants or self.active == 0:
            result["tenants"] = self.tenants
        return result


def _parse_sdwan_tenant_summary(output: str) -> ShowSdwanTenantSummaryResult:
    acc = _SdwanTenantAcc()
    for line in output.splitlines():
        acc.feed(line)
    return acc.result()


@register(OS.CISCO_IOSXE, "show sdwan tenant-summary")
class ShowSdwanTenantSummaryParser(
    BaseParser[ShowSdwanTenantSummaryResult, "ShowSdwanTenantSummaryResultWithNulls"]
):
    """Parser for 'show sdwan tenant-summary' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanTenantSummaryResult:
        """Parse 'show sdwan tenant-summary' output."""
        return _parse_sdwan_tenant_summary(output)
