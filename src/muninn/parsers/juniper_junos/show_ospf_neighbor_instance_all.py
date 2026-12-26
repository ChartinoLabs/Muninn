"""Parse Junos show ospf neighbor instance all output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    LocalInterface,
    NeighborAddress,
    NeighborRouterId,
)
from muninn.tags import ParserTag

from ._ospf import InstanceName, insert, lines
from .show_ospf_neighbor_detail import NeighborDetail, neighbor_rows

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ospf_neighbor_instance_all import (
        ShowOspfNeighborInstanceAllResultWithNulls,
    )


class NeighborRealm(TypedDict):
    """Parallel adjacencies in one OSPF3 realm."""

    neighbors: dict[NeighborRouterId, dict[LocalInterface, NeighborDetail]]


class NeighborInstance(TypedDict):
    """Neighbors directly under an instance or grouped by OSPF3 realm."""

    neighbors: NotRequired[dict[NeighborAddress, NeighborDetail]]
    realms: NotRequired[dict[AddressFamily, NeighborRealm]]


class ShowOspfNeighborInstanceAllResult(TypedDict):
    """Neighbor tables keyed by routing instance."""

    instances: dict[InstanceName, NeighborInstance]


def _table(instance: NeighborInstance, realm: str | None, rows: list[str]) -> None:
    if realm is None:
        for line, entry in neighbor_rows(rows):
            if "address" not in entry:
                raise ValueError(f"Missing OSPF3 realm for {line}")
            insert(instance.setdefault("neighbors", {}), entry["address"], entry, line)
    else:
        table = NeighborRealm(neighbors={})
        insert(instance.setdefault("realms", {}), realm, table, realm)
        for line, entry in neighbor_rows(rows):
            links = table["neighbors"].setdefault(entry["neighbor_id"], {})
            insert(links, entry["interface"], entry, line)


@register(OS.JUNIPER_JUNOS, "show ospf3 neighbor instance all")
@register(OS.JUNIPER_JUNOS, "show ospf neighbor instance all")
class ShowOspfNeighborInstanceAllParser(
    BaseParser[
        ShowOspfNeighborInstanceAllResult, "ShowOspfNeighborInstanceAllResultWithNulls"
    ]
):
    """Parse all OSPF routing instances and their neighbor tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfNeighborInstanceAllResult:
        """Keep instance and realm boundaries around individual tables."""
        instances: dict[str, NeighborInstance] = {}
        instance = None
        realm = None
        rows: list[str] = []
        for line in lines(output):
            match = re.fullmatch(r"(Instance|Realm):\s+(\S+)", line)
            if instance is None and not line.startswith("Instance: "):
                raise ValueError(f"Expected OSPF instance: {line}")
            if not match:
                rows.append(line)
                continue
            if instance is not None and (
                realm is not None or match[1] == "Instance" or rows
            ):
                _table(instance, realm, rows)
                rows = []
            if match[1] == "Instance":
                instance = insert(instances, match[2], NeighborInstance(), line)
                realm = None
            else:
                realm = match[2]
        if instance is None:
            raise ValueError("No OSPF instances found")
        _table(instance, realm, rows)
        return {"instances": instances}
