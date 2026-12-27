"""Parse Huawei VRP 'display license verbose' output."""

import re
from itertools import pairwise
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_vrp._vrp_fields import blocks, fields, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_license_verbose import (
        DisplayLicenseVerboseResultWithNulls,
    )

FeatureName = Annotated[str, SchemaDoc("Licensed feature name.")]
ItemName = Annotated[str, SchemaDoc("License item name.")]


class Item(TypedDict, total=False):
    """Individual licensed item and usage."""

    sale_name: str
    item_type: str
    control_value: int
    used_value: int
    item_state: str
    item_expired_date: str
    item_trial_days: int
    description: str


class Feature(TypedDict, total=False):
    """Feature authorization and licensed items."""

    authorize_type: str
    expired_date: str
    trial_days: int
    items: dict[ItemName, Item]


class DisplayLicenseVerboseResult(TypedDict, total=False):
    """License identity, product details and authorized features."""

    active_license: str
    license_state: str
    revoke_ticket: str
    license_mode: str
    product_name: str
    product_version: str
    license_file_esn: str
    license_serial_no: str
    creator: str
    created_time: str
    country: str
    custom: str
    office: str
    features: dict[FeatureName, Feature]


_LICENSE = {
    "Active license": "active_license",
    "License state": "license_state",
    "Revoke ticket": "revoke_ticket",
    "License mode": "license_mode",
    "Product name": "product_name",
    "Product version": "product_version",
    "License file ESN": "license_file_esn",
    "License Serial No": "license_serial_no",
    "Creator": "creator",
    "Created Time": "created_time",
    "Country": "country",
    "Custom": "custom",
    "Office": "office",
}
_FEATURE = {
    "Authorize type": "authorize_type",
    "Expired date": "expired_date",
    "Trial days": "trial_days",
}
_ITEM = {
    "Sale name": "sale_name",
    "Item name": "item_name",
    "Item type": "item_type",
    "Control value": "control_value",
    "Used value": "used_value",
    "Item state": "item_state",
    "Item expired date": "item_expired_date",
    "Item trial days": "item_trial_days",
    "Description": "description",
}


def _feature(rows: list[str]) -> Feature:
    # A sale label, when present, belongs to the following item.
    labels = [row.partition(":")[0].strip() for row in rows]
    starts = [
        i
        for i, label in enumerate(labels)
        if label == "Sale name"
        or (label == "Item name" and (not i or labels[i - 1] != "Sale name"))
    ]
    starts.append(len(rows))
    feature = cast(
        Feature, fields(rows[: starts[0]], _FEATURE, numbers=("trial_days",))
    )
    for start, end in pairwise(starts):
        data = rows[start:end]
        values = fields(
            data,
            _ITEM,
            numbers=("control_value", "used_value", "item_trial_days"),
        )
        if "item_name" not in values:
            raise ValueError(f"Missing item name: {data[0]}")
        name = str(values.pop("item_name"))
        insert(
            feature.setdefault("items", {}),
            name,
            cast(Item, values),
            f"Item name: {name}",
        )
    return feature


@register(OS.HUAWEI_VRP, "display license verbose")
class DisplayLicenseVerboseParser(
    BaseParser[DisplayLicenseVerboseResult, "DisplayLicenseVerboseResultWithNulls"]
):
    """Parse 'display license verbose'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplayLicenseVerboseResult:
        """Read the reported license verbose data."""
        rows = lines(output)
        heading = re.compile(r"Feature name\s*:\s*(.+)")
        start = next(
            (i for i, row in enumerate(rows) if heading.fullmatch(row)), len(rows)
        )
        result = cast(DisplayLicenseVerboseResult, fields(rows[:start], _LICENSE))
        for header, data in blocks(rows[start:], heading):
            insert(
                result.setdefault("features", {}), header[1], _feature(data), header[0]
            )
        if not result:
            raise ValueError("Missing license information")
        return result
