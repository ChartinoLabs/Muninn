"""Parse OneAccess OneOS 'show product-info-area' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import insert, lines, present, require
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_product_info_area import (
        ShowProductInfoAreaResultWithNulls,
    )

ProductKey = Annotated[
    str, SchemaDoc("Product info area key, including numbered MAC labels.")
]


class ShowProductInfoAreaResult(TypedDict):
    """Product information by printed key."""

    product_info: dict[ProductKey, str]


@register(OS.ONEACCESS_ONEOS, "show product-info-area")
class ShowProductInfoAreaParser(
    BaseParser[ShowProductInfoAreaResult, "ShowProductInfoAreaResultWithNulls"]
):
    """Parse 'show product-info-area'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INVENTORY})

    @classmethod
    def parse(cls, output: str) -> ShowProductInfoAreaResult:
        """Read product information by printed key."""
        rows = [
            r for r in lines(output, cls.command) if not re.fullmatch(r"\+[-+]+\+", r)
        ]
        if len(rows) < 3:
            raise ValueError(f"Missing product data: {rows}")
        require(r"\|\s*Product Info Area\s*\|", rows[0])
        require(r"\|\s*Key\s*\|\s*Value\s*\|", rows[1])
        result = ShowProductInfoAreaResult(product_info={})
        for row in rows[2:]:
            m = require(r"\|\s*([^|]+?)\s*\|\s*([^|]*?)\s*\|", row)
            if present(m[2]):
                key = {
                    "Product name": "Product Name",
                    "Commercial name": "Commercial Name",
                }.get(m[1], m[1])
                insert(result["product_info"], key, m[2], row)
        return result
