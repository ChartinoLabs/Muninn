"""Pydantic models of parser results.

Each module here mirrors one in ``muninn.parsers`` and is generated from the
parser's TypedDict. Fields the device did not report are ``None`` instead of
missing.
"""

from pydantic import BaseModel, ConfigDict


class MuninnModel(BaseModel):
    """Base of every generated model.

    Parsers already return the final types, so a value that does not match the
    schema is a parser bug and raises instead of being converted or dropped.
    """

    model_config = ConfigDict(extra="forbid", strict=True, protected_namespaces=())
