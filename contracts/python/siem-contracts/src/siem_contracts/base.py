from typing import Any, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    SerializerFunctionWrapHandler,
    ValidationInfo,
    model_serializer,
    model_validator,
)


class ContractModel(BaseModel):
    """Base of every generated record. Unknown fields are ignored, so optional ones can be added."""

    model_config = ConfigDict(frozen=True)

    def to_json(self) -> str:
        """Serializes for a queue, table or blob. Optional fields that are not set are left out."""
        return self.model_dump_json()

    @classmethod
    def from_json(cls, text: str | bytes) -> Self:
        return cls.model_validate_json(text, strict=True)

    @model_serializer(mode="wrap")
    def _leave_out_missing_fields(self, serialize: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """Keeps a null in open data, such as an OCSF attribute. exclude_none would drop it."""
        declared = type(self).model_fields
        return {
            name: value
            for name, value in serialize(self).items()
            if value is not None or name not in declared
        }

    @model_validator(mode="after")
    def _reject_null_in_json(self, info: ValidationInfo) -> Self:
        """The schemas leave an optional field out and never set it to null.

        Python code can still pass None for a field it does not set.
        """
        if info.mode == "json":
            for name in type(self).model_fields.keys() & self.model_fields_set:
                if getattr(self, name) is None:
                    raise ValueError(f"{name} is null, but must be left out")
        return self
