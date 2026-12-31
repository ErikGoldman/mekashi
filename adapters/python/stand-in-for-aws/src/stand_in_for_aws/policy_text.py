import json
from typing import Any

from moto.sqs.models import SQSBackend

_POLICY = "RedrivePolicy"


def write_policies_without_spaces() -> None:
    """As AWS does. OpenTofu compares the text, and would find a change where there is none."""
    get_attributes = SQSBackend.get_queue_attributes

    def compact(self: SQSBackend, queue_name: str, attribute_names: list[str]) -> dict[str, Any]:
        attributes = get_attributes(self, queue_name, attribute_names)
        policy = attributes.get(_POLICY)
        if policy is not None:
            attributes[_POLICY] = json.dumps(json.loads(policy), separators=(",", ":"))
        return attributes

    SQSBackend.get_queue_attributes = compact  # type: ignore[method-assign]
