import json
from threading import Lock
from typing import Any

from moto.core.exceptions import JsonRESTError
from moto.glue.responses import GlueResponse


def refuse_old_versions() -> None:
    """As AWS documents it for `VersionId` of `UpdateTable`. `moto` ignores the version."""
    update_table, one_at_a_time = GlueResponse.update_table, Lock()

    def update_if_current(self: GlueResponse) -> Any:
        request = json.loads(self.body)
        with one_at_a_time:
            table = self.glue_backend.get_table(
                request["DatabaseName"], request["TableInput"]["Name"]
            )
            current = table.as_dict()["VersionId"]
            if request.get("VersionId", current) != current:
                raise JsonRESTError("ConcurrentModificationException", "not the current version")
            return update_table(self)

    GlueResponse.update_table = update_if_current  # type: ignore[method-assign]
