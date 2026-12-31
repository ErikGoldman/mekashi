"""`moto` can check the policies of a role, but for most services it does not say which table or
secret a call is about. Then it refuses every policy that names one.

A test switches the checks on with `POST /moto-api/reset-auth` and the body `0`.
"""

import json

from moto.core.responses import BaseResponse
from moto.dynamodb.responses import DynamoHandler
from moto.ecs.responses import EC2ContainerServiceResponse
from moto.glue.responses import GlueResponse
from moto.iam.access_control import IAMRequestBase
from moto.secretsmanager.responses import SecretsManagerResponse
from moto.sqs.responses import SQSResponse


def name_resources() -> None:
    _print_refusals()
    # It calculates another signature than S3 clients do for some uploads.
    IAMRequestBase.check_signature = lambda self: None  # type: ignore[method-assign]
    DynamoHandler._determine_resource = _table  # type: ignore[attr-defined]
    EC2ContainerServiceResponse._determine_resource = _program  # type: ignore[attr-defined]
    GlueResponse._determine_resource = _catalog_entry  # type: ignore[attr-defined]
    SecretsManagerResponse._determine_resource = _secret  # type: ignore[attr-defined]
    SQSResponse._determine_resource = _queue  # type: ignore[assignment, method-assign]
    SQSResponse._get_iam_action = _action_without_batch  # type: ignore[assignment, method-assign]


def _print_refusals() -> None:
    check = IAMRequestBase.check_action_permitted

    def check_and_print(self: IAMRequestBase, resource: str) -> None:
        try:
            check(self, resource)
        except Exception:
            print(f"refused: {self._access_key.arn} {self._action} {resource}", flush=True)
            raise

    IAMRequestBase.check_action_permitted = check_and_print  # type: ignore[method-assign]


def _arn(response: BaseResponse, service: str, resource: str) -> str:
    return f"arn:aws:{service}:{response.region}:{response.current_account}:{resource}"


def _table(response: DynamoHandler) -> str:
    """No call of ours is about several tables."""
    request = response.body
    [table] = request.get("RequestItems", [request.get("TableName", "*")])
    return _arn(response, "dynamodb", f"table/{table}")


def _program(response: BaseResponse) -> str:
    """No call of ours is about several services."""
    request = json.loads(response.body)
    [service] = request.get("services", [request.get("service", "*")])
    return _arn(response, "ecs", f"service/{request.get('cluster', '*')}/{service}")


def _catalog_entry(response: BaseResponse) -> str:
    """AWS wants rights for the catalog and the database too. Only the narrowest is checked here."""
    request = json.loads(response.body)
    database = request.get("DatabaseName", request.get("Name", "*"))
    table = request.get("TableInput", request).get("Name")
    if "DatabaseName" in request and table is not None:
        return _arn(response, "glue", f"table/{database}/{table}")
    return _arn(response, "glue", f"database/{database}")


def _secret(response: BaseResponse) -> str:
    """AWS adds six characters to the name."""
    request = json.loads(response.body)
    return _arn(response, "secretsmanager", f"secret:{request.get('SecretId', '*')}-abcdef")


def _queue(response: SQSResponse) -> str:
    """`moto` lacks it when somebody asks for the address of a queue."""
    name = response._get_param("QueueName") or response._get_queue_name()
    return _arn(response, "sqs", name)


def _action_without_batch(response: BaseResponse) -> str:
    """AWS has no separate rights for the calls with several messages."""
    return response._get_action().removesuffix("Batch")
