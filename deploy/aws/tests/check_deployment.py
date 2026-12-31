"""Deploys to a stand-in for AWS, and runs every service there with nothing but its own rights.

`make check-deployment` starts it. It is no part of `make check`, because it needs OpenTofu and its
provider for AWS.
"""

import json
import os
import re
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

import boto3
import pytest
from pyiceberg.catalog.glue import GlueCatalog
from pyiceberg.exceptions import NoSuchTableError

REPOSITORY = Path(__file__).parents[3]
MODULE = REPOSITORY / "deploy/aws"
PROGRAM = REPOSITORY / "target/debug/aws-pipeline"
REGION = "us-east-1"
TIME_LIMIT_SECONDS = 120
# The endpoint stores such a body as a file.
TOO_LARGE_FOR_A_MESSAGE = b" " * 1024 * 1024
# A new installation has no alert channel and no model yet.
EXPECTED_WARNINGS = ("no alert channel is enabled", "No model that is assigned to")
VARIABLES = {
    "name": "siem-test",
    "region": REGION,
    "image": f"example.com/siem@sha256:{'0' * 64}",
    "allowed_senders": ["192.0.2.0/24"],
    "operator_emails": ["operator@example.com"],
    "delete_data_on_destroy": True,
}
# Names of buckets are no host names on this machine, and `moto` forgets the tags of a new bucket.
OVERRIDE = """
provider "aws" {
  s3_use_path_style = true
  default_tags {
    tags = {}
  }
}
"""
STAGES_AND_JOBS = re.compile(r"\[possible values: ([^\]]+)\]")
LOG_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")


@dataclass(frozen=True)
class Aws:
    """The stand-in, as somebody with these keys sees it."""

    url: str
    keys: dict[str, str]

    @property
    def environment(self) -> dict[str, str]:
        return {
            "PATH": os.environ["PATH"],
            "HOME": os.environ["HOME"],
            "AWS_ENDPOINT_URL": self.url,
            # The provider puts the number of the account before it, so it cannot be local.
            "AWS_ENDPOINT_URL_S3_CONTROL": f"http://s3-control.{REGION}.amazonaws.com",
            "AWS_REGION": REGION,
            "AWS_EC2_METADATA_DISABLED": "true",
            # Other addresses lead to the stand-in or nowhere, so nothing can reach AWS itself.
            "HTTP_PROXY": self.url,
            "HTTPS_PROXY": "http://127.0.0.1:9",
            "NO_PROXY": "127.0.0.1",
            **self.keys,
        }

    def client(self, service: str) -> Any:
        return boto3.client(
            service,
            endpoint_url=self.url,
            region_name=REGION,
            aws_access_key_id=self.keys["AWS_ACCESS_KEY_ID"],
            aws_secret_access_key=self.keys["AWS_SECRET_ACCESS_KEY"],
            aws_session_token=self.keys.get("AWS_SESSION_TOKEN"),
        )

    def with_role(self, arn: str) -> "Aws":
        found = self.client("sts").assume_role(RoleArn=arn, RoleSessionName="test")["Credentials"]
        keys = {
            "AWS_ACCESS_KEY_ID": found["AccessKeyId"],
            "AWS_SECRET_ACCESS_KEY": found["SecretAccessKey"],
            "AWS_SESSION_TOKEN": found["SessionToken"],
        }
        return Aws(self.url, keys)

    def check_permissions_from_now_on(self) -> None:
        after_requests = Request(
            f"{self.url}/moto-api/reset-auth", data=b"0", headers={"Content-Type": "text/plain"}
        )
        urlopen(after_requests).close()


@pytest.fixture
def aws(tmp_path: Path) -> Iterator[Aws]:
    """The keys belong to a person who may do everything."""
    port = _free_port()
    with (tmp_path / "stand-in.log").open("w") as log:
        process = subprocess.Popen(
            [REPOSITORY / ".venv/bin/stand-in-for-aws", "--port", str(port)], stdout=log, stderr=log
        )
        try:
            url = f"http://127.0.0.1:{port}"
            _wait_until(lambda: _answers(f"{url}/moto-api/"))
            yield _administrator(url)
        finally:
            process.terminate()
            process.wait()


def _administrator(url: str) -> Aws:
    anybody = Aws(url, {"AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test"})
    iam = anybody.client("iam")
    everything = {"Version": "2012-10-17", "Statement": [_allow("*")]}
    iam.create_user(UserName="administrator")
    iam.put_user_policy(
        UserName="administrator", PolicyName="everything", PolicyDocument=json.dumps(everything)
    )
    key = iam.create_access_key(UserName="administrator")["AccessKey"]
    keys = {
        "AWS_ACCESS_KEY_ID": key["AccessKeyId"],
        "AWS_SECRET_ACCESS_KEY": key["SecretAccessKey"],
    }
    return Aws(url, keys)


def _allow(action: str) -> dict[str, str]:
    return {"Effect": "Allow", "Action": action, "Resource": "*"}


class Deployment:
    def __init__(self, folder: Path, aws: Aws) -> None:
        self.folder = folder
        self.environment = {**os.environ, **aws.environment}
        folder.mkdir()
        for file in (*MODULE.glob("*.tf"), MODULE / ".terraform.lock.hcl"):
            shutil.copy(file, folder)
        (folder / "stand_in_override.tf").write_text(OVERRIDE)
        certificate = aws.client("acm").request_certificate(DomainName="logs.example.com")
        variables = {**VARIABLES, "certificate_arn": certificate["CertificateArn"]}
        (folder / "test.auto.tfvars.json").write_text(json.dumps(variables))
        # The only step that needs the internet, for the provider.
        subprocess.run(
            ["tofu", "init", "-input=false", "-no-color", "-lockfile=readonly"],
            cwd=folder,
            check=True,
        )

    def tofu(self, *arguments: str) -> str:
        done = subprocess.run(
            ["tofu", *arguments, "-no-color"],
            cwd=self.folder,
            env=self.environment,
            capture_output=True,
            text=True,
        )
        assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-5000:]
        return done.stdout

    def resources(self, kind: str) -> dict[str, dict[str, Any]]:
        """By the key in `for_each`."""
        state = json.loads(self.tofu("show", "-json"))
        return {
            resource.get("index", ""): resource["values"]
            for resource in state["values"]["root_module"]["resources"]
            if resource["type"] == kind and resource["mode"] == "managed"
        }


@dataclass(frozen=True)
class Service:
    name: str
    command: list[str]
    settings: dict[str, str]
    aws: Aws

    @contextmanager
    def running(self, folder: Path) -> Iterator[Path]:
        """As its container would run. Returns the file with everything that it writes."""
        image = {
            "SIEM_STORAGE_WORKER": str(REPOSITORY / ".venv/bin/storage-worker"),
            "SIEM_PROGRAMS": str(REPOSITORY / "core/.bazel/bin"),
        }
        only_this_machine = {"SIEM_LISTEN": "127.0.0.1:0"}
        environment = {**self.settings, **self.aws.environment, **image, **only_this_machine}
        output = folder / f"{self.name}.log"
        with output.open("w") as log:
            process = subprocess.Popen(
                [PROGRAM, *self.command], env=environment, stdout=log, stderr=log
            )
            try:
                yield output
                assert process.poll() is None, output.read_text()
            finally:
                process.kill()
                process.wait()


def _services(deployment: Deployment, aws: Aws) -> list[Service]:
    services = []
    for name, task in deployment.resources("aws_ecs_task_definition").items():
        [container] = json.loads(task["container_definitions"])
        settings = {entry["name"]: entry["value"] for entry in container["environment"]}
        role = aws.with_role(task["task_role_arn"])
        services.append(Service(name, container["command"], settings, role))
    return services


def test_a_deployment_works_and_leaves_nothing_behind(aws: Aws, tmp_path: Path) -> None:
    before = _everything_in(aws)
    deployment = Deployment(tmp_path / "module", aws)
    deployment.tofu("apply", "-auto-approve", "-input=false", "-parallelism=60")
    deployment.tofu("plan", "-detailed-exitcode", "-input=false")

    _assert_no_right_is_broad(deployment)
    services = _services(deployment, aws)
    _assert_each_part_runs_once(services)
    settings = json.loads(deployment.tofu("output", "-json", "settings"))
    credential = subprocess.run(
        [PROGRAM, "add-source", "cloudtrail", "Test"],
        env={**settings, **aws.environment},
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    # It refuses connections without encryption, and the stand-in has no others.
    aws.client("s3").delete_bucket_policy(Bucket=settings["SIEM_BUCKET"])
    aws.check_permissions_from_now_on()
    _assert_logs_become_signals(services, credential, aws, settings["SIEM_BUCKET"], tmp_path)

    deployment.tofu("destroy", "-auto-approve", "-input=false", "-parallelism=60")
    assert _everything_in(aws) == before


def _assert_no_right_is_broad(deployment: Deployment) -> None:
    # AWS knows no narrower form of it.
    allowed = {"ecr:GetAuthorizationToken"}
    roles = deployment.resources("aws_iam_role_policy").values()
    statements = [one for role in roles for one in json.loads(role["policy"])["Statement"]]
    actions = {action for one in statements for action in _as_list(one["Action"])}
    anywhere = {
        action
        for one in statements
        if "*" in _as_list(one["Resource"])
        for action in _as_list(one["Action"])
    }
    assert [action for action in actions if "*" in action] == []
    assert anywhere == allowed


def _as_list(value: str | list[str]) -> list[str]:
    return [value] if isinstance(value, str) else value


def _assert_each_part_runs_once(services: list[Service]) -> None:
    usage = subprocess.run(
        [PROGRAM, "run", "--help"], check=True, capture_output=True, text=True
    ).stdout
    known = [part for values in STAGES_AND_JOBS.findall(usage) for part in values.split(", ")]
    chosen = [
        part
        for service in services
        for option, part in zip(service.command[1::2], service.command[2::2], strict=True)
        if option in ("--stage", "--job")
    ]
    assert len(known) > 20
    assert sorted(chosen) == sorted(known)


def _logs_of_today() -> list[bytes]:
    """The fixtures have fixed times, and logs that are too old are not stored."""
    files = (REPOSITORY / "contracts/fixtures/golden/cloudtrail/raw").iterdir()
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return [LOG_TIME.sub(now, file.read_text()).encode() for file in files]


def _assert_logs_become_signals(
    services: list[Service], credential: str, aws: Aws, bucket: str, folder: Path
) -> None:
    with _all_running(services, folder) as logs:
        address = _address_of(logs["receive"])
        for body in _logs_of_today():
            request = Request(
                f"{address}/v1/logs/cloudtrail",
                data=body + TOO_LARGE_FOR_A_MESSAGE,
                headers={"Authorization": f"Bearer {credential}"},
            )
            assert urlopen(request).status == 202
        expected = {"aws_cloudtrail_stopped", "aws_root_login_without_mfa"}
        try:
            _wait_until(lambda: _rules_that_found_something(aws, bucket) == expected)
        finally:
            troubles = _troubles_in(logs)
    assert troubles == []
    # Every program that has proved parts checks this machine first.
    checked = {
        name for name, log in logs.items() if "answer correctly on this host" in log.read_text()
    }
    assert checked == logs.keys() - {"receive"}


@contextmanager
def _all_running(services: list[Service], folder: Path) -> Iterator[dict[str, Path]]:
    """The files with what they write, by service."""
    with ExitStack() as running:
        yield {service.name: running.enter_context(service.running(folder)) for service in services}


def _troubles_in(logs: dict[str, Path]) -> list[str]:
    return [
        f"{name}: {line}"
        for name, log in logs.items()
        for line in log.read_text().splitlines()
        if ("ERROR" in line or "WARN" in line)
        and not any(expected in line for expected in EXPECTED_WARNINGS)
    ]


def _address_of(log: Path) -> str:
    beginning = "listening on "
    _wait_until(lambda: beginning in log.read_text())
    return log.read_text().split(beginning)[1].split()[0]


def _rules_that_found_something(aws: Aws, bucket: str) -> set[str]:
    catalog = GlueCatalog(
        "test",
        **{
            "client.region": REGION,
            "client.access-key-id": aws.keys["AWS_ACCESS_KEY_ID"],
            "client.secret-access-key": aws.keys["AWS_SECRET_ACCESS_KEY"],
            "glue.endpoint": aws.url,
            "s3.endpoint": aws.url,
            "warehouse": f"s3://{bucket}/tables",
        },
    )
    try:
        signals = catalog.load_table("siem.signals").scan(selected_fields=("rule_id",)).to_arrow()
    except NoSuchTableError:
        return set()
    return set(signals["rule_id"].to_pylist())


def _everything_in(aws: Aws) -> dict[str, list[str]]:
    vpcs = aws.client("ec2").describe_vpcs()["Vpcs"]
    groups = aws.client("ec2").describe_security_groups()["SecurityGroups"]
    return {
        "buckets": [bucket["Name"] for bucket in aws.client("s3").list_buckets()["Buckets"]],
        "tables": aws.client("dynamodb").list_tables()["TableNames"],
        "queues": aws.client("sqs").list_queues().get("QueueUrls", []),
        "databases": [one["Name"] for one in aws.client("glue").get_databases()["DatabaseList"]],
        "roles": [role["RoleName"] for role in aws.client("iam").list_roles()["Roles"]],
        "clusters": _active_clusters(aws.client("ecs")),
        "log groups": [
            group["logGroupName"] for group in aws.client("logs").describe_log_groups()["logGroups"]
        ],
        "load balancers": [
            one["LoadBalancerName"]
            for one in aws.client("elbv2").describe_load_balancers()["LoadBalancers"]
        ],
        "alarms": [
            alarm["AlarmName"]
            for alarm in aws.client("cloudwatch").describe_alarms()["MetricAlarms"]
        ],
        "dashboards": [
            dashboard["DashboardName"]
            for dashboard in aws.client("cloudwatch").list_dashboards()["DashboardEntries"]
        ],
        "topics": [topic["TopicArn"] for topic in aws.client("sns").list_topics()["Topics"]],
        "networks": [vpc["VpcId"] for vpc in vpcs],
        "security groups": [group["GroupId"] for group in groups],
    }


def _active_clusters(ecs: Any) -> list[str]:
    """AWS lists a deleted one for a while."""
    found = ecs.describe_clusters(clusters=ecs.list_clusters()["clusterArns"])["clusters"]
    return [cluster["clusterName"] for cluster in found if cluster["status"] == "ACTIVE"]


def _wait_until(condition: Any) -> None:
    end = time.monotonic() + TIME_LIMIT_SECONDS
    while not condition():
        assert time.monotonic() < end, "it did not happen in time"
        time.sleep(0.5)


def _answers(url: str) -> bool:
    try:
        urlopen(url).close()
    except URLError:
        return False
    return True


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port
