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
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, replace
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
# It says how many parts the tables can have.
TABLES_SCHEMA = REPOSITORY / "contracts/schemas/v1/tables.json"
PROGRAM = REPOSITORY / "target/debug/aws-pipeline"
REGION = "us-east-1"
TIME_LIMIT_SECONDS = 120
# It asks again and again if the stand-in does not know a call.
TOFU_LIMIT_SECONDS = 180
# An idle program waits at its queue for up to 20 seconds.
STOP_LIMIT_SECONDS = 40
# The others start when there is work.
ALWAYS_THERE = {"receive", "scale", "watch"}
# The endpoint stores such a body as a file.
TOO_LARGE_FOR_A_MESSAGE = b" " * 1024 * 1024
# A new installation has no alert channel and no model yet.
EXPECTED_WARNINGS = ("no alert channel is enabled", "No model that is assigned to")
VARIABLES = {
    "name": "siem-test",
    "region": REGION,
    "host_name": "logs.example.com",
    "image": f"example.com/siem@sha256:{'0' * 64}",
    "allowed_senders": ["192.0.2.0/24"],
    "operator_emails": ["operator@example.com"],
    "delete_data_on_destroy": True,
    # So much that even a short run costs something that is counted.
    "dollars_per_processor_hour": 1000,
    "dollars_per_million_database_changes": 1_000_000,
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
# Too few for a signal, but rules count it.
FAILED_LOGIN = (
    "<38>1 {time} host sshd 1 - - Failed password for root from 203.0.113.200 port 51000 ssh2"
)
SPENT_FOR = ("total", "stage/running_counts")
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
    def __init__(self, copy_of_repository: Path, aws: Aws) -> None:
        folder = copy_of_repository / MODULE.relative_to(REPOSITORY)
        self.folder = folder
        self.environment = {**os.environ, **aws.environment}
        folder.mkdir(parents=True)
        schema = copy_of_repository / TABLES_SCHEMA.relative_to(REPOSITORY)
        schema.parent.mkdir(parents=True)
        shutil.copy(TABLES_SCHEMA, schema)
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
            timeout=TOFU_LIMIT_SECONDS,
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
    address: str | None = None
    """Where the endpoint really is. It gets another port at each start."""

    def run_to_its_end(self, folder: Path) -> Path:
        process = self.start(folder)
        assert process.wait(TIME_LIMIT_SECONDS) == 0, self.output(folder).read_text()
        return self.output(folder)

    def output(self, folder: Path) -> Path:
        return folder / f"{self.name}.log"

    def start(self, folder: Path) -> subprocess.Popen[bytes]:
        """As its container would."""
        image = {
            "SIEM_STORAGE_WORKER": str(REPOSITORY / ".venv/bin/storage-worker"),
            "SIEM_PROGRAMS": str(REPOSITORY / "core/.bazel/bin"),
        }
        only_this_machine = {"SIEM_LISTEN": "127.0.0.1:0"}
        if self.address is not None:
            only_this_machine["SIEM_ADDRESS"] = self.address
        environment = {**self.settings, **self.aws.environment, **image, **only_this_machine}
        with self.output(folder).open("w") as log:
            return subprocess.Popen(
                [PROGRAM, *self.command], env=environment, stdout=log, stderr=log
            )


def _services(deployment: Deployment, aws: Aws) -> list[Service]:
    """The endpoint comes first, because others need its address."""
    services = []
    for name, task in deployment.resources("aws_ecs_task_definition").items():
        [container] = json.loads(task["container_definitions"])
        settings = {entry["name"]: entry["value"] for entry in container["environment"]}
        role = aws.with_role(task["task_role_arn"])
        services.append(Service(name, container["command"], settings, role))
    return sorted(services, key=lambda service: service.name != "receive")


def _checks(deployment: Deployment, services: list[Service]) -> list[Service]:
    """What the schedules start, each with the rights and the settings of its service."""
    by_name = {service.name: service for service in services}
    checks = []
    for schedule in deployment.resources("aws_scheduler_schedule").values():
        [target] = schedule["target"]
        [override] = json.loads(target["input"])["containerOverrides"]
        service = by_name[override["name"]]
        checks.append(replace(service, name=schedule["name"], command=override["command"]))
    return checks


def test_a_deployment_works_and_leaves_nothing_behind(aws: Aws, tmp_path: Path) -> None:
    before = _everything_in(aws)
    deployment = Deployment(tmp_path / "repository", aws)
    deployment.tofu("apply", "-auto-approve", "-input=false", "-parallelism=60")
    deployment.tofu("plan", "-detailed-exitcode", "-input=false")

    _assert_no_right_is_broad(deployment)
    services = _services(deployment, aws)
    checks = _checks(deployment, services)
    _assert_each_part_runs_once(services + checks)
    settings = json.loads(deployment.tofu("output", "-json", "settings"))
    sources = ["cloudtrail", "syslog"]
    credentials = {source: _add_source(source, settings, aws) for source in sources}
    # It refuses connections without encryption, and the stand-in has no others.
    aws.client("s3").delete_bucket_policy(Bucket=settings["SIEM_BUCKET"])
    _open_all_parts(aws, settings["SIEM_TABLE"])
    aws.check_permissions_from_now_on()
    _assert_logs_become_signals(services, credentials, aws, settings, tmp_path)
    _assert_checks_work(checks, tmp_path)
    _assert_operators_hear_of_late_detection(aws)
    _assert_operators_hear_every_program(aws, {service.name for service in services})
    _assert_operators_hear_of_the_tests(aws)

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
    # What the programs write is for the operators, so no program can show it to a user.
    about_logs = {
        action for action in actions if action.startswith(("logs:", "cloudwatch:", "sns:"))
    }
    assert about_logs == {"logs:CreateLogStream", "logs:PutLogEvents"}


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


def _wanted_copies(aws: Aws) -> dict[str, int]:
    ecs = aws.client("ecs")
    names = ecs.list_services(cluster=VARIABLES["name"], maxResults=100)["serviceArns"]
    # It describes no more than 10 at once.
    found = [
        ecs.describe_services(cluster=VARIABLES["name"], services=[name])["services"][0]
        for name in names
    ]
    return {service["serviceName"]: service["desiredCount"] for service in found}


def _assert_checks_work(checks: list[Service], folder: Path) -> None:
    assert len(checks) > 3
    with ThreadPoolExecutor() as pool:
        logs = pool.map(lambda check: check.run_to_its_end(folder), checks)
    assert _troubles_in({log.stem: log for log in logs}) == []


def _assert_operators_hear_of_late_detection(aws: Aws) -> None:
    name = f"{VARIABLES['name']}/late_detection/committed"
    [alarm] = aws.client("cloudwatch").describe_alarms(AlarmNames=[name])["MetricAlarms"]
    [queue] = [it["Value"] for it in alarm["Dimensions"] if it["Name"] == "QueueName"]
    assert queue.endswith("committed")
    [topic] = alarm["AlarmActions"]
    assert topic.endswith("-operators")


def _assert_operators_hear_every_program(aws: Aws, programs: set[str]) -> None:
    """The stand-in counts no lines, so this only shows that the parts fit together."""
    groups = {f"/{VARIABLES['name']}/{program}" for program in programs}
    filters = aws.client("logs").describe_metric_filters()["metricFilters"]
    filters = [one for one in filters if one["filterName"] == "alarms"]
    assert {one["logGroupName"] for one in filters} == groups
    assert {one["filterPattern"] for one in filters} == {'"alarm: "'}
    cloudwatch = aws.client("cloudwatch")
    heard = {
        (alarm["Namespace"], alarm["MetricName"])
        for alarm in cloudwatch.describe_alarms()["MetricAlarms"]
        if [action.split(":")[-1] for action in alarm["AlarmActions"]]
        == [f"{VARIABLES['name']}-operators"]
    }
    for one in filters:
        [metric] = one["metricTransformations"]
        assert (metric["metricNamespace"], metric["metricName"]) in heard
    dashboard = cloudwatch.get_dashboard(DashboardName=VARIABLES["name"])["DashboardBody"]
    [shown] = [one for one in json.loads(dashboard)["widgets"] if one["type"] == "log"]
    assert all(f"SOURCE '{group}'" in shown["properties"]["query"] for group in groups)


def _assert_operators_hear_of_the_tests(aws: Aws) -> None:
    """The stand-in makes no metrics of lines, so this only shows that the names fit together."""
    filters = aws.client("logs").describe_metric_filters(
        logGroupName=f"/{VARIABLES['name']}/watch"
    )["metricFilters"]
    made = {
        (metric["metricNamespace"], metric["metricName"])
        for one in filters
        if one["filterName"] != "alarms"
        for metric in one["metricTransformations"]
    }
    alarms = aws.client("cloudwatch").describe_alarms(
        AlarmNamePrefix=f"{VARIABLES['name']}/test_logs/"
    )["MetricAlarms"]
    assert len(made) == 2
    assert {(alarm["Namespace"], alarm["MetricName"]) for alarm in alarms} == made
    assert all(alarm["AlarmActions"][0].endswith("-operators") for alarm in alarms)


def _add_source(source: str, settings: dict[str, str], aws: Aws) -> str:
    added = subprocess.run(
        [PROGRAM, "add-source", source, "Test"],
        env={**settings, **aws.environment},
        check=True,
        capture_output=True,
        text=True,
    )
    return added.stdout.strip()


def _open_all_parts(aws: Aws, table: str) -> None:
    """As if there were very much work, so that the services of later parts get some too."""
    last = json.loads(TABLES_SCHEMA.read_text())["$defs"]["PartNumber"]["maximum"]
    changes = [{"since": "2026-01-01T00:00:00.000Z", "last": last}]
    record = json.dumps({"schema_version": 1, "changes": changes})
    aws.client("dynamodb").put_item(
        TableName=table,
        Item={
            "partition": {"S": "open_parts"},
            "sort": {"S": "all"},
            "value": {"S": record},
            "version": {"S": "1"},
        },
    )


def _logs_of_today() -> list[tuple[str, bytes]]:
    """Each with its source. The fixtures have old times, and logs that are too old are refused."""
    files = (REPOSITORY / "contracts/fixtures/golden/cloudtrail/raw").iterdir()
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    logs = [("cloudtrail", LOG_TIME.sub(now, file.read_text()).encode()) for file in files]
    return [*logs, ("syslog", FAILED_LOGIN.format(time=now).encode())]


def _assert_logs_become_signals(
    services: list[Service],
    credentials: dict[str, str],
    aws: Aws,
    settings: dict[str, str],
    folder: Path,
) -> None:
    with _all_that_are_wanted(services, aws, folder) as (logs, start_wanted):
        start_wanted()
        assert logs.keys() == ALWAYS_THERE
        address = _address_of(logs["receive"])
        for source, body in _logs_of_today():
            request = Request(
                f"{address}/v1/logs/{source}",
                data=body + TOO_LARGE_FOR_A_MESSAGE,
                headers={"Authorization": f"Bearer {credentials[source]}"},
            )
            assert urlopen(request).status == 202
        expected = {"aws_cloudtrail_stopped", "aws_root_login_without_mfa"}

        def are_found() -> bool:
            start_wanted()
            found = _rules_that_found_something(aws, settings["SIEM_BUCKET"])
            return (
                found == expected
                and _is_spent_for_all(aws, settings["SIEM_TABLE"])
                and "delay_seconds" in logs["watch"].read_text()
            )

        try:
            _wait_until(are_found)
        finally:
            troubles = _troubles_in(logs)
        assert troubles == []
    # Every program that has proved parts checks this machine first.
    checked = {
        name for name, log in logs.items() if "answer correctly on this host" in log.read_text()
    }
    assert checked == logs.keys() - {"receive", "watch"}


@contextmanager
def _all_that_are_wanted(
    services: list[Service], aws: Aws, folder: Path
) -> Iterator[tuple[dict[str, Path], Callable[[], None]]]:
    """Gives the files with their output, and a function that starts those that ECS would start.

    In the end it stops them as AWS does.
    """
    running: dict[str, subprocess.Popen[bytes]] = {}
    logs: dict[str, Path] = {}

    def start_wanted() -> None:
        wanted = _wanted_copies(aws)
        for service in services:
            if wanted[service.name] > 0 and service.name not in running:
                if service.name == "watch":
                    service = replace(service, address=_address_of(logs["receive"]))
                running[service.name] = service.start(folder)
                logs[service.name] = service.output(folder)

    try:
        yield logs, start_wanted
        for process in running.values():
            process.terminate()
        for name, process in running.items():
            assert process.wait(STOP_LIMIT_SECONDS) == 0, logs[name].read_text()
    finally:
        for process in running.values():
            process.kill()
            process.wait()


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


def _is_spent_for_all(aws: Aws, table: str) -> bool:
    """For the programs that run, and for the counts that the failed login changes."""
    dynamodb = aws.client("dynamodb")
    keys = [{"partition": {"S": "spent"}, "sort": {"S": sort}} for sort in SPENT_FOR]
    return all("Item" in dynamodb.get_item(TableName=table, Key=key) for key in keys)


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
        "metric filters": [
            one["filterName"]
            for one in aws.client("logs").describe_metric_filters()["metricFilters"]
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
        "secrets": [
            one["Name"] for one in aws.client("secretsmanager").list_secrets()["SecretList"]
        ],
        "schedules": [one["Name"] for one in aws.client("scheduler").list_schedules()["Schedules"]],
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
