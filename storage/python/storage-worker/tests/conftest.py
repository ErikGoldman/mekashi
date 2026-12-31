from collections.abc import Iterator
from urllib.request import Request, urlopen

import pyarrow.fs as pafs
import pytest
from moto.server import ThreadedMotoServer
from stand_in_for_aws import complete_moto

_ENVIRONMENT = {
    "AWS_REGION": "us-east-1",
    "AWS_ACCESS_KEY_ID": "test",
    "AWS_SECRET_ACCESS_KEY": "test",
    "AWS_EC2_METADATA_DISABLED": "true",
}


@pytest.fixture
def aws_bucket(aws: str) -> str:
    # The names of the tables are the same in every bucket.
    urlopen(Request(f"{aws}/moto-api/reset", method="POST")).close()
    s3 = pafs.S3FileSystem(endpoint_override=aws, allow_bucket_creation=True)
    s3.create_dir("siem-test")
    return "siem-test"


@pytest.fixture(scope="session")
def aws() -> Iterator[str]:
    """The address of the stand-in."""
    complete_moto()
    server = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
    with pytest.MonkeyPatch.context() as patch:
        server.start()
        host, port = server.get_host_and_port()
        address = f"http://{host}:{port}"
        patch.setenv("AWS_ENDPOINT_URL", address)
        for name, value in _ENVIRONMENT.items():
            patch.setenv(name, value)
        try:
            yield address
        finally:
            server.stop()
