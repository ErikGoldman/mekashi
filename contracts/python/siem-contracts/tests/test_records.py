"""Every sample record survives parsing and serializing, and every invalid one is rejected."""

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from siem_contracts import generated
from siem_contracts.base import ContractModel

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures"
SAMPLES = {
    path.stem: json.loads(path.read_text()) for path in sorted((FIXTURES / "records").glob("*"))
}
GOLDEN_RECORDS: dict[str, type[ContractModel]] = {
    "envelopes.json": generated.Envelope,
    "events.json": generated.Event,
    "signals.json": generated.Signal,
    "signal_entities.json": generated.SignalEntity,
}


def record_type(name: str) -> type[ContractModel]:
    found: type[ContractModel] = getattr(generated, name)
    return found


def round_trip(record: type[ContractModel], value: Any) -> Any:
    return json.loads(record.from_json(json.dumps(value)).to_json())


@pytest.mark.parametrize("name", SAMPLES)
def test_sample_records_round_trip(name: str) -> None:
    for value in SAMPLES[name]["valid"]:
        assert round_trip(record_type(name), value) == value


@pytest.mark.parametrize(
    ("name", "sample"),
    [
        pytest.param(name, sample, id=f"{name}: {sample['why']}")
        for name, samples in SAMPLES.items()
        for sample in samples["invalid"]
    ],
)
def test_invalid_records_are_rejected(name: str, sample: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        record_type(name).from_json(json.dumps(sample["value"]))


@pytest.mark.parametrize("file_name", GOLDEN_RECORDS)
def test_golden_records_round_trip(file_name: str) -> None:
    paths = list((FIXTURES / "golden").glob(f"*/{file_name}"))
    assert len(paths) == 3
    for path in paths:
        for value in json.loads(path.read_text()):
            assert round_trip(GOLDEN_RECORDS[file_name], value) == value
