"""What somebody who investigates the attack would ask, from the signal to the whole month."""

from dataclasses import dataclass

from storage_worker.sql import quoted

from query_load.made_up_events import (
    ATTACK_DAY,
    ATTACK_EVENTS,
    ATTACKER,
    DAYS,
    VICTIM,
    attack_event_id,
)


@dataclass(frozen=True)
class Question:
    asks: str
    sql: str
    rows: int
    """How many the answer must have, because a fast wrong answer says nothing."""
    about: tuple[str, str] | None = None
    """With it, the value index says which files to skip."""
    days: tuple[int, int] | None = None
    """With them, only the files from the first of these days to before the second are read."""


_IP = "ocsf->>'$.src_endpoint.ip'"
_USER = "ocsf->>'$.actor.user.name'"
_OPERATION = "ocsf->>'$.api.operation'"
_HOUR_OF_THE_ATTACK = (
    "event_time >= TIMESTAMPTZ '2026-01-21 03:00:00+00'"
    " AND event_time < TIMESTAMPTZ '2026-01-21 04:00:00+00'"
)
_FIRST_EVENTS = ", ".join(quoted(attack_event_id(number)) for number in range(10))
_OF_THE_USER = (
    f"SELECT event_time, source_id, {_OPERATION} AS operation FROM events_current"
    " ORDER BY event_time DESC, event_id LIMIT 2"
)
_OF_A_RAW_FILE = (
    "SELECT * FROM current_events((SELECT list(event_id) FROM stored_events"
    " WHERE raw_object_id = 'attack')) ORDER BY event_id"
)
_OF_THE_ATTACKER = (
    f"SELECT event_time, {_OPERATION} AS operation, {_USER} AS user_name FROM events_current"
    f" WHERE {_IP} = {quoted(ATTACKER)} ORDER BY event_time"
)

QUESTIONS = [
    Question(
        "The events of the signal",
        f"SELECT * FROM current_events([{_FIRST_EVENTS}]::VARCHAR[])",
        rows=10,
    ),
    Question(
        "What else the address did in that hour",
        f"SELECT event_time, ocsf FROM events_current WHERE {_HOUR_OF_THE_ATTACK}"
        f" AND {_IP} = {quoted(ATTACKER)} ORDER BY event_time",
        rows=ATTACK_EVENTS,
    ),
    Question("What the address did in the whole month", _OF_THE_ATTACKER, rows=ATTACK_EVENTS),
    Question(
        "The same, with the value index",
        _OF_THE_ATTACKER,
        rows=ATTACK_EVENTS,
        about=("ip", ATTACKER),
    ),
    Question(
        "Who used the address, in the days around the attack",
        _OF_THE_ATTACKER,
        rows=ATTACK_EVENTS,
        about=("ip", ATTACKER),
        days=(ATTACK_DAY - 1, ATTACK_DAY + 2),
    ),
    Question(
        "The newest logs of somebody who is there every day",
        _OF_THE_USER,
        rows=2,
        about=("user", VICTIM),
    ),
    Question(
        "The same of the last day",
        _OF_THE_USER,
        rows=2,
        about=("user", VICTIM),
        days=(DAYS - 1, DAYS),
    ),
    Question("The new events that the detector reads", _OF_A_RAW_FILE, rows=ATTACK_EVENTS),
    Question(
        "The same, if it knows their day",
        _OF_A_RAW_FILE,
        rows=ATTACK_EVENTS,
        days=(ATTACK_DAY, ATTACK_DAY + 1),
    ),
    Question(
        "When the user came from each address for the first time",
        f"SELECT {_IP} AS ip, min(event_time) AS first_time FROM events_current"
        f" WHERE {_USER} = {quoted(VICTIM)} GROUP BY ip ORDER BY first_time DESC LIMIT 5",
        rows=5,
    ),
    Question(
        "What almost nobody ever does",
        f"SELECT {_OPERATION} AS operation, count(*) AS times FROM events_current"
        " GROUP BY operation HAVING times < 100",
        rows=1,
    ),
    Question(
        "Failed logins of each day",
        f"SELECT date_trunc('day', event_time) AS day, count(*) AS failed FROM events_current"
        f" WHERE {_OPERATION} = 'ConsoleLogin' AND ocsf->>'$.status_id' = '2'"
        " GROUP BY day ORDER BY day",
        rows=30,
    ),
    Question(
        "The newest events with a text, as on the page",
        "SELECT event_time, source_id, indexed_values, ocsf, unmapped FROM events_current"
        " WHERE contains(lower(ocsf), 'victim') OR contains(lower(unmapped), 'victim')"
        " ORDER BY event_time DESC, event_id LIMIT 50",
        rows=50,
    ),
]
