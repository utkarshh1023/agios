import json
import random
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import text

from aegis.signin_model import SignIn, SignInModel, enough, network_of
from aegis.worker import Processor

from .conftest import NOW, A, signin

FOLDER = Path(__file__).parents[1] / "evaluation"
RESULT = json.loads((FOLDER / "signin_results.json").read_text())
FILE = FOLDER / "models/sign-in-0.1.joblib"


@pytest.fixture(scope="module")
def model():
    return SignInModel.load(FILE, RESULT["artifact_hash"])


@pytest.fixture
def usual():
    rng, start = random.Random(3), datetime(2026, 9, 1)
    return [SignIn(start + timedelta(days=d, hours=rng.randint(9, 17)), "IN", "10.20.1") for d in range(60) if (start + timedelta(days=d)).weekday() < 5]


def test_an_ordinary_sign_in_is_not_unusual(model, usual):
    assert not model.judge(SignIn(datetime(2026, 11, 3, 10), "IN", "10.20.1"), usual).unusual


def test_a_takeover_is_unusual_and_explained(model, usual):
    result = model.judge(SignIn(datetime(2026, 11, 1, 3), "BR", "203.0.113", 8), usual)
    assert result.unusual and 0 < result.score <= 1 and result.uncertainty == "high"
    parts = {c["feature"]: c for c in result.contributions}
    assert parts["Country"]["value"] == "BR" and parts["Country"]["usual"] == "IN"
    assert sum(c["share"] for c in result.contributions) == pytest.approx(1, abs=0.1)


def test_no_judgement_without_enough_history(usual):
    assert enough(usual) and not enough(usual[:10]) and not enough(usual[-1:] * 50)


def test_networks():
    assert network_of("10.1.2.3") == "10.1.2" and network_of("2001:db8:1::9") == "2001:db8:1" and network_of(None) is None


def test_a_changed_model_file_is_never_opened(tmp_path):
    fake = tmp_path / "m.joblib"
    fake.write_bytes(FILE.read_bytes() + b"x")
    with pytest.raises(ValueError, match="fingerprint"):
        SignInModel.load(fake, RESULT["artifact_hash"])


def test_published_results_hold_the_policy():
    """A model may go live only if it beats the plain rule. This one does not, so it must stay a candidate."""
    assert RESULT["metrics"]["f1"] < RESULT["rule_new_country"]["f1"]


def register(admin, status):
    with admin.begin() as c:
        c.execute(text("TRUNCATE anomalies; DELETE FROM ml_models WHERE name = 'sign-in'"))
        c.execute(text("INSERT INTO ml_models (id, name, version, algorithm, dataset, dataset_hash, artifact_hash, metrics, status, trained_at) VALUES (:i, 'sign-in', '0.1', 'Isolation Forest', :d, :h, :a, cast(:m AS jsonb), :s, now())"),
                  {"i": uuid.uuid4(), "d": RESULT["dataset"], "h": RESULT["dataset_hash"], "a": RESULT["artifact_hash"], "m": json.dumps(RESULT["metrics"]), "s": status})


@pytest.mark.parametrize(("status", "expected"), [("candidate", 0), ("shadow", 1)])
def test_a_candidate_is_never_used(admin, engine, sources, status, expected):
    register(admin, status)
    processor = Processor(engine, FOLDER / "models")
    history = [signin(True, -1440 * d, user="meera", ip="10.20.1.8", country="IN") for d in range(1, 40)]
    processor.run("h", A, sources[A], "json", history, NOW)
    result = processor.run("n", A, sources[A], "json", [signin(False, -9 + i, user="meera", ip="203.0.113.9") for i in range(8)] + [signin(True, 0, user="meera", ip="203.0.113.9", country="BR")], NOW)
    assert result["anomalies"] == expected
