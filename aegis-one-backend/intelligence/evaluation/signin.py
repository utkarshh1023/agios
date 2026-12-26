"""Trains and tests the sign-in model. Run: python -m evaluation.signin

The data is generated, because no public set describes a small company's sign-ins with countries and
networks. That proves the method and the code. It does NOT prove accuracy for a real customer.
Ordinary people here travel, work late and change networks, so the task is not trivially easy.
"""

import hashlib
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np

from aegis.signin_model import FEATURES, MIN_SIGNINS, NAME, VERSION, SignIn, SignInModel, features

HERE = Path(__file__).parent
SEED, USERS, DAYS = 20261223, 2400, 120  # enough people for a few hundred attacks in the test part
COUNTRIES = ["IN", "DE", "US", "GB", "BR", "SG", "NL", "FR", "AE", "ZA"]


def person(rng: random.Random) -> list[tuple[SignIn, bool]]:
    """Four months of one person's sign-ins. True marks an attack."""
    start, home = rng.randint(7, 11), rng.choices(COUNTRIES[:4], [6, 2, 2, 1])[0]
    office, house, phone = (f"10.{rng.randint(1, 60)}.{rng.randint(0, 20)}", f"82.{rng.randint(1, 250)}.{rng.randint(0, 250)}", f"100.{rng.randint(64, 90)}.{rng.randint(0, 250)}")
    night_shift, weekend_worker = rng.random() < 0.06, rng.random() < 0.15
    trips = {rng.randint(20, DAYS - 1): rng.choice(COUNTRIES) for _ in range(rng.choices([0, 1, 2], [6, 3, 1])[0])}
    away, away_until, out = None, -1, []
    for day in range(DAYS):
        date = datetime(2026, 1, 5) + timedelta(days=day)
        if day in trips:
            away, away_until = trips[day], day + rng.randint(2, 6)
        elif day > away_until:
            away = None
        if date.weekday() >= 5 and not weekend_worker and rng.random() > 0.07:
            continue
        for _ in range(rng.choices([1, 2, 3], [4, 4, 2])[0]):
            hour = (start + (12 if night_shift else 0) + rng.gauss(2.5, 2.4)) % 24
            if rng.random() < 0.02:
                hour = rng.uniform(0, 24)  # a late night, or an early flight
            cafe = f"91.{rng.randint(1, 250)}.{rng.randint(0, 250)}"
            network = f"185.{rng.randint(1, 250)}.{rng.randint(0, 250)}" if away else rng.choices([office, house, phone, cafe], [55, 30, 12, 3])[0]
            out.append((SignIn(date + timedelta(hours=hour), away or home, network, rng.choices([0, 1, 2, 4], [88, 8, 3, 1])[0]), False))
        if day > 30 and rng.random() < 0.006:  # someone else signs in with this account
            careful = rng.random() < 0.35  # a careful attacker uses the right country and guesses no passwords
            country, failures = (home, 0) if careful else (rng.choice(COUNTRIES), rng.choice([0, 0, 3, 8, 25]))
            out.append((SignIn(date + timedelta(hours=rng.uniform(0, 24)), country, f"45.{rng.randint(1, 250)}.{rng.randint(0, 250)}", failures), True))
    return sorted(out, key=lambda x: x[0].at)


def table(people: list[list[tuple[SignIn, bool]]], first_day: int, last_day: int) -> tuple[np.ndarray, np.ndarray, list[bool]]:
    """Features of each sign-in in a period, from that person's earlier ones. The third part is a plain rule's answer."""
    rows, labels, rule = [], [], []
    begin = datetime(2026, 1, 5)
    for signins in people:
        history: list[SignIn] = []
        for event, attack in signins:
            day = (event.at - begin).days
            past = [h for h in history if h.at > event.at - timedelta(days=60)]
            if first_day <= day < last_day and len(past) >= MIN_SIGNINS and day >= 14:
                rows.append(features(event, past))
                labels.append(attack)
                rule.append(event.country not in {h.country for h in past})  # AUTH-005: first sign-in from this country
            if not attack:
                history.append(event)
    return np.array(rows), np.array(labels), rule


def metrics(truth: np.ndarray, said: np.ndarray) -> dict[str, float]:
    tp, fp, fn, tn = (int(np.sum(a & b)) for a, b in ((truth, said), (~truth, said), (truth, ~said), (~truth, ~said)))
    precision, recall = tp / max(1, tp + fp), tp / max(1, tp + fn)
    return {"precision": round(precision, 4), "recall": round(recall, 4), "f1": round(2 * precision * recall / max(1e-9, precision + recall), 4),
            "false_positive_rate": round(fp / max(1, fp + tn), 5), "attacks": tp + fn, "test_events": len(truth), "false_alarms": fp}


def main() -> None:
    rng = random.Random(SEED)
    people = [person(rng) for _ in range(USERS)]
    rng.shuffle(people)
    learn, unseen = people[: USERS * 2 // 3], people[USERS * 2 // 3:]
    # Split by person and by time: no test person and no test day is ever used for learning.
    rows, attack, _ = table(learn, 14, 80)
    model = SignInModel.train(rows[~attack])
    test, truth, rule = table(unseen, 80, DAYS)
    said = model.scores(test) > model.threshold
    artifact = model.dump()
    result = {"model": NAME, "version": VERSION, "features": FEATURES, "threshold": round(model.threshold, 4),
              "dataset": f"Generated: {USERS} people, {DAYS} days, seed {SEED}", "trained_on": int(len(rows[~attack])),
              "metrics": metrics(truth, said), "rule_new_country": metrics(truth, np.array(rule)),
              "either": metrics(truth, said | np.array(rule)),
              "dataset_hash": hashlib.sha256(test.tobytes() + rows.tobytes()).hexdigest(), "artifact_hash": hashlib.sha256(artifact).hexdigest()}
    (HERE / "models").mkdir(exist_ok=True)
    (HERE / "models" / f"{NAME}-{VERSION}.joblib").write_bytes(artifact)
    (HERE / "signin_results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
