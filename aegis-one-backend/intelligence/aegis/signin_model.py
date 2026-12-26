"""Unusual sign-ins: an Isolation Forest over how a sign-in differs from the same person's history.

The model sees differences, never names or addresses, so one model can serve every organization
without carrying anything from one to another.
"""

import hashlib
import io
import math
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

NAME, VERSION = "sign-in", "0.1"
FEATURES = ("hour", "weekday", "country", "network", "failures")
LABELS = {"hour": "Hour", "weekday": "Day of the week", "country": "Country", "network": "Network", "failures": "Failed attempts just before"}
MIN_SIGNINS, MIN_DAYS = 20, 14  # with less history there is no "usual" to compare with


@dataclass(frozen=True)
class SignIn:
    at: datetime  # in the organization's time zone
    country: str | None
    network: str | None
    failures: int = 0


def network_of(ip: str | None) -> str | None:
    if not ip:
        return None
    return ":".join(ip.split(":")[:3]) if ":" in ip else ".".join(ip.split(".")[:3])


def enough(history: Sequence[SignIn]) -> bool:
    return len(history) >= MIN_SIGNINS and (max(h.at for h in history) - min(h.at for h in history)).days >= MIN_DAYS


def _rarity(value: object, seen: Counter) -> float:
    """0: always like this. 1: never before. Unknown values say nothing."""
    total = sum(seen.values())
    return 0.0 if value is None or not total else 1 - seen[value] / total


def features(event: SignIn, history: Sequence[SignIn]) -> np.ndarray:
    hours = Counter(h.at.hour for h in history)
    near = sum(hours[(event.at.hour + d) % 24] for d in (-1, 0, 1))
    return np.array([1 - near / len(history), _rarity(event.at.weekday(), Counter(h.at.weekday() for h in history)),
                     _rarity(event.country, Counter(h.country for h in history if h.country)),
                     _rarity(event.network, Counter(h.network for h in history if h.network)),
                     math.log1p(min(event.failures, 50))])


@dataclass(frozen=True)
class Result:
    score: float
    unusual: bool
    uncertainty: str
    contributions: list[dict]


class SignInModel:
    def __init__(self, forest: IsolationForest, low: float, high: float, threshold: float) -> None:
        self.forest, self.low, self.high, self.threshold = forest, low, high, threshold

    @classmethod
    def train(cls, rows: np.ndarray, false_alarm_budget: float = 0.005) -> "SignInModel":
        """Learns from ordinary sign-ins only. The threshold allows a fixed share of them as false alarms."""
        forest = IsolationForest(n_estimators=200, max_samples=min(512, len(rows)), random_state=7).fit(rows)
        raw = -forest.score_samples(rows)
        model = cls(forest, float(raw.min()), float(max(raw.max(), 0.75)), 0.0)
        model.threshold = float(np.quantile(model.scores(rows), 1 - false_alarm_budget))
        return model

    def scores(self, rows: np.ndarray) -> np.ndarray:
        return np.clip((-self.forest.score_samples(rows) - self.low) / (self.high - self.low), 0, 1)

    def judge(self, event: SignIn, history: Sequence[SignIn]) -> Result:
        row = features(event, history)
        # What would the score be if this one feature were ordinary? The drop is its contribution.
        ordinary = np.median([features(h, history) for h in history[-60:]], axis=0)
        variants = np.vstack([row, *(np.where(np.arange(len(row)) == i, ordinary, row) for i in range(len(row)))])
        score, *without = self.scores(variants)
        drops = {f: max(0.0, float(score - w)) for f, w in zip(FEATURES, without, strict=True)}
        total = sum(drops.values()) or 1.0
        shown = {"hour": f"{event.at:%H:%M}", "weekday": f"{event.at:%A}", "country": event.country or "unknown",
                 "network": event.network or "unknown", "failures": str(event.failures)}
        usual = {"hour": _span(history), "weekday": f"{Counter(h.at for h in history) and Counter(f'{h.at:%A}' for h in history).most_common(1)[0][0]}",
                 "country": _top(h.country for h in history), "network": _top(h.network for h in history), "failures": "0"}
        parts = [{"feature": LABELS[f], "value": shown[f], "usual": usual[f], "share": round(d / total, 2)}
                 for f, d in sorted(drops.items(), key=lambda x: -x[1]) if d / total >= 0.05]
        size = len(history)
        return Result(float(score), bool(score > self.threshold), "high" if size < 60 else "medium" if size < 200 else "low", parts)

    def dump(self) -> bytes:
        buffer = io.BytesIO()
        joblib.dump({"forest": self.forest, "low": self.low, "high": self.high, "threshold": self.threshold}, buffer)
        return buffer.getvalue()

    @classmethod
    def load(cls, path: Path, expected_hash: str) -> "SignInModel":
        """A model file can run code when it is opened, so its fingerprint is checked first."""
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected_hash:
            raise ValueError("the model file does not match its registered fingerprint")
        return cls(**joblib.load(io.BytesIO(data)))


def _top(values) -> str:
    found = Counter(v for v in values if v).most_common(1)
    return found[0][0] if found else "unknown"


def _span(history: Sequence[SignIn]) -> str:
    hours = sorted(h.at.hour for h in history)
    return f"{hours[len(hours) // 20]:02d}:00 to {hours[-1 - len(hours) // 20] + 1:02d}:00"
