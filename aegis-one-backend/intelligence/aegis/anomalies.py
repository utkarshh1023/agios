"""Applies the sign-in model to new events. Its results are advice, never confirmed threats."""

import uuid
from collections.abc import Sequence
from datetime import timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aegis.signin_model import SignIn, SignInModel, enough, network_of
from aegis.store import AnomalyRow, Event

HISTORY = timedelta(days=60)


def _signin(event: Event, zone: ZoneInfo, failures: int = 0) -> SignIn:
    return SignIn(event.ts.astimezone(zone), event.src_country, network_of(event.src_ip), failures)


def find(db: Session, organization_id: uuid.UUID, events: Sequence[Event], model: SignInModel, model_id: uuid.UUID, zone: ZoneInfo) -> list[AnomalyRow]:
    rows = []
    for e in events:
        if not (e.action == "login" and e.outcome == "success" and e.username):
            continue
        mine = (Event.username == e.username, Event.action == "login")
        past = db.scalars(select(Event).where(*mine, Event.outcome == "success", Event.ts < e.ts, Event.ts > e.ts - HISTORY)
                          .order_by(Event.ts.desc()).limit(500)).all()[::-1]
        history = [_signin(p, zone) for p in past]
        if not history or not enough(history):
            continue  # still learning this person
        failures = db.scalar(select(func.count()).select_from(Event).where(
            *mine, Event.outcome == "failure", Event.ts <= e.ts, Event.ts > e.ts - timedelta(hours=1))) or 0
        result = model.judge(_signin(e, zone, failures), history)
        if result.unusual:
            rows.append(AnomalyRow(
                id=uuid.uuid4(), organization_id=organization_id, model_id=model_id, entity=f"user:{e.username}"[:300],
                score=round(result.score, 4), uncertainty=result.uncertainty, contributions=result.contributions,
                context={"source_ip": e.src_ip, "country": e.src_country, "host": e.host, "history_size": len(history)},
                next_steps=[f"Ask {e.username} through a known channel whether it was them.", "If not, reset the password and end all sessions."],
                event_ids=[e.id]))
    db.add_all(rows)
    db.flush()
    return rows
