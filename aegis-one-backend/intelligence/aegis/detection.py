"""Runs the rules over new events and records what fired."""

import logging
import uuid
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime

from sqlalchemy import or_, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from aegis.rules import RULES, Detection, Rule
from aegis.store import DetectionRow, Event, RuleSetting, Suppression

log = logging.getLogger("aegis.detection")


def _active(db: Session) -> list[tuple[Rule, str, dict]]:
    """Every built-in rule, with this organization's settings where it has any."""
    settings = {s.rule_code: s for s in db.scalars(select(RuleSetting))}
    result = []
    for rule in RULES.values():
        own = settings.get(rule.id)
        if own is None:
            result.append((rule, rule.severity, rule.defaults()))
        elif own.enabled:
            result.append((rule, own.severity, {**rule.defaults(), **own.parameters}))
    return result


def _muted(event: Event, rules: list[Suppression]) -> bool:
    fields = {"source_ip": event.src_ip, "username": event.username, "host": event.host}
    return any(fields[s.field] == s.value for s in rules)


def evaluate(db: Session, organization_id: uuid.UUID, events: Sequence[Event]) -> list[DetectionRow]:
    """Judge events in time order. A burst that fires the same rule many times becomes one row."""
    muted: dict[str, list[Suppression]] = {}
    for item in db.scalars(select(Suppression).where(or_(Suppression.expires_at.is_(None), Suppression.expires_at > datetime.now(UTC)))):
        muted.setdefault(item.rule_code, []).append(item)
    active = _active(db)
    found: dict[tuple[str, str], tuple[str, Detection]] = {}
    for event in sorted(events, key=lambda e: (e.ts, e.id)):
        for rule, severity, params in active:
            try:
                with db.begin_nested():  # one failing rule must not lose the event or the other rules
                    hits = list(rule.evaluate(db, event, params))
            except OperationalError:
                raise  # the database is down; the worker retries the whole batch
            except Exception:
                log.exception("rule %s failed on event %s", rule.id, event.id)
                continue
            for hit in hits:
                if _muted(event, muted.get(rule.id, [])):
                    continue
                key = (rule.id, hit.entity)
                earlier = found[key][1].event_ids if key in found else []
                found[key] = (hit.severity or severity, replace(hit, event_ids=list(dict.fromkeys([*hit.event_ids, *earlier]))))
    rows = [DetectionRow(id=uuid.uuid4(), organization_id=organization_id, rule_code=code, entity=hit.entity[:300], severity=severity,
                         title=hit.title[:300], explanation=hit.explanation, techniques=hit.techniques, evidence=hit.evidence,
                         event_ids=hit.event_ids) for (code, _), (severity, hit) in found.items()]
    db.add_all(rows)
    db.flush()
    return rows
