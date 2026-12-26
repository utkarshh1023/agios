"""Every permission named in the API documents must exist in the database seed, and each seeded one must be used."""
import re
import sys
from pathlib import Path

root = Path(__file__).parent.parent
seed = (root / "backend/src/main/resources/db/migration/V1__identity_and_tenancy.sql").read_text()
known = set(re.findall(r"\('([a-z]+:[a-z]+)', '", seed))
used = set(re.findall(r"x-permission: ([a-z]+:[a-z]+)", (root / "contracts/openapi.yaml").read_text()))
used |= {p for line in (root / "docs/03-api.md").read_text().splitlines() if line.startswith("|")
         for p in re.findall(r"\| `([a-z]+:[a-z]+)` \|", line)}
print(f"{len(known)} permissions seeded, {len(used)} used by the API")
if known != used:
    sys.exit(f"unknown: {sorted(used - known)}  unused: {sorted(known - used)}")
