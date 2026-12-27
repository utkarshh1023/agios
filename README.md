# AEGIS ONE

[![CI](https://github.com/utkarshh1023/agios/actions/workflows/ci.yml/badge.svg)](https://github.com/utkarshh1023/agios/actions/workflows/ci.yml)

**Intelligent Security. Complete Visibility.** A security platform for organizations without a large security team.

![Overview, sample data](aegis-one-backend/docs/screenshots/overview.png)

| Folder | What | Open in |
| --- | --- | --- |
| [aegis-one-backend](aegis-one-backend) | Java Core, Python detection, analyst, scanner and cloud workers, database, Docker | IntelliJ IDEA |
| [aegis-one-frontend](aegis-one-frontend) | React console | VS Code |

Keep the two folders next to each other: the backend starts both.

## Start

| | Windows | Linux, macOS |
| --- | --- | --- |
| **The real thing.** Needs Docker | `aegis-one-backend\start.cmd` | `cd aegis-one-backend && ./start.sh` |
| **Sample data only.** Needs Node.js 22 | `aegis-one-frontend\start-demo.cmd` | `cd aegis-one-frontend && npm ci && npm run demo` |

The real one opens at <http://localhost:8088>, its test mailbox at <http://localhost:8026>.

What works, what was tested and what was not: [development status](aegis-one-backend/DEVELOPMENT_STATUS.md). It has not had an outside security test yet.
