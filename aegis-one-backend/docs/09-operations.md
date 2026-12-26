# Operations

## Start

Needs Docker with 4 GB of memory for it. Windows: double-click `start.cmd`. Linux and macOS: `./start.sh`.

The first start writes `.env` with random secrets, builds the images (several minutes) and creates the database. Then:

- the console is at <http://localhost:8088>
- mails, such as the sign-up link, arrive in a test mailbox at <http://localhost:8026>

Keep a copy of `.env` in a password manager. With a new one, the database does not open, and two-step sign-in stops working for everyone.

Stop with `docker compose --profile mail stop`. `docker compose down -v` deletes **all** data.

## The parts

| Service | Reaches | Holds |
| --- | --- | --- |
| `console` | Core | Nothing |
| `core` | Everything below, mail, vulnerability feeds | Evidence files |
| `worker` | Database (own role), its Redis streams | Nothing |
| `analyst` | The AI provider, if one is set | Nothing |
| `scanner`, `cloud` | The internet, their own Redis streams. No database | Nothing |
| `postgres`, `redis` | Nobody. They sit in networks without internet | The data |
| `migrate` | Database, as its owner. Runs once at each start and ends | Nothing |

## Before others use it

1. **Mail.** Set `MAIL_HOST`, `MAIL_PORT=587`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_FROM` and `MAIL_TLS=true`.
2. **Address and TLS.** Put a TLS proxy in front, and set `PUBLIC_URL=https://...` and `COOKIE_SECURE=true`. With [Caddy](https://caddyserver.com) on the same machine, the whole configuration is:

   ```text
   security.example.com {
       reverse_proxy 127.0.0.1:8088
   }
   ```

   Set `TRUSTED_PROXY` to the address from which Docker sees Caddy (`docker network inspect aegis-one_front`, the gateway). Otherwise every visitor has the same address, and sign-in limits count them together.
3. **Backups**, see below.
4. `docker compose up -d` applies a changed `.env`.

## Settings

All of them are in [`.env.example`](../.env.example). The optional ones:

| Setting | Effect |
| --- | --- |
| `NVD_API_KEY` | Scores from NVD arrive about nine times faster. Free from NVD |
| `EVENT_DAYS` | How long raw events are kept, 90 by default, never less than 30. Evidence in alerts stays |
| `AI_PROVIDER`, `AI_MODEL`, `AI_API_KEY`, `AI_BASE_URL` | An AI model instead of the offline analyst. For an outside provider, each owner must also agree in the console |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | The identity of the cloud worker. See below |

## Send logs

Settings, Log sources, Add a source. Copy the key, then on the machine with the logs:

```bash
AEGIS_KEY=aeg_... python3 aegis_agent.py --url https://security.example.com --kind linux --file /var/log/auth.log
```

## Connect AWS

AEGIS ONE needs an AWS identity of its own that may do one thing: `sts:AssumeRole`. On an AWS server, give the machine such a role and leave the two settings empty. Elsewhere, create an IAM user with this policy and nothing else, and use its key. **Never use a root key.**

```json
{ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::*:role/aegis-one-readonly" }] }
```

In the account to be checked, create the role `aegis-one-readonly` with the AWS policy `SecurityAudit` and this trust policy. The external ID is shown in the console after you add the account.

```json
{ "Version": "2012-10-17", "Statement": [{ "Effect": "Allow", "Principal": { "AWS": "arn:aws:iam::ACCOUNT_OF_AEGIS_ONE:root" }, "Action": "sts:AssumeRole", "Condition": { "StringEquals": { "sts:ExternalId": "THE_EXTERNAL_ID" } } }] }
```

## Run it on AWS

One server is enough to begin with, and costs far less than a cluster:

1. An EC2 instance with Ubuntu 24.04, 2 CPUs and 8 GB, an encrypted disk, and no SSH port open (use Session Manager). Its security group allows 80 and 443 only.
2. Give it an instance role with the `sts:AssumeRole` policy above and `AmazonSSMManagedInstanceCore`. Require IMDSv2 and set the hop limit to 2, so the container can use the role.
3. Install Docker and Caddy, copy the project, run `./start.sh`, set the address, and point the domain at it.
4. Copy the backups to an S3 bucket with versioning, in another account if possible.

Later, PostgreSQL can move to RDS (it offers pgvector) and Redis to ElastiCache: set `DATABASE_URL` and `REDIS_URL`. This guide has not been carried out yet.

## Watch it

`docker compose --profile monitoring up -d` adds Prometheus, seven alerts, and Grafana at <http://localhost:3000> (user `admin`, password `GRAFANA_PASSWORD` in `.env`). Alerts are shown in Prometheus; sending them somewhere needs an Alertmanager, which is not included.

Without it: `docker compose ps` and `docker compose logs core`. Every error message in the console has a `request_id` that is also in the log.

## Back up and restore

```bash
infrastructure/backup.sh /backups                             # daily, with cron
infrastructure/restore.sh /backups/aegis-20270101-020000      # replaces the current data
```

Copy `/backups` to another place. Try a restore before you need one. After it, *Settings, Audit trail, Check for changes* confirms that the trail is complete.

## Update

Back up, get the new version, and run `start.cmd` or `./start.sh` again. Database changes are applied first; Core starts only when they worked.

## When something is wrong

| What you see | Look at |
| --- | --- |
| No mail arrives | <http://localhost:8026>, then `docker compose logs core` for "a mail could not be sent" |
| No alerts, although logs are sent | Settings, Log sources: does the source show events? Then `docker compose logs worker` |
| "The analyst cannot answer right now" | `docker compose logs analyst` |
| A check of a domain never ends | `docker compose logs scanner`. After 30 minutes it is marked as failed |
| Lost phone | A recovery code works once instead of the app |
