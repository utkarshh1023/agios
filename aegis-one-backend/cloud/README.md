# Cloud worker

Reads the settings of a customer's AWS account and compares them with a list of checks. It has no database access: Core signs an order and puts it on a stream, the worker answers on another one.

**Access.** The worker runs with its own AWS identity (in AWS: the task role; elsewhere: `AWS_PROFILE` or environment variables). That identity may only do `sts:AssumeRole`. The customer creates a role with the AWS policy `SecurityAudit`, which trusts our account only together with the external ID shown in the console. No AWS key of a customer is ever asked for or stored, and every call is a `List`, `Get` or `Describe`.

If a call is refused, that check is left out. It never counts as passed.

| Setting | Meaning |
| --- | --- |
| `REDIS_URL` | Where orders come from |
| `CLOUD_SIGNING_KEY` | Same value as in Core, at least 32 characters |

Tests: `pip install -e ".[dev]" && ruff check . && pytest`. They run against moto, a stand-in for AWS. The worker has not been tried on a real account yet.
