# Intelligence

Two Python processes from one code base.

**Detection worker**, `python -m aegis.worker`. Reads raw logs from a Redis stream, turns them into one shape, runs 12 rules and stores what they find. The parsers and rules come from Sentinel X; every organization now has its own settings and history.

**AI analyst**, `uvicorn aegis.analyst:app`. Answers questions from records that Core sends. Every statement must name a record it was given, or it is removed. Offline by default; Anthropic, OpenAI and Ollama are supported and tested against stand-in servers, not the live services.

| Setting | For | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | worker | As role `aegis_detect` |
| `REDIS_URL`, `SHARD` | worker | One worker per shard |
| `MODEL_DIR` | worker | Folder with model files. Optional |
| `INTERNAL_TOKEN` | analyst | At least 32 characters, shared with Core |
| `AI_PROVIDER`, `AI_MODEL`, `AI_API_KEY`, `AI_BASE_URL` | analyst | `offline`, `ollama`, `anthropic` or `openai` |

```bash
pip install -e ".[dev]" && pytest    # needs PostgreSQL 16, pgvector and redis-server
python -m evaluation.signin          # trains and tests the sign-in model
```

## The sign-in model is not in use

It was tested on generated data: 43,882 sign-ins with 139 attacks, from people and days it had not seen.

| | Precision | Recall | F1 | False alarms |
| --- | --- | --- | --- | --- |
| Isolation Forest | 29.3% | 64.0% | 0.402 | 215 |
| Plain rule: first sign-in from a country | 41.4% | 65.5% | **0.507** | 129 |

The rule is better, so the model stays a *candidate* and raises no alerts. Generated data cannot show accuracy for a real customer either. Next try: real sign-in data from a pilot customer, with their consent.
