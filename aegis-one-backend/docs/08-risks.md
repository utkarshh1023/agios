# Risks and dependencies

## Most serious first

| Risk | Why | What we do |
| --- | --- | --- |
| **Scope** | Ten modules, each of which some companies sell alone | Gates per phase, and a smaller first sellable version in the [roadmap](07-roadmap.md) |
| **Scanning without permission is illegal in many countries** | In India, for example, it can fall under the IT Act | Proof of ownership, enforced in the database. Customer terms need a lawyer before the first outside customer |
| **NVD no longer describes every CVE** | Since 15 April 2026 it enriches only priority CVEs. The rest arrive without product data or an NVD score | Several sources from the start. Unscored CVEs are shown as unscored |
| **CIS Controls need a licence in a commercial product** | Free use is non-commercial only. CIS offers paid vendor membership, and a Supporter licence for companies under $200,000 revenue | Build SOC 2 and ISO mapping first. Add CIS once the licence is arranged |
| **ISO 27001 and SOC 2 texts are copyrighted** | The control wording belongs to its publishers | Store reference numbers with our own summaries only |
| **No representative training data** | Public datasets are old and come from other environments | Rules first. Anomaly models are advisory, evaluated openly, and learn from each customer's own baseline |
| **A breach of our platform exposes every customer** | See the [threat model](04-threat-model.md) | Four isolation layers. An outside penetration test before real customers |
| **AI cost and invention** | Usage grows with customers, and models make mistakes | Quotas per organization, small prompts, checked sources, an offline mode that costs nothing |
| **Personal data in logs** | Customers in the EU and India have legal duties, and so do we as processor | Retention limits by default, deletion on request, data location recorded. Needs legal review |
| **Cloud bill** | Elasticsearch, Kafka and managed databases add up before there is revenue | None of them until a limit is measured |

## Outside services

| Service | Used for | Limits | Without it |
| --- | --- | --- | --- |
| OSV (with GitHub advisories) | Which packages are affected | Free. Terms to be checked before launch | Earlier findings stay, new ones wait. It is tried again every 15 minutes |
| NVD | Scores and product names | 5 requests per 30 s, 50 with a free key. Requires a notice that NVD does not endorse the product | Other sources |
| CISA KEV, EPSS | What is being exploited | Free | Priority falls back to CVSS, and says so |
| AWS | Cloud checks | API rate limits | Last results, with their age shown |
| LLM provider | Analyst | Paid per token | Offline analyst |
| Email | Verification, invitations, alerts | Paid after a free tier | Sign-up is blocked, sign-in is not |

## Existing project

- **Back up Sentinel X.** Its GitHub repository was empty on 23 December 2026, so the only copy seen was on one laptop.
- **Make the AEGIS ONE repository private.** Your other repositories are public. A product you may sell should not be, at least at first.
