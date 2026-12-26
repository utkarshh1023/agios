# Design system

**The test for every screen:** can a business owner say in ten seconds whether things are fine, and what to do next?

## Principles

1. **Answer first.** Each page opens with one plain sentence: "2 things need attention today." Numbers support it.
2. **One accent, one job for each colour.** Blue is for what you can click. Violet appears only on what the AI wrote, so nobody mistakes a suggestion for a finding. Red, orange and yellow mean severity and nothing else.
3. **Never colour alone.** Severity always has a word and a shape.
4. **Empty is a next step.** "No assets yet. Add your first domain." Never a blank chart, never sample numbers.
5. **Technical detail is one click away**, not in the way.

## Colour

Defined once in `aegis-one-frontend/src/styles/tokens.css`. All 68 combinations of text and surface used across both themes meet WCAG AA (4.5:1); the lowest is 5.17:1.

| Token | Dark | Light | Used for |
| --- | --- | --- | --- |
| `ground` | #0d111b | #f4f6fa | Page |
| `panel` | #141a28 | #ffffff | Cards, sidebar |
| `raised` | #1d2537 | #e9edf5 | Hover, menus, inputs |
| `line` | #2b354c | #d3dae7 | Borders |
| `ink` | #e9edf7 | #131a29 | Main text |
| `soft` | #b4bfd6 | #3f4b63 | Secondary text |
| `accent` | #6ea1ff | #1d54cf | Links, focus, selection |
| `violet` | #b09cff | #6440c9 | AI content only |
| `good` | #45cf94 | #0c6b46 | Healthy |
| `critical` | #ff7373 | #bd1f2d | Critical |
| `high` | #ff9f5a | #a14300 | High |
| `medium` | #f2cc5c | #7a5800 | Medium, warnings |
| `low` | #6fb6e8 | #175f92 | Low |

## Type and space

- **Archivo** for everything, **JetBrains Mono** for addresses, hashes and log lines only.
- Page title 24, section title 17, body 15, table 14, smallest 13. Key figures 32. Nothing smaller than 13.
- Spacing in steps of 4: 8 inside controls, 16 between items, 24 inside cards, 32 between sections.
- Corners: 8 for controls, 12 for cards. One-pixel borders in place of shadows, except on menus and dialogs.

## Layout

- Sidebar 240 px with the 11 sections, folding to icons at 1100 px and to a menu below 768 px.
- Top bar: organization, search (Ctrl K), notifications, documentation, theme, profile.
- Content up to 1360 px wide. Tables become cards on a phone.
- In a demo organization, a banner that cannot be closed: "Sample data. Nothing here is real."

**Sidebar and existing pages**

| Section | Built from Sentinel X |
| --- | --- |
| Overview | Dashboard, redesigned |
| Threat Monitoring | Alerts, Events, Investigate, Detection rules, ATT&CK |
| Attack Surface | Assets, extended |
| Vulnerabilities | Vulnerabilities, extended |
| Attack Path Analysis | New |
| AI Security Analyst | New |
| Cloud Security | New |
| Incident Response | Incidents, extended |
| Compliance | New |
| Reports | New |
| Settings | Users, Sources, Audit, Account, extended |

## Overview page

| Area | Shows |
| --- | --- |
| Top | Greeting, organization, one-sentence posture, last updated |
| Key figures | Posture score, active threats, open vulnerabilities, monitored assets, critical incidents. Each opens its page |
| Middle | Threat activity over time (wide) beside vulnerabilities by severity. Below: risk by area, asset status, recent incidents |
| Bottom | What to do next (three items at most, in plain words), recent alerts, latest activity |

A section stays hidden behind "Show more" until there is data for it, so a new customer sees a short page.

## Motion

120 to 200 ms, only when something opens, moves or arrives. Nothing loops or counts up. All of it stops when the system asks for reduced motion.

## Components

Button, Field, Select, Search, Table, Pager, Card, Key figure, Severity tag, Status, Dialog, Side panel, Toast, Tabs, Menu, Empty, Loading skeleton, Error with retry, Chart frame, Source reference, AI statement.

shadcn/ui supplies the accessible behaviour for menus, dialogs and tabs. Components already in Sentinel X are carried over and restyled. Each has loading, empty, error, keyboard and both-theme states before it counts as finished.
