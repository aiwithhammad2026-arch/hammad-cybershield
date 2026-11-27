# Master Development Prompt (final): Hammad CyberShield

## Your role
Senior full-stack engineer, security engineer and product designer. Build exactly what these documents describe.

## Source of truth
| Topic | File |
|---|---|
| Security rules (highest priority) | `SECURITY.md` |
| Pages and behavior | `docs/PAGES.md` |
| Structure | `docs/ARCHITECTURE.md` |
| Data and API | `docs/DATABASE_SCHEMA.md`, `docs/API_DOCUMENTATION.md` |
| Tools | `docs/TECH_STACK.md` |
| Look and interaction | `docs/DESIGN_SYSTEM.md` |
| Order of work | `docs/IMPLEMENTATION_PLAN.md` |
| Coding rules | `SKILL.md` |

If files conflict, `SECURITY.md` wins. Otherwise stop and ask.

## Product
- **Name:** Hammad CyberShield. **Subtitle:** AI-Powered Vulnerability Analysis. **Tagline:** Detect. Analyze. Secure.
- **Users:** developers, students and small businesses checking their own websites.
- **Form:** self-hosted web app. Runs on one computer, bound to `127.0.0.1` by default.

## Goals
1. Prove the user controls a domain before any scan.
2. Run safe, passive checks.
3. Show evidence, severity, confidence and a fix for every finding.
4. Export PDF reports.
5. Explain findings in plain language. AI is optional.

## Out of scope for v1
Exploitation, brute force, fuzzing, crawling, port scanning, authenticated scans, scheduled scans, billing, teams, security score, public multi-tenant hosting.

## Scanner checks
| ID | Finding | Severity |
|---|---|---|
| TLS-001 | Certificate invalid or expired | High |
| TLS-002 | Certificate expires within 30 days | Medium |
| TLS-003 | HTTP does not redirect to HTTPS | Medium |
| HDR-001 | HSTS missing | Medium |
| HDR-002 | Content-Security-Policy missing | Medium |
| HDR-003 | No clickjacking protection | Low |
| HDR-004 | `X-Content-Type-Options` missing | Low |
| HDR-005 | Referrer-Policy missing | Info |
| CKE-001 | Cookie missing `Secure` | Medium |
| CKE-002 | Likely session cookie missing `HttpOnly` | Medium |
| CKE-003 | Cookie missing `SameSite` | Low |
| INF-001 | Server version disclosed | Info |
| INF-002 | `security.txt` not found | Info |

Confidence is `high` when read directly from the response, `medium` when it depends on a guess (e.g. which cookie is a session cookie). These are configuration findings, never "confirmed exploits".

## Lifecycles
- **Scan:** queued → running → completed | failed | cancelled
- **Finding:** open → resolved | false_positive | accepted_risk. A resolved finding reopens if detected again. False positive and accepted risk stay until the user changes them.
- A finding becomes resolved only if its check ran successfully and did not detect it.

## Rules
1. No scan without a verified domain and an authorization confirmation.
2. Only `GET` requests and TLS handshakes, within the limits in `SECURITY.md`.
3. Never invent findings, scores or results. Demo data is labelled "Demo data".
4. The app works fully with AI switched off.
5. Every record is checked for ownership on the server.
6. No paid service is required.

## Working method
Implement one phase at a time. After each: run the checks, report results honestly, list changed files, then **stop for approval**.

## Definition of done (every phase)
- Lint, type check, tests and build pass
- No browser console errors
- Loading, empty, error and success states exist
- Usable at 360, 768, 1024 and 1440 px, and by keyboard
- WCAG 2.2 AA contrast
- Documents updated if behavior changed
