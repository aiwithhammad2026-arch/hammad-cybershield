# Pages

One application, one navigation. Each page has a folder in `apps/web/src/pages/`.

## Layouts
| Layout | Used by | Contains |
|---|---|---|
| `AuthLayout` | Login, register, password pages | Brand panel and form (stacked on mobile) |
| `AppLayout` | All signed-in pages | `AppSidebar`, `AppHeader`, page outlet |
| `PlainLayout` | Terms, 404, error | Centered content |

**Sidebar order:** Overview, Website Scanner, Scan History, Vulnerabilities, Projects, Reports, AI Assistant, Notifications, Settings.
**Header:** page title, notification count (`GET /notifications`), theme toggle, user menu with sign out (`POST /auth/logout`).
**Every page:** `PageHeader`, loading skeleton, empty state, error state with retry. Filters live in the URL.
**Guard:** the app calls `GET /auth/session`; signed-out users go to `/login` and return afterwards. The server enforces access regardless.

## Public pages
### `/login`
- **Components:** `LoginForm`, `PasswordInput`
- **Does:** sign in; one neutral error message; shows lockout wait time
- **API:** `POST /auth/login`

### `/register`
- **Components:** `RegisterForm`, `PasswordRules`
- **Does:** create the first account, or others if registration is enabled; accept terms
- **API:** `GET /auth/session`, `POST /auth/register`

### `/forgot-password`
- **Components:** `ForgotForm`
- **Does:** send a reset link if email is configured; otherwise show the local reset command. Same reply whether the account exists
- **API:** `GET /auth/session`, `POST /auth/forgot-password`

### `/reset-password`
- **Components:** `ResetForm`
- **Does:** set a new password from a one-time token
- **API:** `POST /auth/reset-password`

### `/terms`
Acceptable use: only scan what you own or may test.

## App pages
### `/dashboard`
- **Components:** `StatCard`, `SeverityChart`, `RecentScans`, `ProjectSummary`, `SecurityEvents`
- **Does:** totals, open critical and high, resolved, severity spread, "New scan"
- **API:** `GET /dashboard/summary`

### `/scanner`
- **Components:** `ProjectPicker`, `ScanForm`, `ScanProgress`
- **Does:** choose a verified project, optional path, confirm authorization, start, watch, cancel. Unverified projects link to verification
- **API:** `GET /projects`, `POST /scans`, `GET /scans/{id}`, `POST /scans/{id}/cancel`

### `/scans`
- **Components:** `DataTable`, `ScanFilters`, `StatusBadge`
- **Does:** search, filter, sort, paginate, open a scan
- **API:** `GET /scans`

### `/scans/:id`
- **Components:** `ScanSummary`, `CheckList`, `SeverityBreakdown`, `FindingList`, `FindingDrawer`
- **Does:** metadata, checks passed/failed/skipped, evidence, fixes, create report
- **API:** `GET /scans/{id}`, `GET /findings/{id}`, `PATCH /findings/{id}`, `POST /reports`

### `/vulnerabilities`
- **Components:** `FindingFilters`, `DataTable`, `FindingDrawer`, `EvidenceStrip`
- **Does:** filter by severity, category, status; search; mark false positive or accepted risk with a reason
- **API:** `GET /findings`, `GET /findings/{id}`, `PATCH /findings/{id}`

### `/projects`
- **Components:** `ProjectTable`, `CreateProjectDialog`
- **Does:** list and create projects with domain, verification, last scan and risk
- **API:** `GET /projects`, `POST /projects`

### `/projects/:id`
- **Components:** `VerificationPanel`, `ScanHistory`, `TrendChart`, `ScopeCard`, `ProjectSettings`
- **Does:** show verification token, verify, history, trend, rename, delete with confirmation
- **API:** `GET /projects/{id}`, `POST /projects/{id}/verify`, `PATCH /projects/{id}`, `DELETE /projects/{id}`, `GET /scans`

### `/reports`
- **Components:** `ReportTable`, `ReportPreview`
- **Does:** history, preview, download PDF, delete
- **API:** `GET /reports`, `GET /reports/{id}`, `GET /reports/{id}/download`, `DELETE /reports/{id}`

### `/ai-assistant`
- **Components:** `FindingPicker`, `ChatThread`, `SuggestedQuestions`, `ProviderNotice`
- **Does:** explain a chosen finding and cite its ID; clear setup message when AI is off
- **API:** `GET /assistant/status`, `GET /findings`, `GET /assistant/messages`, `POST /assistant/messages`

### `/notifications`
- **Components:** `NotificationList`
- **Does:** scan finished or failed, new findings; read state; clear with confirmation
- **API:** `GET /notifications`, `PATCH /notifications/{id}`, `POST /notifications/read-all`, `DELETE /notifications`

### `/settings`
Tabs: **Profile**, **Appearance**, **Notifications**, **Security**, **Account**.
- **Does:** name, theme (dark default), preferences, change password, end sessions, delete account (password required)
- **API:** `GET /me`, `PATCH /me`, `DELETE /me`, `POST /me/password`, `GET /me/sessions`, `DELETE /me/sessions/{id}`

### `*` (404) and error boundary
Friendly message with a link to the dashboard.
