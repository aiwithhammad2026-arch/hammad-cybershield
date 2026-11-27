# Design System

**Direction:** precise, calm, technical. Evidence first.

## Tokens
| Token | Dark | Light |
|---|---|---|
| `--bg` | `#0B1220` | `#F8FAFC` |
| `--bg-secondary` | `#101A2B` | `#F1F5F9` |
| `--surface` | `#172337` | `#FFFFFF` |
| `--surface-raised` | `#1D2B40` | `#FFFFFF` |
| `--border` | `#29394E` | `#E2E8F0` |
| `--border-control` | `#647B9A` | `#7C8DA6` |
| `--text` | `#F8FAFC` | `#0F172A` |
| `--text-muted` | `#94A3B8` | `#475569` |
| `--accent` | `#BAE6FD` | `#0369A1` |
| `--accent-hover` | `#7DD3FC` | `#075985` |
| `--on-accent` | `#0B1220` | `#FFFFFF` |
| `--critical` | `#F87171` | `#B91C1C` |
| `--high` | `#FB923C` | `#C2410C` |
| `--medium` | `#FBBF24` | `#92400E` |
| `--low` | `#60A5FA` | `#1D4ED8` |
| `--info` | `#94A3B8` | `#475569` |

## Layout and type
- Inter, self-hosted; system monospace for URLs and evidence
- Sizes 12, 14, 16, 20, 24, 32; 4 px spacing grid
- Radius 6 px controls, 10 px cards; borders before shadows; no glow
- Sidebar 248 px, collapsed 72 px (saved), drawer below 1024 px
- Tables become labelled cards below 768 px

## Interaction
- Motion 120 to 220 ms: page fade, sidebar, dialogs; none with reduced motion
- Theme applied before first paint to avoid flashing
- Visible focus ring; targets at least 40 px; dialogs trap focus
- Severity always shows text and icon, never color alone
- Destructive actions need confirmation; toasts confirm success
- Errors say what happened and what to do next

## Shared components
`AppSidebar`, `AppHeader`, `PageHeader`, `ThemeToggle`, `Button`, `Input`, `Select`, `Dialog`, `Dropdown`, `DataTable`, `StatCard`, `SeverityBadge`, `StatusBadge`, `EmptyState`, `ErrorState`, `LoadingSkeleton`, `ConfirmationDialog`, `FindingDrawer`, `EvidenceStrip`, `Toast`.

**Signature element:** `EvidenceStrip` shows check ID, endpoint and observed value in one compact monospace row.
