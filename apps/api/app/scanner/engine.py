from __future__ import annotations

import logging
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.modules.scans import repository
from app.scanner.checks import (
    ALL_CHECK_IDS,
    HTTPS_PAGE_CHECKS,
    CheckResult,
    check_inf_002,
    check_tls_001,
    check_tls_002,
    check_tls_003,
    sanitize_evidence,
)
from app.scanner.client import (
    SafeClient,
    SafeClientError,
    SafeRequestError,
    SafeResponse,
    sanitize_url_for_storage,
)

logger = logging.getLogger(__name__)

SAFE_VERIFY_FAIL_CODE = "REVERIFY_FAILED"
PROJECT_DELETED_CODE = "PROJECT_DELETED"
CANCELLED_CODE = "CANCELLED"


@dataclass
class ScanRunHooks:
    resolver: Any = None
    transport_factory: Any = None
    tls_context_factory: Any = None
    tls_port: int = 443
    tls_connect_ip: str | None = None


def _endpoint(domain: str, path: str) -> str:
    p = path if path.startswith("/") else "/" + path
    return sanitize_url_for_storage(f"https://{domain}{p}")


async def _reverify(client: SafeClient, *, domain: str, token: str) -> bool:
    # DNS TXT first
    try:
        txt_values = await client.lookup_verify_txt(domain)
        expected = f"cybershield-verify={token}"
        if any(v.strip() == expected for v in txt_values):
            return True
    except SafeClientError:
        pass
    except Exception:  # noqa: S110
        pass
    # File fallback
    try:
        url = f"https://{domain}/.well-known/cybershield.txt"
        resp = await client.fetch_url(url)
        if resp.status_code == 200 and resp.text.strip() == token:
            return True
    except SafeClientError:
        pass
    except Exception:  # noqa: S110
        pass
    return False


async def _persist_check_and_finding(
    session_local: async_sessionmaker[AsyncSession],
    *,
    scan: Any,
    project: Any,
    result: CheckResult,
) -> tuple[bool, bool, str | None]:
    """Persist check/finding. Returns (created, reopened, severity) for new/reopened findings."""
    async with session_local() as db:
        # final-write-if-still-running guard is enforced by checking scan status
        current = await repository.get_scan_by_id(db, scan.id)
        if current is None or current.status != "running":
            await db.rollback()
            return (False, False, None)
        await repository.upsert_scan_check(
            db, scan_id=scan.id, check_id=result.check_id, outcome=result.outcome
        )
        created = False
        reopened = False
        severity: str | None = None
        if result.outcome == "failed":
            _finding, created, reopened = await repository.record_finding(
                db,
                project_id=project.id,
                scan_id=scan.id,
                check_id=result.check_id,
                endpoint=result.endpoint,
                subject=result.subject,
                category=result.category,
                severity=result.severity,
                confidence=result.confidence,
                evidence=result.evidence,
            )
            severity = result.severity
            await repository.resolve_findings_for_successful_check(
                db,
                project_id=project.id,
                check_id=result.check_id,
                endpoint=result.endpoint,
                seen_subjects={result.subject},
            )
        elif result.outcome == "passed":
            await repository.resolve_findings_for_successful_check(
                db,
                project_id=project.id,
                check_id=result.check_id,
                endpoint=result.endpoint,
                seen_subjects=set(),
            )
        # error/skipped: do not resolve, do not create findings
        await db.commit()
        return (created, reopened, severity)


async def _mark_remaining(
    session_local: async_sessionmaker[AsyncSession],
    *,
    scan: Any,
    project: Any,
    check_ids: list[str],
    outcome: str,
    endpoint: str,
    reason: str,
) -> None:
    for cid in check_ids:
        res = CheckResult(
            check_id=cid,
            outcome=outcome,
            title=cid,
            category=_category_for(cid),
            severity="info",
            confidence="low",
            endpoint=endpoint,
            subject="",
            evidence=sanitize_evidence(reason),
        )
        await _persist_check_and_finding(session_local, scan=scan, project=project, result=res)


def _category_for(check_id: str) -> str:
    if check_id.startswith("TLS"):
        return "tls"
    if check_id.startswith("HDR"):
        return "headers"
    if check_id.startswith("CKE"):
        return "cookies"
    return "disclosure"


async def _is_cancelled(session_local: async_sessionmaker[AsyncSession], scan_id: str) -> bool:
    async with session_local() as db:
        return await repository.is_scan_cancel_requested(db, scan_id)


async def _finalize(
    session_local: async_sessionmaker[AsyncSession],
    *,
    scan_id: str,
    status: str,
    progress: int,
    error_code: str | None = None,
) -> bool:
    async with session_local() as db:
        ok = await repository.finalize_scan_if_running(
            db, scan_id=scan_id, status=status, progress=progress, error_code=error_code
        )
        await db.commit()
        return ok


async def run_scan(
    scan_id: str,
    session_local: async_sessionmaker[AsyncSession],
    *,
    hooks: ScanRunHooks | None = None,
) -> None:
    hooks = hooks or ScanRunHooks()
    # Load scan+project in short tx
    async with session_local() as db:
        row = await repository.get_scan_with_project(db, scan_id)
        if row is None:
            return
        scan, project_obj = row
        project = project_obj
        if scan.status != "running":
            return
        scan_snapshot = SimpleNamespace(
            id=scan.id,
            project_id=scan.project_id,
            path=scan.path,
            status=scan.status,
            progress=scan.progress,
            cancel_requested=scan.cancel_requested,
            authorized_at=scan.authorized_at,
            error_code=scan.error_code,
            created_at=scan.created_at,
            started_at=scan.started_at,
            heartbeat_at=scan.heartbeat_at,
            finished_at=scan.finished_at,
        )
        domain = project.domain
        token = project.verification_token
        project_snapshot = SimpleNamespace(
            id=project.id,
            owner_id=project.owner_id,
            name=project.name,
            domain=project.domain,
            verification_token=project.verification_token,
            created_at=project.created_at,
            verified_at=project.verified_at,
        )
        # don't keep tx open
        await db.rollback()

    endpoint = _endpoint(domain, scan_snapshot.path)
    all_checks = list(ALL_CHECK_IDS)

    client = SafeClient(
        resolver=hooks.resolver,
        transport_factory=hooks.transport_factory,
        tls_context_factory=hooks.tls_context_factory,
        tls_port=hooks.tls_port,
        tls_connect_ip=hooks.tls_connect_ip,
    )
    if True:
        completed = 0
        total = len(all_checks)
        new_critical = 0
        new_high = 0
        reopened_critical = 0
        reopened_high = 0

        async def _notify_after_finalize(status: str) -> None:
            # Best-effort only; never affects scan result.
            from app.modules.notifications.service import create_scan_notifications_best_effort

            try:
                await create_scan_notifications_best_effort(
                    session_local,
                    scan_id=scan_id,
                    project_id=project_snapshot.id,
                    owner_id=project_snapshot.owner_id,
                    status=status,
                    new_critical=new_critical,
                    new_high=new_high,
                    reopened_critical=reopened_critical,
                    reopened_high=reopened_high,
                )
            except Exception:
                logger.warning("notification_hook_failed scan_id=%s", scan_id, exc_info=True)

        async def finalize_and_notify(
            *_args: object,
            status: str,
            progress: int,
            error_code: str | None = None,
            **_kwargs: object,
        ) -> bool:
            ok = await _finalize(
                session_local,
                scan_id=scan_id,
                status=status,
                progress=progress,
                error_code=error_code,
            )
            if ok and status in {"completed", "failed"}:
                await _notify_after_finalize(status)
            return ok

        # Re-verification first
        if await _is_cancelled(session_local, scan_id):
            await finalize_and_notify(
                session_local, scan_id=scan_id, status="cancelled", progress=scan_snapshot.progress
            )
            return
        try:
            verified = await _reverify(client, domain=domain, token=token)
        except Exception:
            verified = False
        if not verified:
            # fail scan with safe code, send no check requests, keep verified_at
            await finalize_and_notify(
                session_local,
                scan_id=scan_id,
                status="failed",
                progress=100,
                error_code=SAFE_VERIFY_FAIL_CODE,
            )
            return

        remaining = list(all_checks)

        async def _step(result: CheckResult) -> bool:
            nonlocal completed, new_critical, new_high, reopened_critical, reopened_high
            created, reopened, severity = await _persist_check_and_finding(
                session_local, scan=scan_snapshot, project=project_snapshot, result=result
            )
            if created and severity == "critical":
                new_critical += 1
            elif created and severity == "high":
                new_high += 1
            elif reopened and severity == "critical":
                reopened_critical += 1
            elif reopened and severity == "high":
                reopened_high += 1
            completed += 1
            progress = min(99, int(completed * 100 / total))
            async with session_local() as db:
                ok = await repository.update_scan_progress_if_running(
                    db, scan_id=scan_id, progress=progress
                )
                await db.commit()
                if not ok:
                    return False
            return True

        def _budget_or_timeout_outcome(exc: Exception) -> str:
            msg = str(exc).lower()
            if "budget" in msg or "limit exceeded" in msg or "deadline" in msg or "timeout" in msg:
                return "error"
            return "error"

        # TLS-001
        if await _is_cancelled(session_local, scan_id):
            await finalize_and_notify(
                session_local,
                scan_id=scan_id,
                status="cancelled",
                progress=min(99, int(completed * 100 / total)),
            )
            return
        tls_cert_problem = False
        probe = None
        if "TLS-001" in remaining:
            remaining.remove("TLS-001")
            try:
                probe = await client.probe_tls(domain)
                tls_result = check_tls_001(probe, endpoint=endpoint)
                cert_problem = {"expired", "hostname_mismatch", "untrusted", "self_signed"}
                tls_cert_problem = probe.error_category in cert_problem
            except SafeRequestError as exc:
                msg = str(exc).lower()
                tls_result = CheckResult(
                    "TLS-001",
                    "error",
                    "Certificate invalid or expired",
                    "tls",
                    "high",
                    "low",
                    endpoint,
                    "tls",
                    sanitize_evidence(str(exc)),
                )
                if "budget" in msg or "deadline" in msg or "limit exceeded" in msg:
                    if not await _step(tls_result):
                        return
                    # TLS-002 also can't run
                    if "TLS-002" in remaining:
                        remaining.remove("TLS-002")
                        await _step(
                            CheckResult(
                                "TLS-002",
                                "error",
                                "Certificate expires within 30 days",
                                "tls",
                                "medium",
                                "low",
                                endpoint,
                                "tls",
                                sanitize_evidence(str(exc)),
                            )
                        )
                    await _mark_remaining(
                        session_local,
                        scan=scan_snapshot,
                        project=project_snapshot,
                        check_ids=list(remaining),
                        outcome="error",
                        endpoint=endpoint,
                        reason="Scan budget or deadline exhausted",
                    )
                    remaining.clear()
                    await finalize_and_notify(
                        session_local, scan_id=scan_id, status="completed", progress=100
                    )
                    return
            except Exception as exc:
                tls_result = CheckResult(
                    "TLS-001",
                    "error",
                    "Certificate invalid or expired",
                    "tls",
                    "high",
                    "low",
                    endpoint,
                    "tls",
                    sanitize_evidence(f"Check error: {type(exc).__name__}"),
                )
            if not await _step(tls_result):
                return
        # TLS-002 uses the TLS-001 probe
        if "TLS-002" in remaining:
            remaining.remove("TLS-002")
            try:
                if probe is None:
                    tls2 = CheckResult(
                        "TLS-002",
                        "skipped",
                        "Certificate expires within 30 days",
                        "tls",
                        "medium",
                        "high",
                        endpoint,
                        "tls",
                        "No certificate info",
                    )
                else:
                    tls2 = check_tls_002(probe, endpoint=endpoint)
            except Exception as exc:
                tls2 = CheckResult(
                    "TLS-002",
                    "error",
                    "Certificate expires within 30 days",
                    "tls",
                    "medium",
                    "low",
                    endpoint,
                    "tls",
                    sanitize_evidence(f"Check error: {type(exc).__name__}"),
                )
            if not await _step(tls2):
                return

        # Fetch HTTPS page once and reuse for HDR, CKE, INF-001
        https_page: SafeResponse | None = None
        https_page_error: str | None = None
        https_checks = [
            "HDR-001",
            "HDR-002",
            "HDR-003",
            "HDR-004",
            "HDR-005",
            "CKE-001",
            "CKE-002",
            "CKE-003",
            "INF-001",
        ]
        if await _is_cancelled(session_local, scan_id):
            await finalize_and_notify(
                session_local,
                scan_id=scan_id,
                status="cancelled",
                progress=min(99, int(completed * 100 / total)),
            )
            return

        if tls_cert_problem:
            # Other HTTPS checks are skipped
            for cid in https_checks:
                if cid in remaining:
                    remaining.remove(cid)
                res = CheckResult(
                    cid,
                    "skipped",
                    cid,
                    _category_for(cid),
                    "info",
                    "high",
                    endpoint,
                    "",
                    "Skipped due to TLS certificate problem",
                )
                if not await _step(res):
                    return
        else:
            # try fetch shared page
            try:
                https_page = await client.fetch_url(f"https://{domain}{scan_snapshot.path}")
            except SafeRequestError as exc:
                https_page_error = sanitize_evidence(str(exc))
                msg = str(exc).lower()
                if "budget" in msg or "deadline" in msg or "limit exceeded" in msg:
                    for cid, _fn in [
                        ("HDR-001", None),
                        ("HDR-002", None),
                        ("HDR-003", None),
                        ("HDR-004", None),
                        ("HDR-005", None),
                        ("CKE-001", None),
                        ("CKE-002", None),
                        ("CKE-003", None),
                        ("INF-001", None),
                    ]:
                        if cid in remaining:
                            remaining.remove(cid)
                            res = CheckResult(
                                cid,
                                "error",
                                cid,
                                _category_for(cid),
                                "info",
                                "low",
                                endpoint,
                                "",
                                sanitize_evidence(str(exc)),
                            )
                            if not await _step(res):
                                return
                    # TLS-003 and INF-002 also remaining
                    await _mark_remaining(
                        session_local,
                        scan=scan_snapshot,
                        project=project_snapshot,
                        check_ids=list(remaining),
                        outcome="error",
                        endpoint=endpoint,
                        reason="Scan budget or deadline exhausted",
                    )
                    remaining.clear()
                    await finalize_and_notify(
                        session_local, scan_id=scan_id, status="completed", progress=100
                    )
                    return
            except SafeClientError as exc:
                https_page_error = sanitize_evidence(str(exc))
            except Exception as exc:
                https_page_error = sanitize_evidence(f"Request failed: {type(exc).__name__}")

            for fn in HTTPS_PAGE_CHECKS:
                cid = fn.__name__.replace("check_", "").upper().replace("_", "-")
                # derive cid from known mapping; easier to compute
            # run by explicit mapping
            https_fn_map = [
                ("HDR-001", HTTPS_PAGE_CHECKS[0]),
                ("HDR-002", HTTPS_PAGE_CHECKS[1]),
                ("HDR-003", HTTPS_PAGE_CHECKS[2]),
                ("HDR-004", HTTPS_PAGE_CHECKS[3]),
                ("HDR-005", HTTPS_PAGE_CHECKS[4]),
                ("CKE-001", HTTPS_PAGE_CHECKS[5]),
                ("CKE-002", HTTPS_PAGE_CHECKS[6]),
                ("CKE-003", HTTPS_PAGE_CHECKS[7]),
                ("INF-001", HTTPS_PAGE_CHECKS[8]),
            ]
            for cid, fn in https_fn_map:
                if cid not in remaining:
                    continue
                remaining.remove(cid)
                if await _is_cancelled(session_local, scan_id):
                    await finalize_and_notify(
                        session_local,
                        scan_id=scan_id,
                        status="cancelled",
                        progress=min(99, int(completed * 100 / total)),
                    )
                    return
                try:
                    if https_page is None:
                        # If we couldn't get page: timeout/network/budget -> error or skipped
                        outcome = (
                            "skipped"
                            if https_page_error and "refused" in https_page_error.lower()
                            else "error"
                        )
                        res = CheckResult(
                            cid,
                            outcome,
                            cid,
                            _category_for(cid),
                            "info",
                            "low",
                            endpoint,
                            "",
                            sanitize_evidence(
                                f"HTTPS page unavailable: {https_page_error or 'unknown'}"
                            ),
                        )
                    else:
                        res = fn(https_page, endpoint=endpoint)
                except Exception as exc:
                    res = CheckResult(
                        cid,
                        "error",
                        cid,
                        _category_for(cid),
                        "info",
                        "low",
                        endpoint,
                        "",
                        sanitize_evidence(f"Check error: {type(exc).__name__}"),
                    )
                if not await _step(res):
                    return

        # TLS-003 uses no-follow
        if "TLS-003" in remaining:
            remaining.remove("TLS-003")
            if await _is_cancelled(session_local, scan_id):
                await finalize_and_notify(
                    session_local,
                    scan_id=scan_id,
                    status="cancelled",
                    progress=min(99, int(completed * 100 / total)),
                )
                return
            try:
                http_url = f"http://{domain}{scan_snapshot.path}"
                resp = await client.fetch_url(http_url, follow_redirects=False)
                res = check_tls_003(resp, endpoint=f"http://{domain}{scan_snapshot.path}")
            except SafeRequestError as exc:
                msg = str(exc).lower()
                if (
                    "timed out" in msg
                    or "failed" in msg
                    or "refused" in msg
                    or "unreachable" in msg
                ):
                    # port 80 closed / connection refused / timeout -> skipped per rules
                    res = check_tls_003(
                        None,
                        endpoint=f"http://{domain}{scan_snapshot.path}",
                        error="connect failed",
                    )
                elif "budget" in msg or "deadline" in msg or "limit exceeded" in msg:
                    res = CheckResult(
                        "TLS-003",
                        "error",
                        "HTTP redirects to HTTPS",
                        "tls",
                        "medium",
                        "low",
                        f"http://{domain}{scan_snapshot.path}",
                        "http",
                        sanitize_evidence(str(exc)),
                    )
                    if not await _step(res):
                        return
                    await _mark_remaining(
                        session_local,
                        scan=scan_snapshot,
                        project=project_snapshot,
                        check_ids=list(remaining),
                        outcome="error",
                        endpoint=endpoint,
                        reason="Scan budget or deadline exhausted",
                    )
                    remaining.clear()
                    await finalize_and_notify(
                        session_local, scan_id=scan_id, status="completed", progress=100
                    )
                    return
                else:
                    res = CheckResult(
                        "TLS-003",
                        "error",
                        "HTTP redirects to HTTPS",
                        "tls",
                        "medium",
                        "low",
                        f"http://{domain}{scan_snapshot.path}",
                        "http",
                        sanitize_evidence(str(exc)),
                    )
            except SafeClientError as exc:
                res = check_tls_003(
                    None,
                    endpoint=f"http://{domain}{scan_snapshot.path}",
                    error=sanitize_evidence(str(exc)),
                )
            except Exception as exc:
                res = CheckResult(
                    "TLS-003",
                    "error",
                    "HTTP redirects to HTTPS",
                    "tls",
                    "medium",
                    "low",
                    f"http://{domain}{scan_snapshot.path}",
                    "http",
                    sanitize_evidence(f"Check error: {type(exc).__name__}"),
                )
            if not await _step(res):
                return

        # INF-002 security.txt (HTTPS - skipped if TLS cert problem)
        if "INF-002" in remaining:
            remaining.remove("INF-002")
            if await _is_cancelled(session_local, scan_id):
                await finalize_and_notify(
                    session_local,
                    scan_id=scan_id,
                    status="cancelled",
                    progress=min(99, int(completed * 100 / total)),
                )
                return
            if tls_cert_problem:
                res = CheckResult(
                    "INF-002",
                    "skipped",
                    "security.txt present",
                    "disclosure",
                    "info",
                    "high",
                    f"https://{domain}/.well-known/security.txt",
                    "/.well-known/security.txt",
                    "Skipped due to TLS certificate problem",
                )
            else:
                try:
                    sec_url = f"https://{domain}/.well-known/security.txt"
                    resp = await client.fetch_url(sec_url)
                    res = check_inf_002(resp, endpoint=f"https://{domain}/.well-known/security.txt")
                except SafeRequestError as exc:
                    msg = str(exc).lower()
                    if "budget" in msg or "deadline" in msg or "limit exceeded" in msg:
                        res = CheckResult(
                            "INF-002",
                            "error",
                            "security.txt present",
                            "disclosure",
                            "low",
                            "low",
                            f"https://{domain}/.well-known/security.txt",
                            "/.well-known/security.txt",
                            sanitize_evidence(str(exc)),
                        )
                        if not await _step(res):
                            return
                        await _mark_remaining(
                            session_local,
                            scan=scan_snapshot,
                            project=project_snapshot,
                            check_ids=list(remaining),
                            outcome="error",
                            endpoint=endpoint,
                            reason="Scan budget or deadline exhausted",
                        )
                        remaining.clear()
                        await finalize_and_notify(
                            session_local, scan_id=scan_id, status="completed", progress=100
                        )
                        return
                    else:
                        res = check_inf_002(
                            None,
                            endpoint=f"https://{domain}/.well-known/security.txt",
                            error=sanitize_evidence(str(exc)),
                        )
                except SafeClientError as exc:
                    res = check_inf_002(
                        None,
                        endpoint=f"https://{domain}/.well-known/security.txt",
                        error=sanitize_evidence(str(exc)),
                    )
                except Exception as exc:
                    res = CheckResult(
                        "INF-002",
                        "error",
                        "security.txt present",
                        "disclosure",
                        "low",
                        "low",
                        f"https://{domain}/.well-known/security.txt",
                        "/.well-known/security.txt",
                        sanitize_evidence(f"Check error: {type(exc).__name__}"),
                    )
            if not await _step(res):
                return

        # Any remaining checks (shouldn't happen) -> skipped/error
        if remaining:
            await _mark_remaining(
                session_local,
                scan=scan_snapshot,
                project=project_snapshot,
                check_ids=remaining,
                outcome="skipped",
                endpoint=endpoint,
                reason="Not executed",
            )
            remaining.clear()

        # finalize
        if await _is_cancelled(session_local, scan_id):
            await finalize_and_notify(
                session_local, scan_id=scan_id, status="cancelled", progress=100
            )
        else:
            await finalize_and_notify(
                session_local, scan_id=scan_id, status="completed", progress=100
            )
