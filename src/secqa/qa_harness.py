"""Page-Object-Model (POM) & acceptance-test regression harness with requirement traceability."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True)
class Locator:
    """UI locator abstraction used by Page Objects."""

    strategy: str
    selector: str


class MockDriver:
    """Lightweight in-memory UI driver for deterministic POM regression verification."""

    def __init__(self) -> None:
        self.current_route: str = "/login"
        self.dom_text: dict[str, str] = {
            "header.title": "SecQA Portal",
            "login.status": "ready",
            "dashboard.finding_count": "4",
            "finding.status_badge": "FIXED",
            "finding.redaction_banner": "Sanitized View Active",
            "export.status": "idle",
        }
        self.inputs: dict[str, str] = {}
        self.session_headers: dict[str, str] = {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'self'",
        }
        self.role: str = "anonymous"
        self.authenticated: bool = False
        self.action_log: list[str] = []

    def navigate(self, route: str) -> None:
        self.current_route = route
        self.action_log.append(f"navigate:{route}")

    def fill(self, locator: Locator, value: str) -> None:
        self.inputs[locator.selector] = value
        self.action_log.append(f"fill:{locator.selector}")

    def click(self, locator: Locator) -> None:
        self.action_log.append(f"click:{locator.selector}")
        if locator.selector == "login.submit":
            user = self.inputs.get("login.username", "")
            token = self.inputs.get("login.password", "")
            if user == "qa_reviewer" and token == "valid-test-pass":
                self.authenticated = True
                self.role = "reviewer"
                self.current_route = "/dashboard"
                self.dom_text["login.status"] = "authenticated"
            else:
                self.authenticated = False
                self.role = "anonymous"
                self.dom_text["login.status"] = "invalid_credentials"
        elif locator.selector == "export.pdf_button" and self.authenticated:
            self.dom_text["export.status"] = "pdf_ready"
        elif locator.selector == "finding.retest_verify" and self.authenticated:
            self.dom_text["finding.status_badge"] = "FIXED"

    def text_of(self, locator: Locator) -> str:
        return self.dom_text.get(locator.selector, "")


class BasePage:
    """Base Page Object holding driver reference and route assertion."""

    route: str = "/"

    def __init__(self, driver: MockDriver) -> None:
        self.driver = driver

    def open(self) -> None:
        self.driver.navigate(self.route)


class LoginPage(BasePage):
    """POM for the assessment portal login view."""

    route = "/login"
    USERNAME_INPUT = Locator("id", "login.username")
    PASSWORD_INPUT = Locator("id", "login.password")
    SUBMIT_BUTTON = Locator("id", "login.submit")
    STATUS_BANNER = Locator("id", "login.status")

    def sign_in(self, username: str, password: str) -> str:
        self.open()
        self.driver.fill(self.USERNAME_INPUT, username)
        self.driver.fill(self.PASSWORD_INPUT, password)
        self.driver.click(self.SUBMIT_BUTTON)
        return self.driver.text_of(self.STATUS_BANNER)


class ReportDashboardPage(BasePage):
    """POM for the sanitized VAPT reporting dashboard."""

    route = "/dashboard"
    FINDING_COUNT = Locator("id", "dashboard.finding_count")
    EXPORT_PDF_BTN = Locator("id", "export.pdf_button")
    EXPORT_STATUS = Locator("id", "export.status")

    def trigger_pdf_export(self) -> str:
        self.driver.click(self.EXPORT_PDF_BTN)
        return self.driver.text_of(self.EXPORT_STATUS)


class FindingDetailPage(BasePage):
    """POM for individual finding review and retest status view."""

    route = "/findings/VAPT-001"
    STATUS_BADGE = Locator("id", "finding.status_badge")
    REDACTION_BANNER = Locator("id", "finding.redaction_banner")
    RETEST_BTN = Locator("id", "finding.retest_verify")

    def verify_retest_badge(self) -> str:
        self.open()
        self.driver.click(self.RETEST_BTN)
        return self.driver.text_of(self.STATUS_BADGE)


@dataclass(frozen=True)
class RequirementCheck:
    """Single acceptance or security regression check mapped to a requirement ID."""

    check_id: str
    requirement_id: str
    domain: str
    title: str
    verify: Callable[[MockDriver], bool]


@dataclass(frozen=True)
class CheckResult:
    """Execution outcome of a RequirementCheck."""

    check_id: str
    requirement_id: str
    domain: str
    title: str
    passed: bool
    detail: str


@dataclass
class TraceabilityMatrix:
    """Maps requirements to executed QA checks and computes coverage/pass rates."""

    results: list[CheckResult] = field(default_factory=list)

    @property
    def total_checks(self) -> int:
        return len(self.results)

    @property
    def passed_checks(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def pass_rate(self) -> float:
        if not self.results:
            return 0.0
        return round((self.passed_checks / self.total_checks) * 100.0, 2)

    def by_requirement(self) -> dict[str, list[CheckResult]]:
        grouped: dict[str, list[CheckResult]] = {}
        for res in self.results:
            grouped.setdefault(res.requirement_id, []).append(res)
        return grouped


def build_default_qa_checks() -> list[RequirementCheck]:
    """Build 32 acceptance and security regression checks covering auth, reporting, and QA controls."""

    def _auth_driver(driver: MockDriver) -> MockDriver:
        LoginPage(driver).sign_in("qa_reviewer", "valid-test-pass")
        return driver

    specs: list[tuple[str, str, str, str, Callable[[MockDriver], bool]]] = [
        ("QA-01", "REQ-AUTH-01", "Authentication", "Valid reviewer login redirects to dashboard", lambda d: LoginPage(d).sign_in("qa_reviewer", "valid-test-pass") == "authenticated" and d.current_route == "/dashboard"),
        ("QA-02", "REQ-AUTH-01", "Authentication", "Invalid password blocks authentication", lambda d: LoginPage(d).sign_in("qa_reviewer", "wrong-pass") == "invalid_credentials" and not d.authenticated),
        ("QA-03", "REQ-AUTH-02", "Authentication", "Unknown username blocks authentication", lambda d: LoginPage(d).sign_in("unknown", "valid-test-pass") == "invalid_credentials"),
        ("QA-04", "REQ-AUTH-02", "Authentication", "Anonymous role retained on failed sign-in", lambda d: (LoginPage(d).sign_in("bad", "bad"), d.role == "anonymous")[1]),
        ("QA-05", "REQ-AUTH-03", "Authentication", "Reviewer role assigned after successful sign-in", lambda d: (_auth_driver(d), d.role == "reviewer")[1]),
        ("QA-06", "REQ-HDR-01", "Security Headers", "X-Content-Type-Options set to nosniff", lambda d: d.session_headers.get("X-Content-Type-Options") == "nosniff"),
        ("QA-07", "REQ-HDR-01", "Security Headers", "X-Frame-Options denies clickjacking", lambda d: d.session_headers.get("X-Frame-Options") == "DENY"),
        ("QA-08", "REQ-HDR-02", "Security Headers", "Cache-Control prevents sensitive response caching", lambda d: d.session_headers.get("Cache-Control") == "no-store"),
        ("QA-09", "REQ-HDR-02", "Security Headers", "Content-Security-Policy restricts default sources", lambda d: "default-src 'self'" in d.session_headers.get("Content-Security-Policy", "")),
        ("QA-10", "REQ-UI-01", "Reporting UI", "Portal header renders branded title", lambda d: d.dom_text.get("header.title") == "SecQA Portal"),
        ("QA-11", "REQ-UI-01", "Reporting UI", "Dashboard displays numeric finding count", lambda d: d.text_of(ReportDashboardPage.FINDING_COUNT).isdigit()),
        ("QA-12", "REQ-UI-02", "Reporting UI", "Authenticated user can trigger PDF export", lambda d: (_auth_driver(d), ReportDashboardPage(d).trigger_pdf_export() == "pdf_ready")[1]),
        ("QA-13", "REQ-UI-02", "Reporting UI", "Unauthenticated user cannot trigger PDF export", lambda d: ReportDashboardPage(d).trigger_pdf_export() == "idle"),
        ("QA-14", "REQ-UI-03", "Reporting UI", "Finding detail shows active sanitization banner", lambda d: "Sanitized" in d.text_of(FindingDetailPage.REDACTION_BANNER)),
        ("QA-15", "REQ-UI-03", "Reporting UI", "Finding detail navigation updates route cleanly", lambda d: (FindingDetailPage(d).open(), d.current_route == "/findings/VAPT-001")[1]),
        ("QA-16", "REQ-RET-01", "Retest Workflow", "Retest verification updates badge to FIXED", lambda d: (_auth_driver(d), FindingDetailPage(d).verify_retest_badge() == "FIXED")[1]),
        ("QA-17", "REQ-RET-01", "Retest Workflow", "Action log records navigation telemetry", lambda d: (FindingDetailPage(d).open(), "navigate:/findings/VAPT-001" in d.action_log)[1]),
        ("QA-18", "REQ-RET-02", "Retest Workflow", "Action log records form fill steps", lambda d: (LoginPage(d).sign_in("qa_reviewer", "valid-test-pass"), "fill:login.username" in d.action_log)[1]),
        ("QA-19", "REQ-RET-02", "Retest Workflow", "Action log records submit interactions", lambda d: (LoginPage(d).sign_in("qa_reviewer", "valid-test-pass"), "click:login.submit" in d.action_log)[1]),
        ("QA-20", "REQ-QA-01", "Sanitization", "Default driver state contains no raw secrets", lambda d: all("AKIA" not in v for v in d.dom_text.values())),
        ("QA-21", "REQ-QA-01", "Sanitization", "Default driver headers contain no raw bearer tokens", lambda d: all("Bearer " not in v for v in d.session_headers.values())),
        ("QA-22", "REQ-QA-02", "POM Contract", "LoginPage exposes expected route", lambda _d: LoginPage.route == "/login"),
        ("QA-23", "REQ-QA-02", "POM Contract", "ReportDashboardPage exposes expected route", lambda _d: ReportDashboardPage.route == "/dashboard"),
        ("QA-24", "REQ-QA-02", "POM Contract", "FindingDetailPage exposes expected route", lambda _d: FindingDetailPage.route.startswith("/findings/")),
        ("QA-25", "REQ-QA-03", "POM Contract", "All LoginPage locators use id strategy", lambda _d: all(loc.strategy == "id" for loc in (LoginPage.USERNAME_INPUT, LoginPage.PASSWORD_INPUT, LoginPage.SUBMIT_BUTTON))),
        ("QA-26", "REQ-QA-03", "POM Contract", "Export button locator targets export.pdf_button", lambda _d: ReportDashboardPage.EXPORT_PDF_BTN.selector == "export.pdf_button"),
        ("QA-27", "REQ-ACC-01", "Acceptance", "Initial route starts on /login before authentication", lambda d: d.current_route == "/login" and not d.authenticated),
        ("QA-28", "REQ-ACC-01", "Acceptance", "Initial export status starts idle", lambda d: d.dom_text["export.status"] == "idle"),
        ("QA-29", "REQ-ACC-02", "Acceptance", "Empty credentials rejected deterministically", lambda d: LoginPage(d).sign_in("", "") == "invalid_credentials"),
        ("QA-30", "REQ-ACC-02", "Acceptance", "Repeated navigation appends deterministic audit trail", lambda d: (d.navigate("/a"), d.navigate("/b"), d.action_log == ["navigate:/a", "navigate:/b"])[2]),
        ("QA-31", "REQ-ACC-03", "Acceptance", "Missing locator text returns empty string safely", lambda d: d.text_of(Locator("id", "nonexistent.node")) == ""),
        ("QA-32", "REQ-ACC-03", "Acceptance", "Authenticated export workflow records full trace", lambda d: (_auth_driver(d), ReportDashboardPage(d).trigger_pdf_export(), "click:export.pdf_button" in d.action_log)[2]),
    ]

    return [
        RequirementCheck(
            check_id=cid,
            requirement_id=req_id,
            domain=domain,
            title=title,
            verify=fn,
        )
        for cid, req_id, domain, title, fn in specs
    ]


class QASuiteRunner:
    """Executes RequirementChecks against isolated MockDriver instances."""

    def __init__(self, checks: list[RequirementCheck] | None = None) -> None:
        self.checks = checks if checks is not None else build_default_qa_checks()

    def run(self) -> TraceabilityMatrix:
        results: list[CheckResult] = []
        for check in self.checks:
            driver = MockDriver()
            try:
                ok = bool(check.verify(driver))
                detail = "passed" if ok else "assertion returned False"
            except Exception as exc:  # pragma: no cover - defensive guard
                ok = False
                detail = f"exception: {exc}"
            results.append(
                CheckResult(
                    check_id=check.check_id,
                    requirement_id=check.requirement_id,
                    domain=check.domain,
                    title=check.title,
                    passed=ok,
                    detail=detail,
                )
            )
        return TraceabilityMatrix(results=results)
