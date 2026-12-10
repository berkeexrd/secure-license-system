"""Shared Python 3.12 + Playwright 1.65.2 browser audit helpers for E2E UI tests."""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
from typing import Any, Iterable

from playwright.sync_api import (
    Browser,
    BrowserContext,
    ConsoleMessage,
    Page,
    Playwright,
    Response,
    TimeoutError as PlaywrightTimeoutError,
    sync_playwright,
)

REQUIRED_ENV_KEYS = (
    "baseUrl",
    "httpHost",
    "httpPort",
    "tlsHost",
    "tlsPort",
    "certPath",
    "keyPath",
    "spkiSha256",
    "dbPath",
    "vaultDir",
    "tempDir",
    "metricsToken",
    "masterKek",
    "keyPepper",
    "tokenPepper",
    "webhookAllowPort",
    "admin",
)

SENSITIVE_KEY_RE = re.compile(
    r"(auth|session|token|csrf|jwt|bearer|password|passwd|secret|api[_-]?key|lease|cookie|credential|refresh|access[_-]?key)",
    re.IGNORECASE,
)
BENIGN_UI_KEYS = {
    "theme",
    "color-theme",
    "ui-theme",
    "locale",
    "lang",
    "language",
    "i18nextlng",
    "sidebar",
    "sidebar-collapsed",
    "sidebar_state",
    "sls-theme",
    "sls-locale",
    "sls-sidebar",
}
JWT_VALUE_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
SECRET_PREFIX_RE = re.compile(r"(^|[\s\"'])(slsk_[A-Za-z0-9_-]+|whsec_[A-Za-z0-9+/=]+|Bearer\s+\S+)")
HTTP_STATUS_CONSOLE_RE = re.compile(r"status of (\d{3})\b")


def load_e2e_env(env_file: str | None = None) -> dict[str, Any]:
    """Load and validate the shared E2E environment JSON referenced by `E2E_ENV_FILE`."""
    path = env_file or os.environ.get("E2E_ENV_FILE")
    if not path:
        raise RuntimeError("E2E_ENV_FILE environment variable is not set.")

    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    if not isinstance(data, dict):
        raise RuntimeError(f"E2E_ENV_FILE ({path}) must contain a JSON object.")

    missing = [k for k in REQUIRED_ENV_KEYS if k not in data or data[k] is None]
    if missing:
        raise RuntimeError(f"E2E_ENV_FILE ({path}) missing required keys: {', '.join(missing)}")

    admin = data.get("admin")
    if not isinstance(admin, dict) or not all(admin.get(k) for k in ("username", "email", "password")):
        raise RuntimeError(f"E2E_ENV_FILE ({path}) admin object must contain username, email, and password.")

    return data


def emit_json_result(payload: dict[str, Any]) -> None:
    """Emit a single-line structured JSON result to stdout for `runPlaywrightScript`."""
    sys.stdout.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n")
    sys.stdout.flush()


def assert_no_storage_tokens(page: Page, extra_secrets: Iterable[str] | None = None) -> None:
    """Assert neither `localStorage` nor `sessionStorage` stores any auth/session/CSRF/API tokens."""
    storage_dump: dict[str, dict[str, str]] = page.evaluate(
        """() => {
            const readAll = (store) => {
                const out = {};
                if (!store) return out;
                for (let i = 0; i < store.length; i++) {
                    const k = store.key(i);
                    if (k !== null) out[k] = String(store.getItem(k) ?? '');
                }
                return out;
            };
            return {
                localStorage: readAll(window.localStorage),
                sessionStorage: readAll(window.sessionStorage),
            };
        }"""
    )

    cookie_values = {
        c["value"]
        for c in page.context.cookies()
        if isinstance(c.get("value"), str) and len(c["value"]) >= 12
    }
    secret_literals = set(cookie_values)
    if extra_secrets:
        for s in extra_secrets:
            if isinstance(s, str) and len(s) >= 8:
                secret_literals.add(s)

    violations: list[str] = []
    for store_name, entries in storage_dump.items():
        for key, value in entries.items():
            key_lower = key.strip().lower()
            if key_lower not in BENIGN_UI_KEYS and SENSITIVE_KEY_RE.search(key):
                violations.append(f"{store_name}[{key!r}] matches sensitive auth/token key pattern")
                continue
            if JWT_VALUE_RE.search(value):
                violations.append(f"{store_name}[{key!r}] contains a JWT token value")
                continue
            if SECRET_PREFIX_RE.search(value):
                violations.append(f"{store_name}[{key!r}] contains a Bearer/API/webhook secret value")
                continue
            for secret in secret_literals:
                if secret in value:
                    violations.append(f"{store_name}[{key!r}] leaks an active cookie or secret token")
                    break

    if violations:
        raise AssertionError("Browser storage token audit failed:\n  - " + "\n  - ".join(violations))


def _first_visible_locator(candidates: list[Any], timeout_ms: int = 10_000) -> Any:
    """Return the first locator in `candidates` that exists and is visible,
    filtering each candidate with `.filter(visible=True)` and waiting asynchronously
    via Playwright `.or_()` (SPA hydration & responsive hidden-element safe)."""
    if not candidates:
        raise ValueError("_first_visible_locator requires at least one candidate locator.")

    visible_candidates = [loc.filter(visible=True) for loc in candidates]
    for vloc in visible_candidates:
        try:
            if vloc.count() > 0:
                return vloc.first
        except Exception:
            continue

    combined = visible_candidates[0]
    for vloc in visible_candidates[1:]:
        combined = combined.or_(vloc)

    combined.first.wait_for(state="visible", timeout=timeout_ms)

    for vloc in visible_candidates:
        try:
            if vloc.count() > 0:
                return vloc.first
        except Exception:
            continue

    return combined.first


def login_admin(
    page: Page,
    base_url: str,
    username: str,
    password: str,
    timeout_ms: int = 15_000,
) -> str:
    """Log into the Admin Console UI at `/login` using accessible resilient locators."""
    login_url = f"{base_url.rstrip('/')}/login"
    page.goto(login_url, wait_until="domcontentloaded", timeout=timeout_ms)

    username_input = _first_visible_locator(
        [
            page.locator('input[name="username"]'),
            page.locator('input[autocomplete="username"]'),
            page.get_by_label(re.compile(r"username|kullan[ıi]c[ıi]", re.IGNORECASE)),
            page.locator('form input[type="text"]'),
            page.locator('input[type="text"]'),
        ],
        timeout_ms=timeout_ms,
    )
    password_input = _first_visible_locator(
        [
            page.locator('input[name="password"]'),
            page.locator('input[type="password"]'),
            page.get_by_label(re.compile(r"password|[şs]ifre", re.IGNORECASE)),
        ],
        timeout_ms=timeout_ms,
    )
    submit_btn = _first_visible_locator(
        [
            page.locator('button[type="submit"]'),
            page.get_by_role("button", name=re.compile(r"sign\s*in|log\s*in|login|giri[şs]", re.IGNORECASE)),
        ],
        timeout_ms=timeout_ms,
    )

    username_input.fill(username)
    password_input.fill(password)
    submit_btn.click()

    page.wait_for_function(
        "() => !window.location.pathname.replace(/\\/+$/, '').endsWith('/login')",
        timeout=timeout_ms,
    )
    page.wait_for_load_state("domcontentloaded", timeout=timeout_ms)
    try:
        page.wait_for_load_state("networkidle", timeout=min(2000, timeout_ms))
    except PlaywrightTimeoutError:
        pass
    return page.url


def assert_no_horizontal_overflow(
    page: Page,
    viewport_width: int,
    viewport_height: int | None = None,
) -> dict[str, Any]:
    """Assert zero horizontal page overflow at `viewport_width` (`scrollWidth <= viewport_width`)."""
    current = page.viewport_size or {"width": viewport_width, "height": viewport_height or 900}
    target_height = viewport_height if viewport_height is not None else current["height"]
    if current["width"] != viewport_width or current["height"] != target_height:
        page.set_viewport_size({"width": viewport_width, "height": target_height})
        page.evaluate("() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")

    metrics: dict[str, Any] = page.evaluate(
        """(vw) => {
            const docEl = document.documentElement;
            const offenders = [];
            for (const el of document.querySelectorAll('*')) {
                const rect = el.getBoundingClientRect();
                if (rect.width > 0 && rect.height > 0 && rect.right > vw + 1) {
                    offenders.push({
                        tag: el.tagName.toLowerCase(),
                        id: el.id || '',
                        right: Math.round(rect.right),
                        width: Math.round(rect.width),
                    });
                    if (offenders.length >= 5) break;
                }
            }
            return {
                scrollWidth: docEl.scrollWidth,
                clientWidth: docEl.clientWidth,
                viewportWidth: vw,
                offenders,
            };
        }""",
        viewport_width,
    )

    if metrics["scrollWidth"] > viewport_width:
        raise AssertionError(
            f"Horizontal overflow at {viewport_width}px: scrollWidth={metrics['scrollWidth']} > {viewport_width} "
            f"(offenders={metrics['offenders']})"
        )
    return metrics


class BrowserAuditContext:
    """Headless Chromium Playwright session that audits console errors, pageerrors,
    5xx responses, browser storage tokens, and responsive overflow."""

    def __init__(
        self,
        *,
        viewport: dict[str, int] | None = None,
        headless: bool = True,
        ignore_https_errors: bool = True,
    ) -> None:
        self.viewport = viewport or {"width": 1440, "height": 900}
        self.headless = headless
        self.ignore_https_errors = ignore_https_errors

        self._playwright: Playwright | None = None
        self.browser: Browser | None = None
        self.context: BrowserContext | None = None
        self.page: Page | None = None

        self.console_errors: list[dict[str, Any]] = []
        self.ignored_console_errors: list[dict[str, Any]] = []
        self.page_errors: list[str] = []
        self.server_errors: list[dict[str, Any]] = []
        self._expected_4xx_stack: list[set[int]] = []

    def __enter__(self) -> "BrowserAuditContext":
        os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", "/opt/ms-playwright")
        self._playwright = sync_playwright().start()
        self.browser = self._playwright.chromium.launch(headless=self.headless)
        self.context = self.browser.new_context(
            viewport=self.viewport,
            ignore_https_errors=self.ignore_https_errors,
        )
        self.page = self.new_page()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close Playwright context, browser, and driver cleanly (idempotent)."""
        for resource in (self.context, self.browser):
            if resource is not None:
                try:
                    resource.close()
                except Exception:
                    pass
        self.context = None
        self.browser = None
        self.page = None
        if self._playwright is not None:
            try:
                self._playwright.stop()
            except Exception:
                pass
            self._playwright = None

    def _current_expected_4xx(self) -> set[int]:
        allowed: set[int] = set()
        for layer in self._expected_4xx_stack:
            allowed.update(layer)
        return allowed

    @contextlib.contextmanager
    def expect_http_error_status(self, statuses: Iterable[int]):
        """Allow Chromium's automatic resource-load console error ONLY for deliberate 4xx negative tests.
        NEVER suppresses 5xx responses or JavaScript pageerror exceptions."""
        normalized: set[int] = set()
        for code in statuses:
            if not isinstance(code, int) or code < 400 or code >= 500:
                raise ValueError(f"expect_http_error_status only permits 4xx status codes (got {code!r}).")
            normalized.add(code)
        self._expected_4xx_stack.append(normalized)
        try:
            yield
        finally:
            self._expected_4xx_stack.pop()

    def attach_page(self, page: Page) -> Page:
        """Attach console error, pageerror, and 5xx response listeners to `page`."""

        def on_console(msg: ConsoleMessage) -> None:
            if msg.type != "error":
                return
            entry = {
                "type": msg.type,
                "text": msg.text,
                "location": msg.location,
            }
            expected_4xx = self._current_expected_4xx()
            if expected_4xx:
                match = HTTP_STATUS_CONSOLE_RE.search(msg.text)
                if match and int(match.group(1)) in expected_4xx and "Failed to load resource" in msg.text:
                    self.ignored_console_errors.append(entry)
                    return
            self.console_errors.append(entry)

        def on_pageerror(err: Exception) -> None:
            self.page_errors.append(str(err))

        def on_response(res: Response) -> None:
            if res.status >= 500:
                self.server_errors.append(
                    {
                        "status": res.status,
                        "url": res.url,
                        "method": res.request.method,
                    }
                )

        page.on("console", on_console)
        page.on("pageerror", on_pageerror)
        page.on("response", on_response)
        return page

    def new_page(self) -> Page:
        """Create and attach a new tracked Playwright page."""
        if self.context is None:
            raise RuntimeError("BrowserAuditContext has not been entered.")
        page = self.context.new_page()
        return self.attach_page(page)

    def assert_no_storage_tokens(self, page: Page | None = None, extra_secrets: Iterable[str] | None = None) -> None:
        target = page or self.page
        if target is None:
            raise RuntimeError("No active page available for storage audit.")
        assert_no_storage_tokens(target, extra_secrets=extra_secrets)

    def login_admin(
        self,
        page: Page,
        base_url: str,
        username: str,
        password: str,
        timeout_ms: int = 15_000,
    ) -> str:
        return login_admin(page, base_url, username, password, timeout_ms=timeout_ms)

    def assert_no_horizontal_overflow(
        self,
        page: Page,
        viewport_width: int,
        viewport_height: int | None = None,
    ) -> dict[str, Any]:
        return assert_no_horizontal_overflow(page, viewport_width, viewport_height)

    def assert_clean_audit(self) -> None:
        """Fail if ANY console error, pageerror, or 5xx HTTP response was observed."""
        problems: list[str] = []
        if self.console_errors:
            problems.append(f"console errors ({len(self.console_errors)}): {self.console_errors}")
        if self.page_errors:
            problems.append(f"page errors ({len(self.page_errors)}): {self.page_errors}")
        if self.server_errors:
            problems.append(f"5xx server responses ({len(self.server_errors)}): {self.server_errors}")
        if problems:
            raise AssertionError("Browser audit failed:\n  - " + "\n  - ".join(problems))

    def summary(self) -> dict[str, Any]:
        return {
            "consoleErrors": self.console_errors,
            "pageErrors": self.page_errors,
            "serverErrors": self.server_errors,
            "ignoredConsoleErrorsCount": len(self.ignored_console_errors),
        }

    def emit_json(self, extra: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"ok": True, "audit": self.summary()}
        if extra:
            payload.update(extra)
        emit_json_result(payload)
