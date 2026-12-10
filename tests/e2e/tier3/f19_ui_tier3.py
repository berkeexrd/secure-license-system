"""Playwright Chromium E2E UI verification script for Tier 3 tests (T3-18, T3-28, T3-30)."""

from __future__ import annotations

import http.cookiejar
import json
import re
import sys
import time
import urllib.error
import urllib.request
from typing import Any

from playwright.sync_api import Page, Response, TimeoutError as PlaywrightTimeoutError

from playwright_helper import (
    BrowserAuditContext,
    emit_json_result,
    load_e2e_env,
)


def _find_visible(candidates: list[Any], timeout_ms: int = 10_000) -> Any:
    """Return the first visible locator among `candidates` in strict priority order."""
    if not candidates:
        raise ValueError("_find_visible requires at least one candidate locator.")
    visible = [loc.filter(visible=True) for loc in candidates]
    for loc in visible:
        if loc.count() > 0:
            return loc.first

    combined = visible[0]
    for loc in visible[1:]:
        combined = combined.or_(loc)
    combined.first.wait_for(state="visible", timeout=timeout_ms)

    for loc in visible:
        if loc.count() > 0:
            return loc.first
    return combined.first


def _navigate_via_nav_or_palette(page: Page, label_pattern: re.Pattern[str], fallback_query: str) -> None:
    """Navigate using accessible sidebar/nav links or the ⌘K Command Palette."""
    nav_candidates = [
        page.locator("nav").get_by_role("link", name=label_pattern).filter(visible=True),
        page.get_by_role("link", name=label_pattern).filter(visible=True),
        page.locator("nav").get_by_role("button", name=label_pattern).filter(visible=True),
        page.locator("aside").get_by_role("button", name=label_pattern).filter(visible=True),
    ]
    for loc in nav_candidates:
        if loc.count() > 0:
            loc.first.click()
            page.wait_for_load_state("domcontentloaded", timeout=10_000)
            return

    page.keyboard.press("ControlOrMeta+k")
    palette_input = _find_visible(
        [
            page.locator("[cmdk-input]"),
            page.locator("[role='dialog'] input"),
            page.get_by_role("combobox"),
            page.get_by_placeholder(re.compile(r"search|command|jump|ara|komut", re.IGNORECASE)),
        ],
        timeout_ms=5_000,
    )
    palette_input.fill(fallback_query)
    item = _find_visible(
        [
            page.locator("[cmdk-item]").filter(has_text=label_pattern),
            page.get_by_role("option", name=label_pattern),
            page.get_by_role("button", name=label_pattern),
        ],
        timeout_ms=5_000,
    )
    item.click()
    page.wait_for_load_state("domcontentloaded", timeout=10_000)


def _api_request_json(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    body: dict[str, Any] | None = None,
    csrf_token: str | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Execute a JSON HTTP request via Python stdlib urllib, returning (status, headers_lower, parsed_json)."""
    headers: dict[str, str] = {"Accept": "application/json"}
    data_bytes: bytes | None = None
    if body is not None:
        data_bytes = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if csrf_token:
        headers["X-CSRF-Token"] = csrf_token

    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    try:
        with opener.open(req, timeout=15) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed: Any = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                parsed = {"raw": raw}
            if not isinstance(parsed, dict):
                parsed = {"data": parsed}
            return resp.status, resp_headers, parsed
    except urllib.error.HTTPError as err:
        try:
            resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            raw = err.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                parsed = {"raw": raw}
            if not isinstance(parsed, dict):
                parsed = {"data": parsed}
            return err.code, resp_headers, parsed
        finally:
            err.close()


def _extract_csrf_token(resp_headers: dict[str, str], body: dict[str, Any]) -> str:
    """Extract CSRF token from JSON body (camelCase/snake_case) or X-CSRF-Token response header."""
    data = body.get("data") if isinstance(body.get("data"), dict) else {}
    for candidate in (
        data.get("csrfToken"),
        data.get("csrf_token"),
        body.get("csrfToken"),
        body.get("csrf_token"),
        resp_headers.get("x-csrf-token"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return ""


REVEAL_NAME_RE = re.compile(r"reveal|show|g[öo]ster|decrypt|unmask", re.IGNORECASE)
REVEAL_ATTR_SELECTOR = (
    "button[aria-label*='reveal' i], button[aria-label*='show' i], "
    "button[aria-label*='göster' i], button[aria-label*='goster' i], "
    "button[aria-label*='decrypt' i], button[aria-label*='unmask' i], "
    "button[title*='reveal' i], button[title*='show' i], "
    "button[title*='göster' i], button[title*='goster' i], "
    "button[data-testid*='reveal' i], button[data-testid*='show' i]"
)

_TABLE_IS_VIS_JS = """
const isVis = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width <= 2 || r.height <= 2) return false;
    for (let cur = el; cur && cur.nodeType === 1 && cur !== document.documentElement; cur = cur.parentElement) {
        const cs = getComputedStyle(cur);
        if (cs.visibility === 'hidden' || cs.display === 'none' || Number(cs.opacity) === 0) return false;
        if (cs.clip === 'rect(0px, 0px, 0px, 0px)' || cs.clipPath === 'inset(50%)') return false;
        if (
            cur !== el &&
            (
                cs.overflow === 'hidden' ||
                cs.overflowX === 'hidden' ||
                cs.overflowY === 'hidden' ||
                cs.overflow === 'clip' ||
                cs.overflowX === 'clip' ||
                cs.overflowY === 'clip'
            )
        ) {
            const cr = cur.getBoundingClientRect();
            if (cr.width <= 2 || cr.height <= 2) return false;
        }
    }
    return true;
};
"""


def _assert_secret_absent_from_dom(page: Page, secret: str, context_label: str) -> None:
    """Assert secret plaintext is absent from inner_text(), raw HTML content(), and live input values."""
    if secret in page.locator("body").inner_text():
        raise AssertionError(f"Secret variable value leaked in visible inner_text ({context_label})")
    if secret in page.content():
        raise AssertionError(f"Secret variable value leaked in raw DOM HTML content() ({context_label})")
    leaked_in_inputs = bool(
        page.evaluate(
            """(needle) => Array.from(document.querySelectorAll('input, textarea')).some(
                (el) => typeof el.value === 'string' && el.value.includes(needle)
            )""",
            secret,
        )
    )
    if leaked_in_inputs:
        raise AssertionError(f"Secret variable value leaked in <input>/<textarea> value ({context_label})")


def _find_variable_row(page: Page, var_key: str, key_el: Any) -> Any:
    """Locate the specific row/card containing `var_key` without accidentally matching page wrappers."""
    for candidate in (
        page.locator("tbody tr, tr, [role='row']").filter(has_text=var_key),
        page.locator(
            "[data-testid*='variable-row'], [data-testid*='variable-item'], [data-testid*='variable-card']"
        ).filter(has_text=var_key),
        page.locator("main li").filter(has_text=var_key),
    ):
        if candidate.count() > 0:
            return candidate.first
    scoped_ancestor = key_el.locator(
        "xpath=ancestor::*[not(self::main or self::body or self::html) and .//button][1]"
    )
    if scoped_ancestor.count() > 0:
        return scoped_ancestor.first
    return key_el.locator("xpath=parent::*")


def run_t3_18(args: list[str]) -> None:
    if len(args) != 6:
        raise ValueError("t3_18 requires 6 args: auditor_user auditor_pass admin_user admin_pass var_key var_secret")

    auditor_user, auditor_pass, admin_user, admin_pass, var_key, var_secret = args
    env = load_e2e_env()
    base_url = env["baseUrl"].rstrip("/")
    var_nav_re = re.compile(r"variables|entitlements|de[ğg]i[şs]ken", re.IGNORECASE)
    var_tab_re = re.compile(r"variables|de[ğg]i[şs]ken", re.IGNORECASE)

    auditor_audit: dict[str, Any] = {}
    auditor_reveal_state = "absent"
    with BrowserAuditContext(viewport={"width": 1440, "height": 900}) as ctx:
        assert ctx.page is not None
        ctx.login_admin(ctx.page, base_url, auditor_user, auditor_pass)
        _navigate_via_nav_or_palette(ctx.page, var_nav_re, "variables")
        var_tab = ctx.page.get_by_role("tab", name=var_tab_re).filter(visible=True)
        if var_tab.count() > 0:
            var_tab.first.click()
            ctx.page.wait_for_timeout(200)

        auditor_key_el = ctx.page.get_by_text(var_key, exact=False).first
        auditor_key_el.wait_for(state="visible", timeout=10_000)
        _assert_secret_absent_from_dom(ctx.page, var_secret, "auditor initial Variables view")

        auditor_row = _find_variable_row(ctx.page, var_key, auditor_key_el)
        auditor_reveal_loc = (
            auditor_row.get_by_role("button", name=REVEAL_NAME_RE)
            .or_(auditor_row.locator(REVEAL_ATTR_SELECTOR))
            .filter(visible=True)
        )
        if auditor_reveal_loc.count() > 0:
            auditor_btn = auditor_reveal_loc.first
            if auditor_btn.is_disabled() or (auditor_btn.get_attribute("aria-disabled") or "").lower() == "true":
                auditor_reveal_state = "disabled"
            else:
                auditor_reveal_statuses: list[int] = []

                def on_auditor_resp(resp: Response) -> None:
                    if (
                        "/api/v1/admin/variables/" in resp.url
                        and resp.url.rstrip("/").endswith("/reveal")
                        and resp.request.method == "POST"
                    ):
                        auditor_reveal_statuses.append(resp.status)

                with ctx.expect_http_error_status({403}):
                    ctx.page.on("response", on_auditor_resp)
                    try:
                        auditor_btn.click()
                        auditor_confirm_btn = (
                            ctx.page.locator("[role='dialog'], [role='alertdialog']")
                            .get_by_role(
                                "button",
                                name=re.compile(r"confirm|reveal|show|onayla|g[öo]ster", re.IGNORECASE),
                            )
                            .filter(visible=True)
                        )
                        confirm_deadline = time.monotonic() + 1.5
                        while time.monotonic() < confirm_deadline and not auditor_reveal_statuses:
                            if auditor_confirm_btn.count() > 0:
                                auditor_confirm_btn.first.click()
                                break
                            ctx.page.wait_for_timeout(50)

                        resp_deadline = time.monotonic() + 8.0
                        while time.monotonic() < resp_deadline and not auditor_reveal_statuses:
                            ctx.page.wait_for_timeout(50)

                        if not auditor_reveal_statuses:
                            raise AssertionError(
                                "Auditor clicking Reveal did not trigger POST /api/v1/admin/variables/:id/reveal within 8s"
                            )
                        if 403 not in auditor_reveal_statuses or any(s != 403 for s in auditor_reveal_statuses):
                            raise AssertionError(
                                f"Auditor clicking Reveal MUST receive strictly HTTP 403, got {auditor_reveal_statuses!r}"
                            )
                        ctx.page.wait_for_timeout(150)  # Flush async CDP 403 console error
                    finally:
                        ctx.page.remove_listener("response", on_auditor_resp)
                auditor_reveal_state = "denied_403"

        _assert_secret_absent_from_dom(ctx.page, var_secret, f"auditor post-check ({auditor_reveal_state})")
        ctx.assert_no_storage_tokens(ctx.page, extra_secrets=[var_secret, auditor_pass])
        ctx.assert_clean_audit()
        auditor_audit = ctx.summary()

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}) as ctx:
        assert ctx.page is not None
        ctx.login_admin(ctx.page, base_url, admin_user, admin_pass)
        _navigate_via_nav_or_palette(ctx.page, var_nav_re, "variables")
        var_tab = ctx.page.get_by_role("tab", name=var_tab_re).filter(visible=True)
        if var_tab.count() > 0:
            var_tab.first.click()
            ctx.page.wait_for_timeout(200)

        key_el = ctx.page.get_by_text(var_key, exact=False).first
        key_el.wait_for(state="visible", timeout=10_000)
        _assert_secret_absent_from_dom(ctx.page, var_secret, "admin pre-reveal Variables view")

        row = _find_variable_row(ctx.page, var_key, key_el)
        reveal_btn = _find_visible(
            [
                row.get_by_role("button", name=REVEAL_NAME_RE),
                row.locator(REVEAL_ATTR_SELECTOR),
            ],
            timeout_ms=8_000,
        )

        admin_reveal_statuses: list[int] = []

        def on_admin_resp(resp: Response) -> None:
            if (
                "/api/v1/admin/variables/" in resp.url
                and resp.url.rstrip("/").endswith("/reveal")
                and resp.request.method == "POST"
            ):
                admin_reveal_statuses.append(resp.status)

        ctx.page.on("response", on_admin_resp)
        try:
            reveal_btn.click()

            confirm_btn = (
                ctx.page.locator("[role='dialog'], [role='alertdialog']")
                .get_by_role("button", name=re.compile(r"confirm|reveal|show|onayla|g[öo]ster", re.IGNORECASE))
                .filter(visible=True)
            )
            confirm_deadline = time.monotonic() + 1.5
            while time.monotonic() < confirm_deadline and 200 not in admin_reveal_statuses:
                if confirm_btn.count() > 0:
                    confirm_btn.first.click()
                    break
                ctx.page.wait_for_timeout(50)

            ctx.page.wait_for_function(
                """(secret) => {
                    const hasHiddenStyle = (el) => {
                        for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
                            const cs = getComputedStyle(cur);
                            if (
                                cs.display === 'none' ||
                                cs.visibility === 'hidden' ||
                                cs.visibility === 'collapse' ||
                                cs.contentVisibility === 'hidden' ||
                                Number(cs.opacity) === 0
                            ) {
                                return true;
                            }
                            if (cs.clip === 'rect(0px, 0px, 0px, 0px)' || cs.clipPath === 'inset(50%)') {
                                return true;
                            }
                            if (
                                cur !== document.body &&
                                cur !== document.documentElement &&
                                cs.display !== 'contents' &&
                                (
                                    cs.overflow === 'hidden' ||
                                    cs.overflowX === 'hidden' ||
                                    cs.overflowY === 'hidden' ||
                                    cs.overflow === 'clip' ||
                                    cs.overflowX === 'clip' ||
                                    cs.overflowY === 'clip'
                                )
                            ) {
                                const cr = cur.getBoundingClientRect();
                                if (cr.width <= 1 || cr.height <= 1) return true;
                            }
                        }
                        return false;
                    };
                    const isElVisible = (el) => {
                        const rect = el.getBoundingClientRect();
                        if (rect.width <= 0 || rect.height <= 0) return false;
                        return !hasHiddenStyle(el);
                    };
                    const visibleTextOf = (root) => {
                        let out = '';
                        const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
                        const range = document.createRange();
                        let node;
                        while ((node = walker.nextNode())) {
                            if (!node.nodeValue) continue;
                            const parent = node.parentElement;
                            if (!parent) continue;
                            const tag = parent.tagName;
                            if (
                                tag === 'TEXTAREA' ||
                                tag === 'SCRIPT' ||
                                tag === 'STYLE' ||
                                tag === 'NOSCRIPT' ||
                                tag === 'TEMPLATE'
                            ) {
                                continue;
                            }
                            if (hasHiddenStyle(parent)) continue;
                            range.selectNodeContents(node);
                            const rect = range.getBoundingClientRect();
                            if (rect.width <= 0 || rect.height <= 0) continue;
                            out += node.nodeValue;
                        }
                        return out;
                    };
                    const roots = [
                        document.querySelector('main'),
                        ...document.querySelectorAll('[role="dialog"], [role="alertdialog"]'),
                    ].filter((r) => Boolean(r) && isElVisible(r));
                    if (roots.length === 0 && document.body && isElVisible(document.body)) roots.push(document.body);
                    if (roots.some((r) => visibleTextOf(r).includes(secret))) return true;
                    for (const el of document.querySelectorAll('input, textarea')) {
                        if (
                            isElVisible(el) &&
                            el.type !== 'password' &&
                            typeof el.value === 'string' &&
                            el.value.includes(secret)
                        ) {
                            return true;
                        }
                    }
                    return false;
                }""",
                arg=var_secret,
                timeout=10_000,
            )
            if 200 not in admin_reveal_statuses:
                raise AssertionError(
                    f"Admin UI reveal displayed secret without HTTP 200 POST /api/v1/admin/variables/:id/reveal "
                    f"(observed statuses={admin_reveal_statuses!r})"
                )
        finally:
            ctx.page.remove_listener("response", on_admin_resp)

        ctx.assert_no_storage_tokens(ctx.page, extra_secrets=[var_secret, admin_pass])
        ctx.assert_clean_audit()

        admin_audit = ctx.summary()
        combined_audit = {
            "consoleErrors": auditor_audit.get("consoleErrors", []) + admin_audit.get("consoleErrors", []),
            "pageErrors": auditor_audit.get("pageErrors", []) + admin_audit.get("pageErrors", []),
            "serverErrors": auditor_audit.get("serverErrors", []) + admin_audit.get("serverErrors", []),
            "ignoredConsoleErrorsCount": (
                auditor_audit.get("ignoredConsoleErrorsCount", 0) + admin_audit.get("ignoredConsoleErrorsCount", 0)
            ),
        }
        emit_json_result(
            {
                "ok": True,
                "auditorMasked": True,
                "auditorRevealState": auditor_reveal_state,
                "adminRevealed": True,
                "audit": combined_audit,
            }
        )


def run_t3_28(args: list[str]) -> None:
    if len(args) != 2:
        raise ValueError("t3_28 requires 2 args: admin_user admin_pass")

    admin_user, admin_pass = args
    env = load_e2e_env()
    base_url = env["baseUrl"].rstrip("/")

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}) as ctx:
        assert ctx.page is not None
        assert ctx.context is not None

        with ctx.expect_http_error_status({401}):
            ctx.page.goto(f"{base_url}/login", wait_until="domcontentloaded", timeout=15_000)
            user_input = _find_visible(
                [
                    ctx.page.locator('input[name="username"]'),
                    ctx.page.locator('input[autocomplete="username"]'),
                    ctx.page.locator('input[type="text"]'),
                ]
            )
            pass_input = _find_visible(
                [
                    ctx.page.locator('input[name="password"]'),
                    ctx.page.locator('input[type="password"]'),
                ]
            )
            submit_btn = _find_visible(
                [
                    ctx.page.locator('button[type="submit"]'),
                    ctx.page.get_by_role("button", name=re.compile(r"sign\s*in|log\s*in|login|giri[şs]", re.IGNORECASE)),
                ]
            )
            user_input.fill(admin_user)
            pass_input.fill("WrongPassword!999")
            submit_btn.click()

            err_el = _find_visible(
                [
                    ctx.page.get_by_role("alert"),
                    ctx.page.get_by_text(re.compile(r"invalid|credentials|unauthorized|hatal[ıi]", re.IGNORECASE)),
                ],
                timeout_ms=8_000,
            )
            err_text = err_el.inner_text().strip()
            if not err_text:
                raise AssertionError("Expected visible uniform error message on failed login")
            if not ctx.page.url.rstrip("/").endswith("/login"):
                raise AssertionError(f"Failed login unexpectedly navigated away from /login: {ctx.page.url}")
            ctx.page.wait_for_timeout(150)  # Flush async CDP 401 console error before popping expect_http_error_status

        ctx.login_admin(ctx.page, base_url, admin_user, admin_pass)
        ctx.assert_no_storage_tokens(ctx.page, extra_secrets=[admin_pass])

        cookies = ctx.context.cookies()
        http_only_cookies = [c for c in cookies if c.get("httpOnly") is True and c.get("value")]
        if not http_only_cookies:
            raise AssertionError(f"Expected HttpOnly session cookie after UI login, got: {cookies!r}")
        captured_cookie_header = "; ".join(f"{c['name']}={c['value']}" for c in cookies if c.get("name") and c.get("value"))

        with ctx.expect_http_error_status({404}):
            api_404 = ctx.page.evaluate(
                """async () => {
                    const res = await fetch('/api/v1/does-not-exist', { headers: { Accept: 'application/json' } });
                    return {
                        status: res.status,
                        contentType: res.headers.get('content-type') || '',
                        text: await res.text(),
                    };
                }"""
            )
            ctx.page.wait_for_timeout(150)  # Flush async CDP 404 console error before popping expect_http_error_status
        if api_404["status"] != 404:
            raise AssertionError(f"Expected 404 from /api/v1/does-not-exist, got {api_404}")
        if "json" not in api_404["contentType"].lower():
            raise AssertionError(f"SPA catch-all swallowed /api/v1/does-not-exist (content-type={api_404['contentType']})")
        parsed_404 = json.loads(api_404["text"])
        if parsed_404.get("success") is not False:
            raise AssertionError(f"Expected JSON error envelope with success:false on 404, got {parsed_404}")

        logout_re = re.compile(r"log\s*out|sign\s*out|[çc][ıi]k[ıi][şs]", re.IGNORECASE)
        direct_logout = ctx.page.get_by_role("button", name=logout_re).filter(visible=True)
        if direct_logout.count() > 0:
            direct_logout.first.click()
        else:
            profile_header_re = re.compile(
                rf"account|profile|hesap|profil|\buser\s*(?:menu|profile)\b|\b{re.escape(admin_user)}\b",
                re.IGNORECASE,
            )
            profile_aside_re = re.compile(
                rf"account|profile|hesap|profil|\buser\s*(?:menu|profile)\b|^{re.escape(admin_user)}\b",
                re.IGNORECASE,
            )
            menu_trigger = _find_visible(
                [
                    ctx.page.locator("[data-testid*='user-menu']"),
                    ctx.page.locator("[data-testid*='profile']"),
                    ctx.page.locator("header")
                    .get_by_role("button", name=profile_header_re)
                    .and_(ctx.page.locator("[aria-haspopup='menu']")),
                    ctx.page.locator("aside")
                    .get_by_role("button", name=profile_aside_re)
                    .and_(ctx.page.locator("[aria-haspopup='menu']")),
                    ctx.page.locator("aside")
                    .get_by_role("button", name=profile_header_re)
                    .and_(ctx.page.locator("[aria-haspopup='menu']")),
                    ctx.page.locator("header").get_by_role("button", name=profile_header_re),
                    ctx.page.locator("aside").get_by_role("button", name=profile_aside_re),
                    ctx.page.locator("header button[aria-haspopup='menu']"),
                    ctx.page.locator("aside button[aria-haspopup='menu']"),
                ],
                timeout_ms=6_000,
            )
            menu_trigger.click()
            logout_item = _find_visible(
                [
                    ctx.page.get_by_role("menuitem", name=logout_re),
                    ctx.page.get_by_role("button", name=logout_re),
                    ctx.page.get_by_text(logout_re),
                ],
                timeout_ms=6_000,
            )
            logout_item.click()

        ctx.page.wait_for_function(
            "() => window.location.pathname.replace(/\\/+$/, '').endsWith('/login')",
            timeout=10_000,
        )
        ctx.assert_no_storage_tokens(ctx.page, extra_secrets=[admin_pass])
        ctx.assert_clean_audit()

        ctx.emit_json(
            {
                "badLoginRejected": True,
                "httpOnlyCookieFound": True,
                "api404Json": True,
                "loggedOut": True,
                "capturedCookieHeader": captured_cookie_header,
            }
        )


def run_t3_30(args: list[str]) -> None:
    if len(args) != 5:
        raise ValueError("t3_30 requires 5 args: admin_user admin_pass prod_id pol_id prod_slug")

    admin_user, admin_pass, prod_id, pol_id, _prod_slug = args
    env = load_e2e_env()
    base_url = env["baseUrl"].rstrip("/")
    revoke_reason = "T3-30 live SSE revocation"

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}) as ctx:
        assert ctx.page is not None
        sse_connected = False
        sse_status: int | None = None
        sse_content_type = ""
        sse_responses: list[dict[str, Any]] = []
        overview_loaded = False

        def on_resp(resp: Response) -> None:
            nonlocal sse_connected, sse_status, sse_content_type, overview_loaded
            if "/api/v1/admin/realtime/stream" in resp.url:
                ct = (resp.headers.get("content-type") or "").lower()
                sse_responses.append({"url": resp.url, "status": resp.status, "contentType": ct})
                if resp.status == 200 and "text/event-stream" in ct:
                    sse_connected = True
                    sse_status = resp.status
                    sse_content_type = ct
            elif "/api/v1/admin/dashboard/overview" in resp.url and resp.status == 200:
                overview_loaded = True

        ctx.page.on("response", on_resp)

        ctx.login_admin(ctx.page, base_url, admin_user, admin_pass)

        # 1. Strictly require HTTP 200 + text/event-stream response on SSE stream (zero on_req shortcut)
        sse_wait_deadline = time.monotonic() + 10.0
        while not sse_connected and time.monotonic() < sse_wait_deadline:
            ctx.page.wait_for_timeout(150)
        if not sse_connected or sse_status != 200 or "text/event-stream" not in sse_content_type:
            raise AssertionError(
                "Overview page did not establish authenticated HTTP 200 text/event-stream SSE "
                f"on /api/v1/admin/realtime/stream (observed={sse_responses!r})"
            )

        # 2. Wait for initial Overview data hydration BEFORE snapshotting baseline text
        ctx.page.locator("main").first.wait_for(state="visible", timeout=10_000)
        overview_deadline = time.monotonic() + 8.0
        while not overview_loaded and time.monotonic() < overview_deadline:
            ctx.page.wait_for_timeout(150)
        ctx.page.wait_for_function(
            """() => {
                const main = document.querySelector('main');
                if (!main) return false;
                const txt = (main.innerText || '').trim();
                return txt.length > 20 && /\\d+/.test(txt);
            }""",
            timeout=10_000,
        )
        # Allow React render commit after /dashboard/overview 200 and brief stabilization (bounded)
        prev_sample = ctx.page.locator("main").first.inner_text()
        settle_deadline = time.monotonic() + 1.5
        while time.monotonic() < settle_deadline:
            ctx.page.wait_for_timeout(250)
            next_sample = ctx.page.locator("main").first.inner_text()
            if next_sample == prev_sample:
                break
            prev_sample = next_sample
        baseline_text = ctx.page.locator("main").first.inner_text()

        # 3. Execute live license generate + revoke via isolated 2nd admin session with full CSRF hygiene
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

        login_status, login_headers, login_json = _api_request_json(
            opener,
            "POST",
            f"{base_url}/api/v1/admin/auth/login",
            {"username": admin_user, "password": admin_pass},
        )
        if login_status != 200:
            raise AssertionError(f"2nd admin session login failed ({login_status}): {login_json}")

        csrf_token = _extract_csrf_token(login_headers, login_json)
        try:
            if not csrf_token:
                sess_status, sess_headers, sess_json = _api_request_json(
                    opener,
                    "GET",
                    f"{base_url}/api/v1/admin/auth/session",
                )
                if sess_status != 200:
                    raise AssertionError(
                        f"2nd admin session GET /api/v1/admin/auth/session failed ({sess_status}): {sess_json}"
                    )
                csrf_token = _extract_csrf_token(sess_headers, sess_json)
            if not csrf_token:
                raise AssertionError(
                    "Failed to obtain non-empty CSRF token from /login or /session "
                    f"(login_headers={login_headers!r}, login_json={login_json!r})"
                )

            gen_status, gen_headers, gen_json = _api_request_json(
                opener,
                "POST",
                f"{base_url}/api/v1/admin/licenses",
                {"product_id": prod_id, "policy_id": pol_id},
                csrf_token=csrf_token,
            )
            if gen_status not in (200, 201):
                raise AssertionError(f"License generation failed ({gen_status}): {gen_json}")
            csrf_token = _extract_csrf_token(gen_headers, gen_json) or csrf_token

            gen_data = gen_json.get("data") if isinstance(gen_json.get("data"), dict) else gen_json
            lic_obj = gen_data.get("license") if isinstance(gen_data.get("license"), dict) else gen_data
            generated_license_id = lic_obj.get("id") or gen_data.get("id")
            key_prefix = lic_obj.get("key_prefix") or lic_obj.get("keyPrefix") or ""
            raw_key = (
                gen_data.get("key")
                or gen_data.get("licenseKey")
                or gen_data.get("license_key")
                or lic_obj.get("key")
                or ""
            )
            if not key_prefix and isinstance(raw_key, str) and "-" in raw_key:
                key_prefix = raw_key.split("-", 1)[0]
            if not isinstance(generated_license_id, str) or not generated_license_id:
                raise AssertionError(f"Missing generated license id in response: {gen_json}")

            rev_status, _rev_headers, rev_json = _api_request_json(
                opener,
                "POST",
                f"{base_url}/api/v1/admin/licenses/{generated_license_id}/revoke",
                {"reason": revoke_reason},
                csrf_token=csrf_token,
            )
            if rev_status != 200:
                raise AssertionError(f"License revoke failed ({rev_status}): {rev_json}")
        finally:
            try:
                _api_request_json(
                    opener,
                    "POST",
                    f"{base_url}/api/v1/admin/auth/logout",
                    {},
                    csrf_token=csrf_token or None,
                )
            except Exception:
                pass

        # 4. Require live SSE feed in <main> to render a specific identifying token (NOT page-wide "revok" count)
        matched_token: str | None = None
        feed_deadline = time.monotonic() + 10.0
        while time.monotonic() < feed_deadline:
            current_text = ctx.page.locator("main").first.inner_text()
            if generated_license_id in current_text and generated_license_id not in baseline_text:
                matched_token = f"license_id:{generated_license_id}"
                break
            if key_prefix and key_prefix in current_text and key_prefix not in baseline_text:
                matched_token = f"key_prefix:{key_prefix}"
                break
            if revoke_reason in current_text and revoke_reason not in baseline_text:
                matched_token = f"reason:{revoke_reason}"
                break
            ctx.page.wait_for_timeout(200)

        if matched_token is None:
            raise AssertionError(
                "Overview live SSE feed DOM did not render any identifying token "
                f"(license_id={generated_license_id!r}, key_prefix={key_prefix!r}, reason={revoke_reason!r}) "
                "after live license generate + revoke"
            )

        # 5. Non-tautological "View as Table" check: snapshot pre-click visible <table> Set via JSHandle
        table_toggle = _find_visible(
            [
                ctx.page.get_by_role("button", name=re.compile(r"view\s+as\s+table|table\s+view|tablo", re.IGNORECASE)),
                ctx.page.get_by_role("tab", name=re.compile(r"table|tablo", re.IGNORECASE)),
                ctx.page.locator("[data-testid*='view-as-table'], [data-testid*='table-toggle']"),
            ],
            timeout_ms=8_000,
        )
        pre_tables_handle = ctx.page.evaluate_handle(
            f"""() => {{
                {_TABLE_IS_VIS_JS}
                return new Set(Array.from(document.querySelectorAll('table')).filter(isVis));
            }}"""
        )
        try:
            tables_before = int(pre_tables_handle.evaluate("s => s.size"))
            table_toggle.click()

            ctx.page.wait_for_function(
                f"""(preSet) => {{
                    {_TABLE_IS_VIS_JS}
                    const nowVis = Array.from(document.querySelectorAll('table')).filter(isVis);
                    const added = nowVis.filter((t) => !preSet.has(t));
                    return added.length >= 1 && added.some((t) => t.querySelectorAll('th, td').length > 0);
                }}""",
                arg=pre_tables_handle,
                timeout=8_000,
            )
            table_stats: dict[str, int] = ctx.page.evaluate(
                f"""(preSet) => {{
                    {_TABLE_IS_VIS_JS}
                    const nowVis = Array.from(document.querySelectorAll('table')).filter(isVis);
                    const added = nowVis.filter((t) => !preSet.has(t));
                    const maxCells = added.reduce((m, t) => Math.max(m, t.querySelectorAll('th, td').length), 0);
                    return {{ before: preSet.size, after: nowVis.length, addedCount: added.length, maxCells }};
                }}""",
                pre_tables_handle,
            )
            if (
                table_stats["addedCount"] < 1
                or table_stats["after"] <= tables_before
                or table_stats["maxCells"] < 1
            ):
                raise AssertionError(
                    f"Chart 'View as Table' did not render a new populated <table> (stats={table_stats!r})"
                )
        finally:
            pre_tables_handle.dispose()

        viewports = [(1440, 900), (1280, 720), (768, 1024), (390, 844)]
        for vw, vh in viewports:
            ctx.assert_no_horizontal_overflow(ctx.page, vw, vh)

        ctx.assert_no_storage_tokens(ctx.page, extra_secrets=[admin_pass])
        ctx.assert_clean_audit()

        ctx.emit_json(
            {
                "generatedLicenseId": generated_license_id,
                "keyPrefix": key_prefix,
                "sseConnected": sse_connected,
                "sseStatus": sse_status,
                "sseContentType": sse_content_type,
                "liveFeedUpdated": True,
                "liveFeedMatchedToken": matched_token,
                "viewAsTableWorked": True,
                "tablesBeforeCount": tables_before,
                "tablesAddedCount": table_stats["addedCount"],
                "viewportsChecked": [vw for vw, _ in viewports],
            }
        )


def main() -> int:
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: f19_ui_tier3.py <t3_18|t3_28|t3_30> [args...]\n")
        return 2

    cmd = sys.argv[1]
    rest = sys.argv[2:]
    try:
        if cmd == "t3_18":
            run_t3_18(rest)
        elif cmd == "t3_28":
            run_t3_28(rest)
        elif cmd == "t3_30":
            run_t3_30(rest)
        else:
            sys.stderr.write(f"Unknown scenario command: {cmd}\n")
            return 2
        return 0
    except PlaywrightTimeoutError as err:
        sys.stderr.write(f"Playwright timeout in {cmd}: {err}\n")
        return 1
    except Exception as err:
        sys.stderr.write(f"Failure in {cmd}: {type(err).__name__}: {err}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
