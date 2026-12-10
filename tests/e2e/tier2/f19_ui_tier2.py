"""Tier 2 Playwright browser security, error-audit, responsiveness, and tamper tests (T2-F19-01..06)."""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from typing import Any
from urllib.parse import urlparse

from playwright.sync_api import Page, TimeoutError as PlaywrightTimeoutError

from playwright_helper import BrowserAuditContext, emit_json_result, load_e2e_env


def first_visible(candidates: list[Any], timeout_ms: int = 10_000) -> Any:
    """Return the first visible locator among resilient English/Turkish/role/testid candidates."""
    if not candidates:
        raise ValueError("candidates must not be empty")
    visible = [loc.filter(visible=True) for loc in candidates]

    combined = visible[0]
    for loc in visible[1:]:
        combined = combined.or_(loc)
    combined.first.wait_for(state="visible", timeout=timeout_ms)

    for loc in visible:
        try:
            if loc.count() > 0:
                return loc.first
        except Exception:
            continue
    return combined.first


def wait_settled(page: Page, timeout_ms: int = 2500) -> None:
    page.wait_for_load_state("domcontentloaded", timeout=max(timeout_ms, 5000))
    try:
        page.wait_for_load_state("networkidle", timeout=timeout_ms)
    except PlaywrightTimeoutError:
        pass


def collect_nav_hrefs(page: Page, base_url: str) -> list[str]:
    """Discover unique internal SPA routes exposed in the Admin Console sidebar/navigation."""
    base_origin = urlparse(base_url).netloc
    raw_hrefs: list[str] = page.evaluate(
        """() => {
            const links = Array.from(document.querySelectorAll('aside a[href], nav a[href], [role="navigation"] a[href]'));
            return links.map((a) => a.getAttribute('href') || '').filter(Boolean);
        }"""
    )
    seen: set[str] = set()
    ordered: list[str] = []
    for href in raw_hrefs:
        if href.startswith("#") or href.startswith("mailto:") or href.startswith("javascript:"):
            continue
        parsed = urlparse(href)
        if parsed.netloc and parsed.netloc != base_origin:
            continue
        path = parsed.path or "/"
        if path.startswith("/api/") or path in ("/logout", "/login"):
            continue
        if path not in seen:
            seen.add(path)
            ordered.append(path)
    return ordered


def run_storage_audit(env: dict[str, Any]) -> dict[str, Any]:
    base_url = env["baseUrl"].rstrip("/")
    admin = env["admin"]

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}) as ctx:
        page = ctx.page
        assert page is not None
        ctx.login_admin(page, base_url, admin["username"], admin["password"])

        cookies = ctx.context.cookies() if ctx.context else []
        http_only_cookies = [c for c in cookies if c.get("httpOnly")]
        if not http_only_cookies:
            raise AssertionError(f"Expected HttpOnly session cookie after UI login; cookies={cookies!r}")

        extra_secrets = [admin["password"], env["masterKek"], env["metricsToken"]]
        ctx.assert_no_storage_tokens(page, extra_secrets=extra_secrets)

        nav_paths = collect_nav_hrefs(page, base_url)
        visited: list[str] = [urlparse(page.url).path or "/"]
        for path in nav_paths[:4]:
            page.goto(f"{base_url}{path}", wait_until="domcontentloaded", timeout=15_000)
            wait_settled(page, 1500)
            ctx.assert_no_storage_tokens(page, extra_secrets=extra_secrets)
            visited.append(path)

        ctx.assert_clean_audit()
        details = {
            "httpOnlyCookieCount": len(http_only_cookies),
            "visitedRoutes": visited,
        }
        ctx.emit_json({"case": "storage_audit", "details": details})
        return details


def run_clean_audit(env: dict[str, Any]) -> dict[str, Any]:
    base_url = env["baseUrl"].rstrip("/")
    admin = env["admin"]

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}) as ctx:
        page = ctx.page
        assert page is not None
        ctx.login_admin(page, base_url, admin["username"], admin["password"])

        nav_paths = collect_nav_hrefs(page, base_url)
        visited: list[str] = []
        current_path = urlparse(page.url).path or "/"
        visited.append(current_path)

        for path in nav_paths:
            if path == current_path:
                continue
            page.goto(f"{base_url}{path}", wait_until="domcontentloaded", timeout=15_000)
            wait_settled(page, 2000)
            body_text = (page.locator("body").inner_text(timeout=5000) or "").strip()
            if not body_text:
                raise AssertionError(f"Route {path} rendered empty body content")
            visited.append(path)

        if len(visited) < 5:
            raise AssertionError(
                f"Expected to audit at least 5 Admin Console views from sidebar navigation, visited only {len(visited)}: {visited}"
            )

        ctx.assert_no_storage_tokens(page, extra_secrets=[admin["password"]])
        ctx.assert_clean_audit()
        details = {"visitedCount": len(visited), "visitedRoutes": visited}
        ctx.emit_json({"case": "clean_audit", "details": details})
        return details


def submit_bad_login_and_read_error(page: Page, base_url: str, username: str, password: str) -> str:
    page.goto(f"{base_url}/login", wait_until="domcontentloaded", timeout=15_000)
    username_input = first_visible(
        [
            page.locator('input[name="username"]'),
            page.locator('input[autocomplete="username"]'),
            page.get_by_label(re.compile(r"username|kullan[ıi]c[ıi]", re.IGNORECASE)),
            page.locator('form input[type="text"]'),
            page.locator('input[type="text"]'),
        ]
    )
    password_input = first_visible(
        [
            page.locator('input[name="password"]'),
            page.locator('input[type="password"]'),
            page.get_by_label(re.compile(r"password|[şs]ifre", re.IGNORECASE)),
        ]
    )
    submit_btn = first_visible(
        [
            page.locator('button[type="submit"]'),
            page.get_by_role("button", name=re.compile(r"sign\s*in|log\s*in|login|giri[şs]", re.IGNORECASE)),
        ]
    )

    username_input.fill(username)
    password_input.fill(password)

    with page.expect_response(
        lambda r: "/api/v1/admin/auth/login" in r.url and r.request.method == "POST",
        timeout=15_000,
    ) as resp_info:
        submit_btn.click()

    login_resp = resp_info.value
    if login_resp.status != 401:
        raise AssertionError(f"Expected 401 on invalid login for {username!r}, got {login_resp.status}")

    alert_loc = first_visible(
        [
            page.locator('[role="alert"]'),
            page.locator('[data-testid*="login-error"]'),
            page.locator('[data-testid*="error"]'),
            page.locator('[data-sonner-toast]'),
            page.get_by_text(re.compile(r"invalid\s+credentials|ge[çc]ersiz", re.IGNORECASE)),
            page.locator("form .text-destructive, form .text-red-400, form .text-red-500"),
        ],
        timeout_ms=8_000,
    )
    error_text = " ".join(alert_loc.inner_text(timeout=5_000).split())
    if not error_text:
        raise AssertionError("Expected non-empty invalid-credentials alert text in UI")

    if not urlparse(page.url).path.rstrip("/").endswith("/login"):
        raise AssertionError(f"Invalid login must remain on /login, navigated to {page.url}")

    return error_text


def run_invalid_login(env: dict[str, Any], probe_user: str) -> dict[str, Any]:
    if not probe_user:
        raise ValueError("--probe-user is required for invalid_login case")
    base_url = env["baseUrl"].rstrip("/")

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}) as ctx:
        page = ctx.page
        assert page is not None

        with ctx.expect_http_error_status({401}):
            err_unknown = submit_bad_login_and_read_error(
                page, base_url, "nonexistent-ui-probe-99999", "WrongPassword!999"
            )
            err_existing = submit_bad_login_and_read_error(
                page, base_url, probe_user, "WrongPassword!999"
            )

        if err_unknown != err_existing:
            raise AssertionError(
                f"UI invalid login leaked user existence: unknown={err_unknown!r} vs existing={err_existing!r}"
            )
        if not re.search(r"invalid|ge[çc]ersiz|credentials|kimlik", err_unknown, re.IGNORECASE):
            raise AssertionError(f"Expected uniform 'Invalid credentials' message, got: {err_unknown!r}")
        if re.search(r"not\s+found|no\s+such|locked|role|permission", err_unknown, re.IGNORECASE):
            raise AssertionError(f"UI error message must not leak account/role/lockout details: {err_unknown!r}")

        ctx.assert_clean_audit()
        details = {"unknownError": err_unknown, "existingError": err_existing}
        ctx.emit_json({"case": "invalid_login", "details": details})
        return details


def run_spa_api_404(env: dict[str, Any]) -> dict[str, Any]:
    base_url = env["baseUrl"].rstrip("/")

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}) as ctx:
        page = ctx.page
        assert page is not None

        with ctx.expect_http_error_status({404}):
            nav_resp = page.goto(f"{base_url}/api/v1/does-not-exist", wait_until="domcontentloaded", timeout=15_000)
            if nav_resp is None:
                raise AssertionError("Navigation to /api/v1/does-not-exist returned no HTTP response")
            nav_status = nav_resp.status
            nav_ct = (nav_resp.headers.get("content-type") or "").lower()
            nav_body = nav_resp.text()

            if nav_status != 404:
                raise AssertionError(f"Expected HTTP 404 for /api/v1/does-not-exist, got {nav_status}")
            if "application/json" not in nav_ct:
                raise AssertionError(f"Expected JSON Content-Type for /api/v1/does-not-exist, got {nav_ct!r}")
            if "<!doctype html" in nav_body.lower() or "<html" in nav_body.lower():
                raise AssertionError("SPA catch-all swallowed /api/v1/does-not-exist and returned HTML")
            parsed_nav = json.loads(nav_body)
            if parsed_nav.get("success") is not False:
                raise AssertionError(f"Expected success:false JSON envelope on API 404, got: {parsed_nav!r}")

            # Also verify in-browser fetch from loaded SPA route receives JSON 404.
            page.goto(f"{base_url}/login", wait_until="domcontentloaded", timeout=15_000)
            fetch_res = page.evaluate(
                """async () => {
                    const r = await fetch('/api/v1/does-not-exist', { headers: { Accept: 'application/json' } });
                    const text = await r.text();
                    return { status: r.status, contentType: r.headers.get('content-type') || '', text };
                }"""
            )
            if fetch_res["status"] != 404:
                raise AssertionError(f"Browser fetch /api/v1/does-not-exist returned {fetch_res['status']}, expected 404")
            if "application/json" not in fetch_res["contentType"].lower():
                raise AssertionError(f"Browser fetch returned non-JSON content-type: {fetch_res['contentType']!r}")
            parsed_fetch = json.loads(fetch_res["text"])
            if parsed_fetch.get("success") is not False:
                raise AssertionError(f"Browser fetch expected success:false JSON, got: {parsed_fetch!r}")

        ctx.assert_clean_audit()
        details = {"navStatus": nav_status, "fetchStatus": fetch_res["status"]}
        ctx.emit_json({"case": "spa_api_404", "details": details})
        return details


def run_focus_and_mobile_drawer(env: dict[str, Any]) -> dict[str, Any]:
    base_url = env["baseUrl"].rstrip("/")
    admin = env["admin"]

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}) as ctx:
        page = ctx.page
        assert page is not None
        ctx.login_admin(page, base_url, admin["username"], admin["password"])

        # 1. Desktop 1440x900: focus a visible focusable element inside the visible docked sidebar,
        # press Tab repeatedly, and verify keyboard focus exits the sidebar and lands inside <main>!
        focused_sidebar = page.evaluate(
            """() => {
                const isVisible = (node) => {
                    if (!(node instanceof HTMLElement)) return false;
                    const style = window.getComputedStyle(node);
                    if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) {
                        return false;
                    }
                    if (node.closest('[aria-hidden="true"], [inert]')) return false;
                    const rect = node.getBoundingClientRect();
                    if (rect.width <= 0 || rect.height <= 0) return false;
                    return style.position === 'fixed' || node.offsetParent !== null;
                };

                const primary = Array.from(
                    document.querySelectorAll('aside, [data-testid*="sidebar"]')
                ).filter(isVisible);
                const containers = primary.length > 0
                    ? primary
                    : Array.from(document.querySelectorAll('nav, [role="navigation"]')).filter(isVisible);

                for (const container of containers) {
                    const focusables = Array.from(
                        container.querySelectorAll(
                            'a[href], button:not([disabled]), [tabindex="0"], [tabindex]:not([tabindex="-1"]):not([disabled])'
                        )
                    ).filter((el) => {
                        if (!isVisible(el)) return false;
                        const r = el.getBoundingClientRect();
                        return el.offsetParent !== null && r.width > 0 && r.height > 0;
                    });
                    for (const el of focusables) {
                        el.focus();
                        if (document.activeElement === el && container.contains(document.activeElement)) {
                            return {
                                focused: true,
                                tag: el.tagName.toLowerCase(),
                                containerTag: container.tagName.toLowerCase(),
                            };
                        }
                    }
                }
                return { focused: false, containerCount: containers.length };
            }"""
        )
        if not isinstance(focused_sidebar, dict) or not focused_sidebar.get("focused"):
            raise AssertionError(
                f"Could not focus a visible element inside the desktop sidebar at 1440x900: {focused_sidebar!r}"
            )

        reached_main = False
        visited_tags: list[str] = []
        for _ in range(70):
            page.keyboard.press("Tab")
            info = page.evaluate(
                """() => {
                    const ae = document.activeElement;
                    if (!ae || ae === document.body) return { inMain: false, tag: 'body' };
                    const main = document.querySelector('main, [role="main"]');
                    const inMain = Boolean(main && main.contains(ae));
                    const inSidebar = Boolean(ae.closest('aside, [data-testid*="sidebar"]'));
                    return { inMain: inMain && !inSidebar, tag: ae.tagName.toLowerCase() };
                }"""
            )
            visited_tags.append(info["tag"])
            if info["inMain"]:
                reached_main = True
                break

        if not reached_main:
            raise AssertionError(
                f"Keyboard Tab focus appears trapped in desktop sidebar; never reached <main> after 70 Tabs (tags={visited_tags[:12]})"
            )

        # 2. Tablet 768x1024 and Mobile 390x844 overflow checks
        tablet_metrics = ctx.assert_no_horizontal_overflow(page, 768, 1024)
        mobile_metrics = ctx.assert_no_horizontal_overflow(page, 390, 844)

        # 3. Mobile 390x844: open Sheet/Drawer navigation and verify it renders nav links with zero overflow
        menu_btn = first_visible(
            [
                page.locator('button[data-testid*="mobile-menu"]'),
                page.locator('button[data-testid*="mobile-nav"]'),
                page.locator('button[data-testid*="sidebar-trigger"]'),
                page.locator('button[data-testid*="menu"]'),
                page.locator('button[aria-label*="menu" i]'),
                page.locator('button[aria-label*="menü" i]'),
                page.locator('button[aria-label*="nav" i]'),
                page.locator('button[aria-label*="sidebar" i]'),
                page.get_by_role("button", name=re.compile(r"menu|men[üu]|nav|sidebar", re.IGNORECASE)),
                page.locator(
                    'header button:not([aria-label*="command" i]):not([aria-label*="search" i]):not([aria-label*="theme" i]):not([aria-label*="lang" i])'
                ),
            ],
            timeout_ms=10_000,
        )
        menu_btn.click()

        drawer = first_visible(
            [
                page.locator('[data-testid*="mobile-drawer"]'),
                page.locator('[data-testid*="sheet"]'),
                page.locator('[role="dialog"]').filter(has=page.locator('a[href]')),
                page.locator('[data-state="open"] nav'),
                page.locator('aside[data-state="open"]'),
                page.locator('[role="dialog"]'),
            ],
            timeout_ms=8_000,
        )
        mobile_drawer_opened = drawer.is_visible()
        if not mobile_drawer_opened:
            raise AssertionError("Mobile navigation Sheet/Drawer did not become visible after clicking menu trigger")

        drawer_nav_links = drawer.locator('a[href]').filter(visible=True)
        drawer_nav_count = drawer_nav_links.count()
        if drawer_nav_count < 2:
            raise AssertionError(
                f"Opened mobile overlay is not a navigation drawer (expected >= 2 visible a[href] links, found {drawer_nav_count}); "
                "must not match a Command Palette dialog"
            )

        drawer_metrics = ctx.assert_no_horizontal_overflow(page, 390, 844)
        page.keyboard.press("Escape")

        ctx.assert_clean_audit()
        details = {
            "reachedMain": reached_main,
            "mobileDrawerOpened": mobile_drawer_opened,
            "drawerNavLinkCount": drawer_nav_count,
            "tabletScrollWidth": tablet_metrics["scrollWidth"],
            "mobileScrollWidth": mobile_metrics["scrollWidth"],
            "drawerScrollWidth": drawer_metrics["scrollWidth"],
        }
        ctx.emit_json({"case": "focus_and_mobile_drawer", "details": details})
        return details


def wait_matching_badge(
    candidate_bases: list[tuple[Any, bool]],
    text_re: re.Pattern[str],
    forbidden_re: re.Pattern[str] | None = None,
    timeout_ms: int = 12_000,
) -> tuple[Any, Any | None]:
    """Wait until one of `(base_locator, is_dedicated)` is visible, matches `text_re`,
    and does NOT match `forbidden_re`. Returns `(matched_locator, dedicated_base_or_None)`."""
    if not candidate_bases:
        raise ValueError("candidate_bases must not be empty")

    filtered: list[tuple[Any, Any | None]] = []
    for base, is_dedicated in candidate_bases:
        if forbidden_re is not None:
            floc = base.filter(visible=True, has_text=text_re, has_not_text=forbidden_re)
        else:
            floc = base.filter(visible=True, has_text=text_re)
        filtered.append((floc, base if is_dedicated else None))

    combined = filtered[0][0]
    for floc, _ in filtered[1:]:
        combined = combined.or_(floc)
    combined.first.wait_for(state="visible", timeout=timeout_ms)

    for floc, dedicated_base in filtered:
        try:
            if floc.count() > 0:
                return floc.first, dedicated_base
        except Exception:
            continue
    return combined.first, None


def read_visible_element_text(page: Page, el_handle: Any) -> str:
    """Return normalized visible innerText of an ElementHandle, or '' if detached/hidden."""
    if el_handle is None:
        return ""
    raw = page.evaluate(
        """(el) => {
            if (!el || !el.isConnected) return '';
            const st = window.getComputedStyle(el);
            if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return '';
            const r = el.getBoundingClientRect();
            if (r.width <= 0 || r.height <= 0) return '';
            return el.innerText || '';
        }""",
        el_handle,
    )
    return " ".join(str(raw or "").split())


def wait_for_tamper_result(
    page: Page,
    valid_el: Any,
    tampered_targets: list[tuple[Any, bool]],
    valid_re: re.Pattern[str],
    tampered_re: re.Pattern[str],
    tampered_forbidden_re: re.Pattern[str],
    timeout_ms: int,
) -> str:
    """Wait until the pre-tamper `valid_el` badge leaves VALID (mutated, hidden, or detached)
    AND a genuine tampered signature status is observed (never matching static helper copy)."""
    deadline = time.monotonic() + (timeout_ms / 1000.0)

    if valid_el is not None:
        page.wait_for_function(
            """([el, validPattern, pendingPattern]) => {
                if (!el || !el.isConnected) return true;
                const st = window.getComputedStyle(el);
                if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return true;
                const r = el.getBoundingClientRect();
                if (r.width <= 0 || r.height <= 0) return true;
                const text = (el.innerText || '').replace(/\\s+/g, ' ').trim();
                if (!text) return true;
                const validRe = new RegExp(validPattern, 'i');
                if (validRe.test(text)) return false;
                const pendingRe = new RegExp(pendingPattern, 'i');
                if (pendingRe.test(text)) return false;
                return true;
            }""",
            arg=[
                valid_el,
                valid_re.pattern,
                r"verifying|pending|loading|do[ğg]rulan[ıi]yor",
            ],
            timeout=timeout_ms,
        )
        el_text = read_visible_element_text(page, valid_el)
        if el_text and tampered_re.search(el_text) and not tampered_forbidden_re.search(el_text):
            return el_text

    remaining_ms = max(250, int((deadline - time.monotonic()) * 1000))
    tampered_badge, _ = wait_matching_badge(
        tampered_targets,
        tampered_re,
        forbidden_re=tampered_forbidden_re,
        timeout_ms=remaining_ms,
    )
    return " ".join(tampered_badge.inner_text(timeout=5_000).split())


def run_playground_tamper(env: dict[str, Any], product_slug: str, license_key: str) -> dict[str, Any]:
    if not product_slug or not license_key:
        raise ValueError("--product-slug and --license-key are required for playground_tamper case")
    base_url = env["baseUrl"].rstrip("/")
    admin = env["admin"]

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}) as ctx:
        page = ctx.page
        assert page is not None
        ctx.login_admin(page, base_url, admin["username"], admin["password"])

        # Locate Playground link via sidebar nav or navigate to /playground.
        playground_link = page.locator("aside a, nav a").filter(
            has_text=re.compile(r"playground|signature|ed25519|api\s*tester|imza", re.IGNORECASE)
        )
        if playground_link.count() > 0:
            playground_link.first.click()
            wait_settled(page, 2000)
        else:
            page.goto(f"{base_url}/playground", wait_until="domcontentloaded", timeout=15_000)
            wait_settled(page, 2000)

        # Fill Product (shadcn/ui Radix combobox, native <select>, or text <input>) and License Key.
        product_ctrl = first_visible(
            [
                page.locator('button[role="combobox"][data-testid*="product"]'),
                page.locator('button[role="combobox"][id*="product" i]'),
                page.locator('button[role="combobox"][aria-label*="product" i]'),
                page.locator('button[role="combobox"][aria-label*="ürün" i]'),
                page.get_by_role("combobox", name=re.compile(r"product|[üu]r[üu]n", re.IGNORECASE)),
                page.locator('select[data-testid*="product"]:not([aria-hidden="true"]):not([tabindex="-1"])'),
                page.locator('select[name*="product" i]:not([aria-hidden="true"]):not([tabindex="-1"])'),
                page.locator('input[data-testid*="product"]'),
                page.locator('input[name*="product" i]'),
                page.get_by_label(re.compile(r"product|[üu]r[üu]n", re.IGNORECASE)),
                page.locator('input[placeholder*="product" i], input[placeholder*="slug" i]'),
                page.locator('main button[role="combobox"], form button[role="combobox"]'),
            ],
            timeout_ms=10_000,
        )
        ctrl_meta = product_ctrl.evaluate(
            "el => ({ tag: el.tagName.toLowerCase(), role: (el.getAttribute('role') || '').toLowerCase() })"
        )
        if ctrl_meta["role"] == "combobox":
            product_ctrl.click()
            option = first_visible(
                [
                    page.locator(f'[role="option"][data-value="{product_slug}"]'),
                    page.get_by_role("option", name=re.compile(re.escape(product_slug), re.IGNORECASE)),
                    page.locator('[role="option"]').filter(
                        has_text=re.compile(re.escape(product_slug), re.IGNORECASE)
                    ),
                ],
                timeout_ms=8_000,
            )
            option.click()
        elif ctrl_meta["tag"] == "select":
            try:
                product_ctrl.select_option(value=product_slug)
            except Exception:
                product_ctrl.select_option(label=re.compile(re.escape(product_slug), re.IGNORECASE))
        else:
            product_ctrl.fill(product_slug)

        key_input = first_visible(
            [
                page.locator('input[name*="license" i], input[name*="key" i]'),
                page.locator('input[data-testid*="license"], input[data-testid*="key"]'),
                page.get_by_label(re.compile(r"license\s*key|lisans\s*anahtar", re.IGNORECASE)),
                page.locator('input[placeholder*="key" i], input[placeholder*="XXXX" i]'),
            ],
            timeout_ms=10_000,
        )
        key_input.fill(license_key)

        run_btn = first_visible(
            [
                page.locator('button[data-testid*="run"], button[data-testid*="validate"], button[data-testid*="verify"]'),
                page.get_by_role(
                    "button",
                    name=re.compile(r"validate|verify|run|send|test|do[ğg]rula|[çc]al[ıi][şs]t[ıi]r", re.IGNORECASE),
                ),
                page.locator('button[type="submit"]'),
            ],
            timeout_ms=10_000,
        )
        run_btn.click()

        # Verify authentic Ed25519 Web Crypto status badge positively transitions to VALID
        # (never accepting Idle/Pending/Unverified/Error and never matching raw JSON inside <pre>/<code>!).
        valid_re = re.compile(r"\bVALID\b|signature\s+valid|[iİı]mza\s+ge[çc]erli", re.IGNORECASE)
        sig_valid_specific_re = re.compile(
            r"signature\s+valid|ed25519.*valid|verified.*valid|[iİı]mza\s+ge[çc]erli"
            r"|\bVALID\s*[✓✔✅]|[✓✔✅]\s*VALID\b",
            re.IGNORECASE,
        )
        valid_forbidden_re = re.compile(
            r"tampered|invalid|bozul|pending|verifying|idle|unverified|error|fail|\bnot\s+valid\b"
            r"|simulate|sim[üu]le|toggle|enable|disable|click\s+to|corrupt|mutate|tamper\s+mode|test\s+tamper",
            re.IGNORECASE,
        )
        tampered_re = re.compile(
            r"\bTAMPERED\b|tamper\s+detected|signature\s+invalid|verification\s+failed|invalid\s+signature"
            r"|[iİı]mza\s+ge[çc]ersiz|bozul",
            re.IGNORECASE,
        )
        sig_tampered_specific_re = re.compile(
            r"\bTAMPERED\s*[✗✘✕✖❌]|[✗✘✕✖❌]\s*TAMPERED\b|tamper\s+detected"
            r"|signature\s+(?:tampered|invalid)|(?:tampered|invalid)\s+signature"
            r"|verification\s+failed|ed25519.*(?:tampered|invalid|fail)"
            r"|[iİı]mza\s+(?:ge[çc]ersiz|bozul)|bozulmu[şs]\s+[iİı]mza",
            re.IGNORECASE,
        )
        tampered_forbidden_re = re.compile(
            r"\bVALID\b|signature\s+valid|[iİı]mza\s+ge[çc]erli"
            r"|simulate|sim[üu]le|toggle|enable|disable|click\s+to|corrupt|mutate|tamper\s+mode|test\s+tamper",
            re.IGNORECASE,
        )

        # Target genuine badge/pill/status containers — strictly excluding <pre>/<code> (raw JSON),
        # interactive controls (<button>/<label>/switch/checkbox), tamper control subtrees, and sonner toasts.
        non_interactive_badge_selector = (
            ':is([data-slot="badge"], [class*="badge" i], [class*="pill" i], [class*="status" i], [role="status"], [role="alert"])'
            ':not(pre):not(code):not(button):not(label):not([role="switch"]):not([role="checkbox"])'
            ':not([data-testid*="tamper"]):not([data-testid*="tamper"] *)'
            ':not([data-sonner-toast]):not([data-sonner-toast] *)'
            ':not(pre *):not(code *):not(button *):not(label *):not([role="switch"] *):not([role="checkbox"] *)'
            ':not(:has(pre)):not(:has(code)):not(:has(button)):not(:has(label)):not(:has([role="switch"])):not(:has([role="checkbox"]))'
        )
        # Bare leaf span/strong/div fallback — ONLY ever paired with specific signature phrasing regexes
        # so instructional helper copy (e.g. "Simulate tampered payload on next request") can NEVER match.
        leaf_badge_fallback_selector = (
            ':is(span, strong, div)'
            ':not(pre):not(code):not(button):not(label):not([role="switch"]):not([role="checkbox"])'
            ':not([data-testid*="tamper"]):not([data-testid*="tamper"] *)'
            ':not([data-sonner-toast]):not([data-sonner-toast] *)'
            ':not(pre *):not(code *):not(button *):not(label *):not([role="switch"] *):not([role="checkbox"] *)'
            ':not(:has(div)):not(:has(pre)):not(:has(code)):not(:has(button)):not(:has(label)):not(:has([role="switch"])):not(:has([role="checkbox"]))'
        )

        dedicated_status_bases = [
            page.locator('[data-testid*="signature-status"]:not(pre):not(code):not(:has(pre)):not(:has(code))'),
            page.locator('[data-testid*="verify-status"]:not(pre):not(code):not(:has(pre)):not(:has(code))'),
            page.locator('[data-testid*="verification-status"]:not(pre):not(code):not(:has(pre)):not(:has(code))'),
            page.locator(
                '[role="status"]:not([data-sonner-toast]):not([data-sonner-toast] *)'
                ':not(pre):not(code):not(:has(pre)):not(:has(code))'
                ':not(:has(button)):not(:has(label)):not(:has([role="switch"])):not(:has([role="checkbox"]))'
            ),
        ]
        preferred_valid_candidates: list[tuple[Any, bool]] = [
            *((base, True) for base in dedicated_status_bases),
            (page.locator(non_interactive_badge_selector).filter(has_text=sig_valid_specific_re), False),
            (page.locator(leaf_badge_fallback_selector).filter(has_text=sig_valid_specific_re), False),
        ]
        valid_candidates: list[tuple[Any, bool]] = [
            *preferred_valid_candidates,
            (page.locator(non_interactive_badge_selector), False),
        ]

        try:
            valid_badge, dedicated_status_base = wait_matching_badge(
                preferred_valid_candidates,
                valid_re,
                forbidden_re=valid_forbidden_re,
                timeout_ms=2_000,
            )
        except PlaywrightTimeoutError:
            valid_badge, dedicated_status_base = wait_matching_badge(
                valid_candidates,
                valid_re,
                forbidden_re=valid_forbidden_re,
                timeout_ms=10_000,
            )

        valid_text = " ".join(valid_badge.inner_text(timeout=5_000).split())
        valid_detected = bool(valid_re.search(valid_text)) and not bool(valid_forbidden_re.search(valid_text))
        if not valid_detected:
            raise AssertionError(
                f"Expected positive VALID Web Crypto signature status before tamper toggle, got: {valid_text!r}"
            )

        # Capture exact pre-tamper badge element handle so we can prove it transitioned out of VALID.
        valid_el = valid_badge.element_handle(timeout=2_000)
        try:
            # Toggle tamper control (prioritizing interactive controls over generic wrapper data-testids)
            # and verify Web Crypto badge detects TAMPERED!
            tamper_ctrl = first_visible(
                [
                    page.locator(
                        'button[data-testid*="tamper"], [role="switch"][data-testid*="tamper"], '
                        '[role="checkbox"][data-testid*="tamper"], input[data-testid*="tamper"]'
                    ),
                    page.get_by_role("switch", name=re.compile(r"tamper|corrupt|mutate|boz", re.IGNORECASE)),
                    page.get_by_role("checkbox", name=re.compile(r"tamper|corrupt|mutate|boz", re.IGNORECASE)),
                    page.get_by_role("button", name=re.compile(r"tamper|corrupt|mutate|boz", re.IGNORECASE)),
                    page.get_by_label(re.compile(r"tamper|corrupt|mutate|boz", re.IGNORECASE)),
                    page.locator('[data-testid*="tamper"]'),
                ],
                timeout_ms=10_000,
            )
            tamper_ctrl.click()

            if dedicated_status_base is not None:
                tampered_targets: list[tuple[Any, bool]] = [(dedicated_status_base, True)]
            else:
                tampered_targets = [
                    (page.locator(non_interactive_badge_selector).filter(has_text=sig_tampered_specific_re), False),
                    (page.locator(non_interactive_badge_selector), False),
                    (page.locator(leaf_badge_fallback_selector).filter(has_text=sig_tampered_specific_re), False),
                ]

            try:
                tampered_text = wait_for_tamper_result(
                    page,
                    valid_el,
                    tampered_targets,
                    valid_re,
                    tampered_re,
                    tampered_forbidden_re,
                    timeout_ms=5_000,
                )
            except PlaywrightTimeoutError:
                # If the UI requires clicking Verify/Run again after toggling tamper mode, trigger re-verify once.
                run_btn.click()
                tampered_text = wait_for_tamper_result(
                    page,
                    valid_el,
                    tampered_targets,
                    valid_re,
                    tampered_re,
                    tampered_forbidden_re,
                    timeout_ms=10_000,
                )

            prev_badge_text_after = read_visible_element_text(page, valid_el)
        finally:
            if valid_el is not None:
                valid_el.dispose()

        tampered_detected = (
            bool(tampered_re.search(tampered_text))
            and not bool(tampered_forbidden_re.search(tampered_text))
            and not bool(valid_re.search(prev_badge_text_after))
        )
        if not tampered_detected:
            raise AssertionError(
                f"Expected signature verification badge to transition from VALID to TAMPERED: "
                f"tampered_text={tampered_text!r}, prev_badge_after={prev_badge_text_after!r}"
            )

        ctx.assert_clean_audit()
        details = {
            "validDetected": valid_detected,
            "validText": valid_text,
            "tamperedDetected": tampered_detected,
            "tamperedText": tampered_text,
        }
        ctx.emit_json({"case": "playground_tamper", "details": details})
        return details


def main() -> int:
    parser = argparse.ArgumentParser(description="Tier 2 Admin Console Playwright tests")
    parser.add_argument(
        "--case",
        required=True,
        choices=(
            "storage_audit",
            "clean_audit",
            "invalid_login",
            "spa_api_404",
            "focus_and_mobile_drawer",
            "playground_tamper",
        ),
    )
    parser.add_argument("--probe-user", default="")
    parser.add_argument("--product-slug", default="")
    parser.add_argument("--license-key", default="")
    args = parser.parse_args()

    try:
        env = load_e2e_env()
        if args.case == "storage_audit":
            run_storage_audit(env)
        elif args.case == "clean_audit":
            run_clean_audit(env)
        elif args.case == "invalid_login":
            run_invalid_login(env, args.probe_user)
        elif args.case == "spa_api_404":
            run_spa_api_404(env)
        elif args.case == "focus_and_mobile_drawer":
            run_focus_and_mobile_drawer(env)
        elif args.case == "playground_tamper":
            run_playground_tamper(env, args.product_slug, args.license_key)
        return 0
    except Exception as exc:
        emit_json_result({"ok": False, "case": args.case, "error": str(exc)})
        sys.stderr.write(f"[f19_ui_tier2.py] case={args.case} FAILED: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
