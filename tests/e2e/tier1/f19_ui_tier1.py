"""Tier 1 Playwright UI E2E driver for F19 (21st.dev Obsidian Monochrome Admin Console).

Invoked by `tests/e2e/tier1/f19_f20_ui_sdks_ops.test.mjs` via `runPlaywrightScript`.
Supports independent execution of each case: `--case T1-F19-01` .. `T1-F19-06`.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import time
import urllib.request
from typing import Any
from urllib.parse import urlparse

from playwright.sync_api import Page, TimeoutError as PlaywrightTimeoutError

from playwright_helper import BrowserAuditContext, load_e2e_env

CROCKFORD_KEY_RE = re.compile(
    r"\b[A-Za-z0-9]{2,6}(?:-[0-9A-HJKMNP-TV-Z]{4,6}){3,6}-[0-9A-HJKMNP-TV-Z]{2}\b"
)

_REVOKED_STATUS_RE = re.compile(
    r"(?<!\w)(revoked|[iİıI]ptal(?:\s+edildi)?)(?!\w)",
    re.IGNORECASE,
)

_EN_SHELL_RE = re.compile(
    r"\b(overview|licenses|products|policies|settings|security|sessions)\b",
    re.IGNORECASE,
)

_TR_SHELL_RE = re.compile(
    r"(?<!\w)(l[ıiİI]sanslar|ayarlar|genel\s+bak[ıiİI][şsŞS]|[üuÜU]r[üuÜU]nler|g[üuÜU]venl[ıiİI]k|oturumlar|pol[ıiİI]t[ıiİI]kalar)(?!\w)",
    re.IGNORECASE,
)

_CANVAS_BG_COMPOSITE_JS = """() => {
    const vw = window.innerWidth || 1;
    const vh = window.innerHeight || 1;
    const layers = [];
    const seen = new Set();
    const pushEl = (el, label) => {
        if (!el || seen.has(el)) return;
        seen.add(el);
        const bg = getComputedStyle(el).backgroundColor || '';
        layers.push({ label, bg });
    };
    pushEl(document.documentElement, 'html');
    pushEl(document.body, 'body');
    const root = document.getElementById('root') || document.getElementById('app');
    if (root) {
        pushEl(root, '#root');
        let cur = root;
        for (let depth = 0; depth < 3; depth++) {
            const kids = Array.from(cur.children).filter((c) => {
                const style = getComputedStyle(c);
                if (style.display === 'none' || style.visibility === 'hidden') return false;
                const r = c.getBoundingClientRect();
                return r.width >= vw * 0.8 && r.height >= vh * 0.5;
            });
            if (kids.length === 0) break;
            pushEl(kids[0], `wrapper[${depth}]`);
            cur = kids[0];
        }
    }
    const canvas = document.createElement('canvas');
    canvas.width = 1;
    canvas.height = 1;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('2D canvas context unavailable');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, 1, 1);
    for (const layer of layers) {
        const bg = (layer.bg || '').trim();
        if (!bg || bg === 'transparent' || bg === 'rgba(0, 0, 0, 0)') continue;
        ctx.fillStyle = bg;
        ctx.fillRect(0, 0, 1, 1);
    }
    const data = ctx.getImageData(0, 0, 1, 1).data;
    const [r, g, b, a] = [data[0], data[1], data[2], data[3]];
    const luminance = Math.round((0.2126 * r + 0.7152 * g + 0.0722 * b) * 100) / 100;
    return {
        r,
        g,
        b,
        a,
        luminance,
        layers,
        cls: document.documentElement.className || '',
        attr: document.documentElement.getAttribute('data-theme')
            || document.body.getAttribute('data-theme')
            || '',
    };
}"""

_EXTRACT_STATUS_BADGE_TEXTS_JS = """(el) => {
    if (!el || !el.isConnected) return [];
    const isVisible = (node) => {
        if (!node || !node.isConnected) return false;
        if (node.closest('button, [role="button"], script, style, noscript')) return false;
        const style = getComputedStyle(node);
        if (style.display === 'none' || style.visibility === 'hidden') return false;
        const r = node.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
    };
    const statusTokenRe = /(?:^|[^\\p{L}\\p{N}_])(active|inactive|suspended|frozen|revoked|expired|banned|aktif|pasif|ask[ıiİI]da|[iİıI]ptal(?:\\s+edildi)?)(?:$|[^\\p{L}\\p{N}_])/iu;
    const standaloneStatusRe = /^(?:(?:status|durum)\\s*:\\s*)?(active|inactive|suspended|frozen|revoked|expired|banned|aktif|pasif|ask[ıiİI]da|[iİıI]ptal(?:\\s+edildi)?)$/iu;
    const metadataLabelRe = /(?:revoked\\s+at|revocation\\s+date|[iİıI]ptal\\s+tarihi)/iu;
    const badgeSelector = '[data-status-pill], [data-testid*="status"], [class*="badge"], [class*="pill"], [role="status"]';
    const seen = new Set();
    const results = [];
    const add = (txt) => {
        const norm = txt.replace(/\\s+/g, ' ').trim();
        if (norm && !seen.has(norm)) {
            seen.add(norm);
            results.push(norm);
        }
    };

    const badgeNodes = Array.from(el.querySelectorAll(badgeSelector));
    for (const node of badgeNodes) {
        if (!isVisible(node)) continue;
        if (node.querySelector('[data-status-pill], [class*="badge"], [class*="pill"]')) continue;
        const txt = (node.innerText || '').replace(/\\s+/g, ' ').trim();
        if (!txt || txt.length > 48) continue;
        if (metadataLabelRe.test(txt)) continue;
        if (statusTokenRe.test(txt)) add(txt);
    }

    const leafNodes = Array.from(el.querySelectorAll('span, div, p, td, dd, strong, em, small, [role="cell"]'));
    for (const node of leafNodes) {
        if (!isVisible(node)) continue;
        if (node.children.length > 2) continue;
        const txt = (node.innerText || '').replace(/\\s+/g, ' ').trim();
        if (!txt || txt.length > 32) continue;
        if (standaloneStatusRe.test(txt)) add(txt);
    }
    return results;
}"""

_PROBE_POST_REVOKE_STATUS_JS = f"""([licenseId, keyPrefix, keyLast4, productName]) => {{
    const extractBadges = {_EXTRACT_STATUS_BADGE_TEXTS_JS};
    const isElVisible = (node) => {{
        if (!node || !node.isConnected) return false;
        const style = getComputedStyle(node);
        if (style.display === 'none' || style.visibility === 'hidden') return false;
        if (parseFloat(style.opacity || '1') <= 0.05) return false;
        const r = node.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
    }};
    const isOnScreen = (node) => {{
        if (!isElVisible(node)) return false;
        const r = node.getBoundingClientRect();
        const vw = window.innerWidth || 1;
        const vh = window.innerHeight || 1;
        return r.right > 0 && r.left < vw && r.bottom > 0 && r.top < vh;
    }};

    const isOpenContainer = (el) =>
        isOnScreen(el)
        && el.getAttribute('data-state') !== 'closed'
        && !el.closest('[role="dialog"][data-state="closed"], [data-drawer][data-state="closed"], [data-sheet][data-state="closed"], [data-testid*="drawer"][data-state="closed"]')
        && !el.matches('button, a, input, select, textarea, [role="button"]')
        && !el.closest('button, a, [role="button"]');

    let rawDrawers = Array.from(document.querySelectorAll('[role="dialog"]')).filter(isOpenContainer);
    if (rawDrawers.length === 0) {{
        rawDrawers = Array.from(
            document.querySelectorAll('[data-drawer], [data-sheet], [data-testid*="drawer"]')
        ).filter(isOpenContainer);
    }}
    const drawerCandidates = rawDrawers.filter(
        (el) => !rawDrawers.some((other) => other !== el && other.contains(el))
    );
    if (drawerCandidates.length > 0) {{
        const activeDrawer = drawerCandidates[drawerCandidates.length - 1];
        return {{
            source: 'drawer',
            drawerOpen: true,
            rowFound: false,
            rowCount: 0,
            badges: extractBadges(activeDrawer),
        }};
    }}

    const main = document.querySelector('main');
    if (!main || !isElVisible(main)) {{
        return {{ source: 'row', drawerOpen: false, rowFound: false, rowCount: 0, badges: [] }};
    }}

    let matchedRow = null;
    if (licenseId) {{
        const attrMatches = Array.from(main.querySelectorAll('[data-license-id]')).filter(
            (el) => el.getAttribute('data-license-id') === licenseId && isElVisible(el)
        );
        if (attrMatches.length > 0) matchedRow = attrMatches[0];
    }}

    let rows = Array.from(main.querySelectorAll('tbody tr')).filter(isElVisible);
    if (rows.length === 0) {{
        rows = Array.from(main.querySelectorAll('[role="row"]')).filter(isElVisible);
    }}
    const dataRows = rows.filter((row) => {{
        const hasTh = row.querySelectorAll('th, [role="columnheader"]').length > 0;
        const hasTd = row.querySelectorAll('td, [role="cell"]').length > 0;
        return !(hasTh && !hasTd);
    }});

    if (!matchedRow && dataRows.length > 0) {{
        const idLower = (licenseId || '').toLowerCase();
        const prefixLower = (keyPrefix || '').toLowerCase();
        const last4Lower = (keyLast4 || '').toLowerCase();
        const prodLower = (productName || '').toLowerCase();
        const pairs = dataRows.map((row) => [row, (row.innerText || '').trim().toLowerCase()]);
        if (idLower) {{
            const hit = pairs.find(([, t]) => t.includes(idLower));
            if (hit) matchedRow = hit[0];
        }}
        if (!matchedRow && prefixLower && last4Lower) {{
            const hit = pairs.find(([, t]) => t.includes(prefixLower) && t.includes(last4Lower));
            if (hit) matchedRow = hit[0];
        }}
        if (!matchedRow && prodLower && last4Lower) {{
            const hit = pairs.find(([, t]) => t.includes(prodLower) && t.includes(last4Lower));
            if (hit) matchedRow = hit[0];
        }}
        if (!matchedRow && last4Lower) {{
            const hits = pairs.filter(([, t]) => t.includes(last4Lower));
            if (hits.length === 1) matchedRow = hits[0][0];
        }}
    }}

    if (!matchedRow) {{
        return {{ source: 'row', drawerOpen: false, rowFound: false, rowCount: dataRows.length, badges: [] }};
    }}
    return {{
        source: 'row',
        drawerOpen: false,
        rowFound: true,
        rowCount: dataRows.length,
        badges: extractBadges(matchedRow),
    }};
}}"""

_EXTRACT_STATIC_SHELL_TEXT_JS = """() => {
    const roots = Array.from(
        document.querySelectorAll('aside, nav, [data-sidebar], [role="navigation"], main h1, main h2')
    );
    const seenNodes = new Set();
    const chunks = [];
    const localeBtnTextRe = /^(EN|TR|TR\\s*\\/\\s*EN|EN\\s*\\/\\s*TR)$/i;

    for (const root of roots) {
        if (!root || !root.isConnected) continue;
        if (root.closest('[data-testid*="sse"], [data-testid*="live"], [data-testid*="activity"], [aria-live]')) continue;
        const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
        let node;
        while ((node = walker.nextNode())) {
            if (seenNodes.has(node)) continue;
            seenNodes.add(node);
            const parent = node.parentElement;
            if (!parent) continue;
            if (parent.closest('script, style, noscript, svg')) continue;
            if (parent.closest('[data-testid*="sse"], [data-testid*="live"], [data-testid*="activity"], [aria-live]')) continue;
            if (parent.closest('[data-locale-toggle], [data-testid*="locale"], [data-testid*="lang"]')) continue;
            const btn = parent.closest('button, [role="button"]');
            if (btn && localeBtnTextRe.test((btn.innerText || '').trim())) continue;
            const style = getComputedStyle(parent);
            if (style.display === 'none' || style.visibility === 'hidden') continue;
            const r = parent.getBoundingClientRect();
            if (r.width <= 0 && r.height <= 0) continue;
            const txt = (node.textContent || '').trim();
            if (txt) chunks.push(txt);
        }
    }
    return chunks.join(' ').replace(/\\s+/g, ' ').trim();
}"""

_WCAG_PILL_JS = """(el) => {
    if (!el || !el.isConnected) return false;
    const statusRe = /(?:^|[^\\p{L}\\p{N}_])(active|inactive|suspended|frozen|revoked|expired|banned|aktif|pasif|ask[ıiİI]da|[iİıI]ptal(?:\\s+edildi)?)(?:$|[^\\p{L}\\p{N}_])/iu;
    const metadataLabelRe = /(?:revoked\\s+at|revocation\\s+date|[iİıI]ptal\\s+tarihi)/iu;
    const candidates = el.querySelectorAll('[data-status-pill], [class*="badge"], [class*="pill"], [data-testid*="status"], span, div');
    for (const node of candidates) {
        if (node.closest('button, [role="button"]')) continue;
        const style = getComputedStyle(node);
        if (style.display === 'none' || style.visibility === 'hidden') continue;
        const r = node.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        const txt = (node.innerText || '').trim();
        if (!txt || txt.length > 40 || metadataLabelRe.test(txt) || !statusRe.test(txt)) continue;
        const svg = node.querySelector('svg');
        if (svg) {
            const sr = svg.getBoundingClientRect();
            if (sr.width > 0 && sr.height > 0) return true;
        }
    }
    return false;
}"""

_PLAYGROUND_VERIFY_JS = """() => {
    const root = document.querySelector('main') || document.body;
    const fullText = root.innerText || '';
    const hasArtifacts = /x-license-signature|sha-256=[A-Za-z0-9+\\/=_-]{16,}|keyid\\s*=|signature\\s*=\\s*"/i.test(fullText);

    const isControlOrRawJson = (el) => {
        if (!el) return true;
        if (el.closest('label, button, input, select, textarea, [role="switch"], [role="checkbox"], pre, h1')) return true;
        if (el.querySelector('input[type="checkbox"], input[type="radio"], [role="switch"], [role="checkbox"]')) return true;
        if (el.parentElement && el.parentElement.querySelector(':scope > input[type="checkbox"], :scope > [role="switch"]')) return true;
        return false;
    };
    const isVisible = (el) => {
        const r = el.getBoundingClientRect();
        const s = getComputedStyle(el);
        return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
    };

    const failStrictRe = /TAMPERED\\s*[✗✘✕×]|SIGNATURE\\s+INVALID|VERIFICATION\\s+FAILED|INVALID\\s+SIGNATURE|^\\s*TAMPERED\\s*$|[İI]MZA\\s+GE[ÇC]ERS[İI]Z/i;
    const failStatusAttrRe = /TAMPERED|SIGNATURE\\s+INVALID|VERIFICATION\\s+FAILED|INVALID\\s+SIGNATURE/i;
    const posPhraseRe = /VALID\\s*[✓✔]|Signature\\s+Valid|Ed25519\\s+Verified|Signature\\s+Verified|[İI]mza\\s+Ge[çc]erli/i;
    const posExactUpperRe = /^\\s*VALID(\\s*[✓✔])?\\s*$/;

    let failureBadge = null;
    let positiveBadge = null;

    const statusEls = Array.from(root.querySelectorAll(
        '[data-testid*="verify"], [data-testid*="signature-status"], [data-testid*="crypto-status"], '
        + '[data-testid*="result-status"], [data-verify-status], [role="status"], [role="alert"]'
    ));
    for (const el of statusEls) {
        if (!isVisible(el) || isControlOrRawJson(el)) continue;
        const txt = (el.innerText || '').trim();
        if (!txt) continue;
        if (failStatusAttrRe.test(txt)) { failureBadge = txt; break; }
        if (posPhraseRe.test(txt) || posExactUpperRe.test(txt)) { positiveBadge = txt; }
    }

    if (!failureBadge) {
        const els = Array.from(root.querySelectorAll('span, div, p, strong, code'));
        for (const el of els) {
            if (!isVisible(el) || isControlOrRawJson(el)) continue;
            if (el.children.length > 2) continue;
            const txt = (el.innerText || '').trim();
            if (!txt || txt.length > 80) continue;
            if (failStrictRe.test(txt)) { failureBadge = txt; break; }
            if (!positiveBadge && (posPhraseRe.test(txt) || posExactUpperRe.test(txt))) {
                positiveBadge = txt;
            }
        }
    }
    return { hasArtifacts, positiveBadge, failureBadge };
}"""


def _first_visible(candidates: list[Any], timeout_ms: int = 10_000) -> Any:
    """Return the first visible locator among `candidates`, awaiting SPA render."""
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


def _sample_page_bg_srgb(page: Page) -> dict[str, Any]:
    """Composite viewport background layers onto a 1x1 #ffffff canvas to resolve exact sRGB + luminance."""
    return page.evaluate(_CANVAS_BG_COMPOSITE_JS)


def _navigate_sidebar(page: Page, labels_pattern: str, href_pattern: str) -> None:
    """Navigate to an admin view via sidebar link."""
    link = _first_visible(
        [
            page.get_by_role("link", name=re.compile(labels_pattern, re.IGNORECASE)),
            page.locator(f'a[href*="{href_pattern}"]'),
            page.get_by_role("button", name=re.compile(labels_pattern, re.IGNORECASE)),
        ],
        timeout_ms=10_000,
    )
    link.click()
    page.wait_for_load_state("domcontentloaded", timeout=10_000)


def _trigger_live_validate(base_url: str, product_slug: str, license_key: str) -> dict[str, Any]:
    """Send a real client validate HTTP request to emit a live SSE event and assert valid=True."""
    nonce = base64.urlsafe_b64encode(os.urandom(24)).decode("ascii").rstrip("=")
    ts_ms = int(time.time() * 1000)
    body_bytes = json.dumps(
        {
            "product": product_slug,
            "licenseKey": license_key,
            "nonce": nonce,
            "timestamp": ts_ms,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/v1/client/validate",
        data=body_bytes,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept-Encoding": "identity",
            "X-Request-Nonce": nonce,
            "X-Request-Timestamp": str(ts_ms),
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = resp.read().decode("utf-8")
        if resp.status != 200:
            raise AssertionError(f"Live validate trigger failed with status {resp.status}: {raw[:300]}")
        parsed = json.loads(raw)
        if parsed.get("valid") is not True:
            raise AssertionError(f"Live validate trigger returned valid != True: {parsed!r}")
        return parsed


def _find_visible_native_selects(container: Any) -> list[Any]:
    """Return genuinely visible native <select> locators, excluding Radix 1x1 sr-only aria-hidden selects."""
    candidates = container.locator('select:not([aria-hidden="true"]):not([tabindex="-1"])').filter(visible=True)
    real: list[Any] = []
    for i in range(candidates.count()):
        loc = candidates.nth(i)
        box = loc.bounding_box()
        if box and box["width"] >= 24.0 and box["height"] >= 16.0:
            real.append(loc)
    return real


def _select_dialog_dropdown(page: Page, container: Any, index: int, target_label: str) -> None:
    """Select `target_label` in either a visible native <select> or a shadcn/ui Radix [role='combobox']."""
    if not target_label:
        return

    # 1. Genuine visible native <select>
    native_selects = _find_visible_native_selects(container)
    if len(native_selects) > index:
        sel = native_selects[index]
        deadline = time.monotonic() + 5.0
        matched_label: str | None = None
        while time.monotonic() < deadline:
            opts = [t.strip() for t in sel.locator("option").all_inner_texts()]
            for opt in opts:
                if opt == target_label or target_label.lower() in opt.lower():
                    matched_label = opt
                    break
            if matched_label is not None:
                break
            page.wait_for_timeout(100)
        if matched_label is None:
            opts = [t.strip() for t in sel.locator("option").all_inner_texts()]
            raise AssertionError(f"Option {target_label!r} not found in native <select>[{index}]; options={opts!r}")
        sel.select_option(label=matched_label)
        return

    # 2. shadcn/ui Radix <Select> (<button role="combobox"> -> body portal [role="option"])
    comboboxes = container.locator('[role="combobox"]').filter(visible=True)
    if comboboxes.count() <= index:
        raise AssertionError(
            f"Expected at least {index + 1} visible <select> or [role='combobox'] control(s) in container"
        )
    trigger = comboboxes.nth(index)
    trigger.click()

    opt_re = re.compile(re.escape(target_label).replace("/", "[/]"), re.IGNORECASE)
    option_loc = _first_visible(
        [
            page.get_by_role("option", name=opt_re),
            page.locator('[role="option"]').filter(has_text=opt_re),
        ],
        timeout_ms=6_000,
    )
    option_loc.click()
    # Wait cleanly for any Radix portal listbox to close (handles 0, 1, or N elements without strict-mode error)
    page.wait_for_function(
        """() => {
            const boxes = Array.from(document.querySelectorAll('[role="listbox"]'));
            return boxes.length === 0 || boxes.every((el) => {
                const r = el.getBoundingClientRect();
                const s = getComputedStyle(el);
                return r.width === 0 || r.height === 0 || s.display === 'none' || s.visibility === 'hidden';
            });
        }""",
        timeout=4_000,
    )


def _match_row_in_scope(
    main_scope: Any,
    license_id: str,
    key_prefix: str,
    key_last4: str,
    product_name: str,
) -> Any | None:
    """Attempt priority-ordered matching for a single target license row inside `main_scope`."""
    # Priority 1a: Explicit data-license-id attribute
    attr_row = main_scope.locator(f'[data-license-id="{license_id}"]').filter(visible=True)
    if attr_row.count() >= 1:
        return attr_row.first

    rows_loc = main_scope.locator("tbody tr").filter(visible=True)
    if rows_loc.count() == 0:
        rows_loc = main_scope.locator('[role="row"]').filter(visible=True)

    count = rows_loc.count()
    if count == 0:
        return None

    id_lower = license_id.lower()
    prefix_lower = key_prefix.lower()
    last4_lower = key_last4.lower()
    prod_lower = product_name.lower()

    row_texts: list[tuple[Any, str]] = []
    for i in range(count):
        row = rows_loc.nth(i)
        # Skip table header rows
        if row.locator("th, [role='columnheader']").count() > 0 and row.locator("td, [role='cell']").count() == 0:
            continue
        txt = (row.inner_text() or "").strip().lower()
        row_texts.append((row, txt))

    # Priority 1b: license_id present in row text
    for row, txt in row_texts:
        if id_lower and id_lower in txt:
            return row

    # Priority 2: BOTH key_prefix AND key_last4
    if prefix_lower and last4_lower:
        for row, txt in row_texts:
            if prefix_lower in txt and last4_lower in txt:
                return row

    # Priority 3: BOTH product_name AND key_last4
    if prod_lower and last4_lower:
        for row, txt in row_texts:
            if prod_lower in txt and last4_lower in txt:
                return row

    # Priority 4: key_last4 alone ONLY if strictly 1 visible row matches
    if last4_lower:
        last4_matches = [row for row, txt in row_texts if last4_lower in txt]
        if len(last4_matches) == 1:
            return last4_matches[0]

    return None


def _locate_target_license_row(
    page: Page,
    license_id: str,
    key_prefix: str,
    key_last4: str,
    product_name: str,
) -> Any:
    """Locate THIS test's exact target license row inside `main` (never arbitrary `tbody tr.first`)."""
    main_scope = page.locator("main").first
    main_scope.wait_for(state="visible", timeout=10_000)

    _first_visible(
        [
            main_scope.locator("tbody tr"),
            main_scope.locator('[role="row"]').nth(1),
        ],
        timeout_ms=10_000,
    )

    matched = _match_row_in_scope(main_scope, license_id, key_prefix, key_last4, product_name)
    if matched is not None:
        return matched

    # If parallel volume pushed the target row below page 1, use visible search/filter input inside `main`
    search_candidates = main_scope.locator(
        'input[type="search"], input[placeholder*="search" i], input[placeholder*="ara" i], '
        'input[placeholder*="filter" i], input[placeholder*="key" i], input[aria-label*="search" i]'
    ).filter(visible=True)
    if search_candidates.count() > 0:
        search_input = search_candidates.first
        terms = [t for t in [key_last4, key_prefix, license_id] if t]
        for term in terms:
            search_input.fill(term)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                matched = _match_row_in_scope(main_scope, license_id, key_prefix, key_last4, product_name)
                if matched is not None:
                    return matched
                page.wait_for_timeout(150)

    raise AssertionError(
        f"Unable to locate target license row (id={license_id!r}, prefix={key_prefix!r}, "
        f"last4={key_last4!r}, product={product_name!r}) in Licenses Vault"
    )


def case_t1_f19_01(env: dict[str, Any]) -> None:
    """Render /login in dark obsidian theme, authenticate via HttpOnly cookie, audit storage & console."""
    base_url = env["baseUrl"]
    admin = env["admin"]

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}, headless=True) as ctx:
        page = ctx.page
        assert page is not None

        page.goto(f"{base_url.rstrip('/')}/login", wait_until="domcontentloaded", timeout=15_000)
        page.wait_for_selector("form", state="visible", timeout=10_000)

        bg_sample = _sample_page_bg_srgb(page)
        luminance = float(bg_sample["luminance"])
        dark_theme_detected = luminance < 60.0
        if not dark_theme_detected:
            raise AssertionError(
                f"Expected dark obsidian /login background (luminance < 60), "
                f"got rgb=({bg_sample['r']},{bg_sample['g']},{bg_sample['b']}) "
                f"luminance={luminance:.2f} layers={bg_sample['layers']!r}"
            )

        ctx.login_admin(page, base_url, admin["username"], admin["password"])
        if urlparse(page.url).path.rstrip("/").endswith("/login"):
            raise AssertionError(f"Expected redirect away from /login after admin auth, still at {page.url!r}")

        cookies = ctx.context.cookies() if ctx.context else []
        http_only_cookie = any(bool(c.get("httpOnly")) and len(str(c.get("value", ""))) >= 16 for c in cookies)
        if not http_only_cookie:
            raise AssertionError(f"Expected HttpOnly session cookie after UI login; cookies={cookies!r}")

        ctx.assert_no_storage_tokens(page, extra_secrets=[admin["password"]])
        ctx.assert_clean_audit()
        ctx.emit_json(
            {
                "case": "T1-F19-01",
                "httpOnlySessionCookie": http_only_cookie,
                "darkThemeDetected": dark_theme_detected,
                "loginLuminance": round(luminance, 2),
                "loginRgb": [bg_sample["r"], bg_sample["g"], bg_sample["b"]],
            }
        )


def case_t1_f19_02(env: dict[str, Any]) -> None:
    """App Shell Collapsible Sidebar (Ctrl/Cmd+B / toggle) and strict Command Palette (Ctrl/Cmd+K) navigation."""
    base_url = env["baseUrl"]
    admin = env["admin"]

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}, headless=True) as ctx:
        page = ctx.page
        assert page is not None

        ctx.login_admin(page, base_url, admin["username"], admin["password"])

        sidebar = _first_visible(
            [
                page.locator("aside"),
                page.locator("[data-sidebar]"),
                page.locator("nav[aria-label]"),
                page.locator('[role="complementary"]'),
            ],
            timeout_ms=10_000,
        )
        box_before = sidebar.bounding_box()
        if not box_before or box_before["width"] <= 0:
            raise AssertionError(f"Expected visible desktop sidebar with width > 0, got {box_before!r}")

        # Toggle collapsible sidebar via Control+b -> Meta+b -> explicit sidebar toggle button
        page.keyboard.press("Control+b")
        page.wait_for_timeout(350)
        box_after = sidebar.bounding_box()
        width_after = box_after["width"] if box_after else 0.0
        sidebar_toggled = abs(width_after - box_before["width"]) >= 20.0

        if not sidebar_toggled:
            page.keyboard.press("Meta+b")
            page.wait_for_timeout(350)
            box_after = sidebar.bounding_box()
            width_after = box_after["width"] if box_after else 0.0
            sidebar_toggled = abs(width_after - box_before["width"]) >= 20.0

        if not sidebar_toggled:
            toggle_btn = _first_visible(
                [
                    page.get_by_role("button", name=re.compile(r"sidebar|collapse|expand|kenar", re.IGNORECASE)),
                    page.locator(
                        '[data-sidebar-toggle], [data-sidebar="trigger"], [data-testid="sidebar-toggle"], '
                        'button[aria-label*="sidebar" i]'
                    ),
                ],
                timeout_ms=5_000,
            )
            toggle_btn.click()
            page.wait_for_timeout(350)
            box_after = sidebar.bounding_box()
            width_after = box_after["width"] if box_after else 0.0
            sidebar_toggled = abs(width_after - box_before["width"]) >= 20.0

        if not sidebar_toggled:
            raise AssertionError(
                f"Sidebar width did not change after collapse toggle (before={box_before['width']}, after={width_after})"
            )

        # Strict Command Palette (Ctrl/Cmd+K) Navigation to /licenses (zero body-text tautology!)
        url_before = page.url
        if re.search(r"/licenses\b", url_before, re.IGNORECASE):
            raise AssertionError(f"Expected post-login landing URL not to already be /licenses, got {url_before!r}")

        palette_candidates = [
            page.locator("[cmdk-input]"),
            page.locator("[cmdk-dialog] input"),
            page.locator('[role="dialog"] input'),
            page.locator('[role="dialog"] [role="combobox"][aria-autocomplete]'),
        ]
        page.keyboard.press("Control+k")
        palette_input = None
        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline and palette_input is None:
            for cand in palette_candidates:
                vis = cand.filter(visible=True)
                if vis.count() > 0:
                    palette_input = vis.first
                    break
            if palette_input is None:
                page.wait_for_timeout(100)
        if palette_input is None:
            page.keyboard.press("Meta+k")
            palette_input = _first_visible(palette_candidates, timeout_ms=6_000)

        palette_input.fill("Licenses")
        # Wait briefly for filtered cmdk item to render so Enter commits navigation cleanly
        item_re = re.compile(r"licenses|lisans", re.IGNORECASE)
        filtered_items = page.locator('[cmdk-item], [role="option"]').filter(has_text=item_re).filter(visible=True)
        try:
            filtered_items.first.wait_for(state="visible", timeout=2_000)
        except PlaywrightTimeoutError:
            page.wait_for_timeout(200)

        palette_input.press("Enter")
        page.wait_for_function(
            """(urlBefore) => {
                const href = window.location.href;
                const path = window.location.pathname || '';
                const hash = window.location.hash || '';
                const routeMatched = /\\/licenses\\b/i.test(path) || /\\/licenses\\b/i.test(hash);
                return href !== urlBefore && routeMatched;
            }""",
            arg=url_before,
            timeout=10_000,
        )

        palette_input.wait_for(state="hidden", timeout=5_000)
        palette_closed = (
            not palette_input.is_visible()
            and page.locator("[cmdk-dialog], [cmdk-input]").filter(visible=True).count() == 0
        )
        if not palette_closed:
            raise AssertionError("Command Palette remained visible after pressing Enter to navigate")

        final_url = page.url
        navigated = (final_url != url_before) and bool(re.search(r"/licenses\b", final_url, re.IGNORECASE))
        if not navigated:
            raise AssertionError(f"Expected Command Palette navigation to /licenses, got urlBefore={url_before!r} finalUrl={final_url!r}")

        ctx.assert_no_storage_tokens(page, extra_secrets=[admin["password"]])
        ctx.assert_clean_audit()
        ctx.emit_json(
            {
                "case": "T1-F19-02",
                "sidebarToggled": sidebar_toggled,
                "sidebarWidthBefore": round(box_before["width"], 1),
                "sidebarWidthAfter": round(width_after, 1),
                "commandPaletteNavigated": navigated,
                "commandPaletteClosed": palette_closed,
                "urlBefore": url_before,
                "finalUrl": final_url,
            }
        )


def case_t1_f19_03(env: dict[str, Any], product_slug: str, license_key: str) -> None:
    """Overview Bento Grid KPI cards, View as Table chart toggle, and live SSE activity feed delivery."""
    if not product_slug or not license_key:
        raise AssertionError(
            "T1-F19-03 requires --product-slug and --license-key to trigger and verify live SSE feed delivery"
        )

    base_url = env["baseUrl"]
    admin = env["admin"]

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}, headless=True) as ctx:
        page = ctx.page
        assert page is not None

        sse_responses: list[dict[str, Any]] = []

        def _on_response(resp: Any) -> None:
            if "/api/v1/admin/realtime/stream" in resp.url:
                sse_responses.append(
                    {
                        "url": resp.url,
                        "status": resp.status,
                        "contentType": resp.headers.get("content-type", ""),
                    }
                )

        page.on("response", _on_response)
        try:
            ctx.login_admin(page, base_url, admin["username"], admin["password"])

            # Wait directly for visible hydrated KPI cards (>= 1) inside main
            page.wait_for_function(
                """() => {
                    const root = document.querySelector('main') || document.body;
                    const nodes = Array.from(root.querySelectorAll('[data-kpi], [data-testid*="kpi"], .tabular-nums'));
                    return nodes.some((el) => {
                        const r = el.getBoundingClientRect();
                        return r.width > 0 && r.height > 0 && /\\d/.test((el.innerText || '').trim());
                    });
                }""",
                timeout=10_000,
            )
            kpi_count = int(
                page.evaluate(
                    """() => {
                        const root = document.querySelector('main') || document.body;
                        const nodes = Array.from(root.querySelectorAll('[data-kpi], [data-testid*="kpi"], .tabular-nums'));
                        return nodes.filter((el) => {
                            const r = el.getBoundingClientRect();
                            return r.width > 0 && r.height > 0 && /\\d/.test((el.innerText || '').trim());
                        }).length;
                    }"""
                )
            )
            if kpi_count < 1:
                raise AssertionError("Expected >= 1 visible hydrated KPI card (.tabular-nums / [data-kpi]) on Overview")

            main_scope = page.locator("main").first
            main_scope.wait_for(state="visible", timeout=10_000)

            # Click "View as Table" accessible chart toggle and confirm table with cells appears
            table_btn = _first_visible(
                [
                    main_scope.get_by_role("button", name=re.compile(r"view\s+as\s+table|table\s+view|tablo", re.IGNORECASE)),
                    main_scope.get_by_role("tab", name=re.compile(r"table|tablo", re.IGNORECASE)),
                    main_scope.locator('[data-testid*="table"]'),
                    page.get_by_role("button", name=re.compile(r"view\s+as\s+table|table\s+view|tablo", re.IGNORECASE)),
                    page.get_by_role("tab", name=re.compile(r"table|tablo", re.IGNORECASE)),
                ],
                timeout_ms=10_000,
            )
            table_btn.click()
            chart_table = _first_visible(
                [
                    main_scope.locator("table"),
                    main_scope.locator('[role="table"]'),
                    page.locator("table"),
                    page.locator('[role="table"]'),
                ],
                timeout_ms=8_000,
            )
            if not chart_table.is_visible():
                raise AssertionError("Expected visible data table after activating View as Table toggle")
            cell_count = chart_table.locator('th, td, [role="columnheader"], [role="cell"]').count()
            if cell_count < 1:
                raise AssertionError("Expected >= 1 table cell inside View as Table chart view")

            # Verify live SSE connection (GET /api/v1/admin/realtime/stream -> 200 text/event-stream)
            def _has_live_sse() -> bool:
                return any(
                    r["status"] == 200 and "text/event-stream" in r["contentType"].lower()
                    for r in sse_responses
                )

            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and not _has_live_sse():
                page.wait_for_timeout(150)
            sse_connected = _has_live_sse()
            if not sse_connected:
                raise AssertionError(
                    f"Expected active SSE connection GET /api/v1/admin/realtime/stream (200 text/event-stream); observed={sse_responses!r}"
                )

            # Locate live SSE activity feed strictly inside main (never sidebar links like "Live Sessions")
            live_feed = _first_visible(
                [
                    main_scope.locator(
                        '[data-testid*="sse"], [data-testid*="live-feed"], [data-testid*="activity-feed"], '
                        '[data-testid*="realtime"], [data-testid*="activity"], [data-testid*="live"], '
                        '[data-live-feed], [data-sse-feed]'
                    ),
                    main_scope.locator('section, article, div[class*="card"], div[class*="rounded"]').filter(
                        has=page.locator("h2, h3, h4, header").filter(
                            has_text=re.compile(r"live|realtime|activity|event\s*feed|stream|canl[ıiİI]|aktivite", re.IGNORECASE)
                        )
                    ),
                    main_scope.locator('[aria-live]:not([data-sonner-toaster])'),
                ],
                timeout_ms=10_000,
            )

            feed_handle = live_feed.element_handle(timeout=5_000)
            if feed_handle is None:
                raise AssertionError("Unable to obtain ElementHandle for Overview live SSE feed container")
            snapshot_before = page.evaluate(
                """(el) => ({
                    text: (el.innerText || '').trim(),
                    itemCount: el.querySelectorAll('li, [role="listitem"], tbody tr, [data-event-id], [data-testid*="event"], [data-testid*="feed-item"]').length,
                })""",
                feed_handle,
            )

            key_last4 = license_key.replace("-", "")[-4:]
            key_prefix = license_key.split("-")[0]
            _trigger_live_validate(base_url, product_slug, license_key)

            page.wait_for_function(
                """([el, beforeText, beforeItems, productSlug, keyLast4, keyPrefix]) => {
                    let target = el;
                    if (!target || !target.isConnected) {
                        const main = document.querySelector('main') || document.body;
                        target = main.querySelector('[data-testid*="sse"], [data-testid*="live"], [data-testid*="activity"], [data-live-feed], [data-sse-feed]');
                    }
                    if (!target) return false;
                    const stripRel = (s) => s.replace(/\\b\\d+\\s*(s|sec|secs|second|seconds|m|min|mins|sn|dk)\\s*(ago|[öo]nce)?\\b/gi, '');
                    const curText = (target.innerText || '').trim();
                    if (curText === beforeText) return false;
                    const curItems = target.querySelectorAll('li, [role="listitem"], tbody tr, [data-event-id], [data-testid*="event"], [data-testid*="feed-item"]').length;
                    const lower = curText.toLowerCase();
                    const matchedIdentity =
                        (productSlug && lower.includes(productSlug.toLowerCase()) && !beforeText.toLowerCase().includes(productSlug.toLowerCase())) ||
                        (keyLast4 && curText.toUpperCase().includes(keyLast4.toUpperCase()) && !beforeText.toUpperCase().includes(keyLast4.toUpperCase())) ||
                        (keyPrefix && curText.toUpperCase().includes(keyPrefix.toUpperCase()) && !beforeText.toUpperCase().includes(keyPrefix.toUpperCase()));
                    if (matchedIdentity) return true;
                    if (curItems > beforeItems) return true;
                    return stripRel(curText) !== stripRel(beforeText) && /\\bVALID\\b|validation|validate|client\\.validate/i.test(curText);
                }""",
                arg=[feed_handle, snapshot_before["text"], snapshot_before["itemCount"], product_slug, key_last4, key_prefix],
                timeout=10_000,
            )
        finally:
            page.remove_listener("response", _on_response)

        ctx.assert_no_storage_tokens(page, extra_secrets=[admin["password"]])
        ctx.assert_clean_audit()
        ctx.emit_json(
            {
                "case": "T1-F19-03",
                "kpiCardCount": kpi_count,
                "tableToggleVisible": True,
                "sseStreamConnected": sse_connected,
                "liveFeedObserved": True,
                "liveFeedUpdated": True,
            }
        )


def case_t1_f19_04(
    env: dict[str, Any],
    product_name: str,
    policy_name: str,
    license_id: str,
    key_prefix: str,
    key_last4: str,
) -> None:
    """Licenses Vault generate/copy/revoke, targeted Slide-Over Drawer, and WCAG-AA status pills (icon + text)."""
    if not product_name or not policy_name or not license_id or not key_last4:
        raise AssertionError(
            "T1-F19-04 requires --product-name, --policy-name, --license-id, and --key-last4"
        )

    base_url = env["baseUrl"]
    admin = env["admin"]

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}, headless=True) as ctx:
        page = ctx.page
        assert page is not None

        ctx.login_admin(page, base_url, admin["username"], admin["password"])
        _navigate_sidebar(page, r"licenses|lisanslar", "/licenses")

        # 1. Open Generate License dialog/modal
        gen_btn = _first_visible(
            [
                page.get_by_role("button", name=re.compile(r"generate|create\s+license|new\s+license|olu[şs]tur", re.IGNORECASE)),
            ],
            timeout_ms=10_000,
        )
        gen_btn.click()

        dialog = _first_visible([page.locator('[role="dialog"]')], timeout_ms=8_000)

        # Select product & policy via native <select> OR shadcn/ui Radix [role="combobox"]
        _select_dialog_dropdown(page, dialog, 0, product_name)
        _select_dialog_dropdown(page, dialog, 1, policy_name)

        submit_gen = _first_visible(
            [
                dialog.locator('button[type="submit"]'),
                dialog.get_by_role("button", name=re.compile(r"generate|create|submit|olu[şs]tur", re.IGNORECASE)),
            ],
            timeout_ms=8_000,
        )
        with page.expect_response(
            lambda r: "/api/v1/admin/licenses" in r.url and r.request.method == "POST",
            timeout=15_000,
        ) as gen_resp_info:
            submit_gen.click()
        gen_resp = gen_resp_info.value
        if gen_resp.status not in (200, 201):
            raise AssertionError(f"Generate License POST failed with HTTP {gen_resp.status} ({gen_resp.url})")

        # Verify generated one-time Crockford license key + Copy button strictly inside `dialog`
        copy_btn = _first_visible(
            [
                dialog.get_by_role("button", name=re.compile(r"copy|kopyala", re.IGNORECASE)),
                dialog.locator('[data-testid*="copy"]'),
            ],
            timeout_ms=10_000,
        )
        generated_and_copy = copy_btn.is_visible() and copy_btn.is_enabled()
        if not generated_and_copy:
            raise AssertionError("Expected visible and enabled Copy button inside Generate License dialog")

        dialog_handle = dialog.element_handle(timeout=5_000)
        if dialog_handle is None:
            raise AssertionError("Unable to obtain ElementHandle for Generate License dialog")
        dialog_key_text = ""
        key_deadline = time.monotonic() + 5.0
        while time.monotonic() < key_deadline:
            dialog_key_text = str(
                page.evaluate(
                    """(el) => {
                        const parts = [(el.innerText || '')];
                        for (const inp of el.querySelectorAll('input, textarea')) {
                            if (inp.value) parts.push(inp.value);
                        }
                        return parts.join('\\n');
                    }""",
                    dialog_handle,
                )
            )
            if CROCKFORD_KEY_RE.search(dialog_key_text):
                break
            page.wait_for_timeout(100)
        if not CROCKFORD_KEY_RE.search(dialog_key_text):
            raise AssertionError(
                f"Expected generated Crockford Base32 license key inside dialog; observed text={dialog_key_text[:300]!r}"
            )

        # Close generator modal cleanly and explicitly wait for it to become hidden
        close_btns = (
            dialog.locator('button[aria-label*="close" i], button[data-testid*="close"]')
            .or_(
                dialog.get_by_role(
                    "button",
                    name=re.compile(r"^(close|done|finish|ok|dismiss|kapat|tamam)$|close|done|kapat", re.IGNORECASE),
                )
            )
            .filter(visible=True)
        )
        if close_btns.count() > 0:
            close_btns.first.click()
        else:
            page.keyboard.press("Escape")
        try:
            dialog.wait_for(state="hidden", timeout=5_000)
        except PlaywrightTimeoutError:
            page.keyboard.press("Escape")
            dialog.wait_for(state="hidden", timeout=5_000)

        # 2. Locate THIS test's exact target license row (never arbitrary tbody tr.first)
        target_row = _locate_target_license_row(page, license_id, key_prefix, key_last4, product_name)
        row_handle = target_row.element_handle(timeout=5_000)
        row_pill_ok = bool(page.evaluate(_WCAG_PILL_JS, row_handle)) if row_handle is not None else False

        # Open Slide-Over Drawer for target row
        inspect_btns = target_row.get_by_role(
            "button",
            name=re.compile(r"view|inspect|detail|open|g[öo]r[üu]nt[üu]le|detay", re.IGNORECASE),
        ).filter(visible=True)
        if inspect_btns.count() > 0:
            inspect_btns.first.click()
        else:
            target_row.click()

        drawer = _first_visible(
            [
                page.locator('[role="dialog"]'),
                page.locator(
                    '[data-drawer]:not(button):not(a), [data-sheet]:not(button):not(a), '
                    '[data-testid*="drawer"]:not(button):not(a):not([role="button"])'
                ),
            ],
            timeout_ms=8_000,
        )
        drawer_opened = drawer.is_visible()
        if not drawer_opened:
            raise AssertionError("Expected license Slide-Over Drawer to open on target row click")

        drawer_handle = drawer.element_handle(timeout=5_000)
        if drawer_handle is None:
            raise AssertionError("Unable to obtain ElementHandle for opened Slide-Over Drawer")

        drawer_full_text = (drawer.inner_text() or "").lower()
        drawer_matches_target = (
            license_id.lower() in drawer_full_text
            or key_last4.lower() in drawer_full_text
            or product_name.lower() in drawer_full_text
        )
        if not drawer_matches_target:
            raise AssertionError(
                f"Slide-Over Drawer content does not correspond to target license "
                f"(id={license_id!r}, last4={key_last4!r}, product={product_name!r})"
            )

        # Confirm pre-revoke status pill/badge is NOT already revoked (ignores metadata labels & danger-zone prose)
        pre_status_badges = list(page.evaluate(_EXTRACT_STATUS_BADGE_TEXTS_JS, drawer_handle) or [])
        if not pre_status_badges and row_handle is not None:
            pre_status_badges = list(page.evaluate(_EXTRACT_STATUS_BADGE_TEXTS_JS, row_handle) or [])
        if any(_REVOKED_STATUS_RE.search(badge) for badge in pre_status_badges):
            raise AssertionError(
                f"Target license {license_id} appears already revoked before UI revoke action: badges={pre_status_badges!r}"
            )

        # Verify WCAG-AA status pill (visible SVG icon + visible status text) on drawer OR target row
        drawer_pill_ok = bool(page.evaluate(_WCAG_PILL_JS, drawer_handle))
        pill_ok = drawer_pill_ok or row_pill_ok
        if not pill_ok:
            raise AssertionError(
                "Expected WCAG-AA status pill rendering BOTH a visible <svg> icon and visible status text label on drawer or target row"
            )

        # 3. Trigger Revoke inside expect_response matching exact license_id URL & HTTP 200
        revoke_btn = _first_visible(
            [
                drawer.get_by_role("button", name=re.compile(r"revoke|[iİıI]ptal\s+et", re.IGNORECASE)),
                drawer.get_by_role("button", name=re.compile(r"revoke|[iİıI]ptal\s+et|[iİıI]ptal", re.IGNORECASE)),
            ],
            timeout_ms=8_000,
        )
        revoke_url_re = re.compile(rf"/api/v1/admin/licenses/{re.escape(license_id)}/revoke\b")
        revoke_seen = [False]

        def _on_revoke_resp(resp: Any) -> None:
            if resp.request.method == "POST" and revoke_url_re.search(resp.url):
                revoke_seen[0] = True

        page.on("response", _on_revoke_resp)
        try:
            with page.expect_response(
                lambda r: r.request.method == "POST" and bool(revoke_url_re.search(r.url)),
                timeout=15_000,
            ) as revoke_resp_info:
                revoke_btn.click()

                confirm_btn_re = re.compile(
                    r"confirm|yes,?\s*revoke|revoke|onayla|evet|[iİıI]ptal\s+et",
                    re.IGNORECASE,
                )
                confirm_deadline = time.monotonic() + 2.5
                while time.monotonic() < confirm_deadline and not revoke_seen[0]:
                    alert_dlg = page.locator('[role="alertdialog"]').filter(visible=True)
                    if alert_dlg.count() > 0:
                        dlg = alert_dlg.first
                        reason_inp = dlg.locator("input, textarea").filter(visible=True)
                        if reason_inp.count() > 0:
                            reason_inp.first.fill("E2E UI revocation test")
                        confirm_btn = _first_visible(
                            [
                                dlg.get_by_role("button", name=confirm_btn_re),
                                dlg.locator('button[type="submit"]'),
                            ],
                            timeout_ms=3_000,
                        )
                        confirm_btn.click()
                        break

                    visible_dialogs = page.locator('[role="dialog"]').filter(visible=True)
                    if visible_dialogs.count() >= 2:
                        top_dlg = visible_dialogs.nth(visible_dialogs.count() - 1)
                        reason_inp = top_dlg.locator("input, textarea").filter(visible=True)
                        if reason_inp.count() > 0:
                            reason_inp.first.fill("E2E UI revocation test")
                        confirm_btn = _first_visible(
                            [
                                top_dlg.get_by_role("button", name=confirm_btn_re),
                                top_dlg.locator('button[type="submit"]'),
                            ],
                            timeout_ms=3_000,
                        )
                        confirm_btn.click()
                        break

                    explicit_confirm = page.get_by_role(
                        "button",
                        name=re.compile(r"confirm|yes,?\s*revoke|onayla|evet", re.IGNORECASE),
                    ).filter(visible=True)
                    if explicit_confirm.count() > 0:
                        explicit_confirm.first.click()
                        break

                    page.wait_for_timeout(100)
        finally:
            page.remove_listener("response", _on_revoke_resp)

        revoke_resp = revoke_resp_info.value
        if revoke_resp.status != 200:
            raise AssertionError(
                f"Expected HTTP 200 from POST /api/v1/admin/licenses/{license_id}/revoke, got {revoke_resp.status}"
            )

        # 4. Unified post-revoke polling loop across open drawer -> closed/animated drawer -> target table row
        revoked_confirmed = False
        last_drawer_badges: list[str] = []
        last_row_badges: list[str] = []
        last_source = ""
        search_reapplied = False
        poll_start = time.monotonic()
        poll_deadline = poll_start + 10.0

        while time.monotonic() < poll_deadline:
            probe = page.evaluate(
                _PROBE_POST_REVOKE_STATUS_JS,
                [license_id, key_prefix, key_last4, product_name],
            )
            source = str(probe.get("source", ""))
            badges = [str(b) for b in (probe.get("badges") or [])]
            last_source = source
            if source == "drawer":
                last_drawer_badges = badges
            else:
                last_row_badges = badges

            if any(_REVOKED_STATUS_RE.search(badge) for badge in badges):
                revoked_confirmed = True
                break

            if (
                source == "row"
                and not probe.get("rowFound")
                and int(probe.get("rowCount", 0)) > 0
                and not search_reapplied
                and (time.monotonic() - poll_start) >= 1.0
            ):
                main_scope = page.locator("main").first
                search_inputs = main_scope.locator(
                    'input[type="search"], input[placeholder*="search" i], input[placeholder*="ara" i], '
                    'input[placeholder*="filter" i], input[placeholder*="key" i], input[aria-label*="search" i]'
                ).filter(visible=True)
                if search_inputs.count() > 0:
                    filter_term = key_last4 or key_prefix or license_id
                    if filter_term:
                        search_inputs.first.fill(filter_term)
                search_reapplied = True

            page.wait_for_timeout(150)

        if not revoked_confirmed:
            raise AssertionError(
                f"Expected target license {license_id} status badge to transition to revoked/iptal in drawer or target row "
                f"within 10s (last_source={last_source!r}, last_drawer_badges={last_drawer_badges!r}, "
                f"last_row_badges={last_row_badges!r})"
            )

        ctx.assert_no_storage_tokens(page, extra_secrets=[admin["password"]])
        ctx.assert_clean_audit()
        ctx.emit_json(
            {
                "case": "T1-F19-04",
                "generatedAndCopyVisible": generated_and_copy,
                "generatedKeyMatched": True,
                "targetLicenseId": license_id,
                "revokedLicenseId": license_id,
                "drawerOpened": drawer_opened,
                "statusPillHasIconAndText": pill_ok,
                "revokeHttpStatus": revoke_resp.status,
                "revokedInUi": True,
            }
        )


def case_t1_f19_05(env: dict[str, Any], product_slug: str, license_key: str) -> None:
    """Live API & In-Browser Web Crypto Ed25519 Signature Playground reports VALID."""
    if not product_slug or not license_key:
        raise AssertionError(
            "T1-F19-05 requires --product-slug and --license-key to test live Playground verification"
        )

    base_url = env["baseUrl"]
    admin = env["admin"]

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}, headless=True) as ctx:
        page = ctx.page
        assert page is not None

        ctx.login_admin(page, base_url, admin["username"], admin["password"])
        _navigate_sidebar(page, r"playground|crypto|verify|test\s+api|oyun\s+alan[ıi]", "/playground")

        main_scope = page.locator("main").first
        main_scope.wait_for(state="visible", timeout=10_000)

        # Fill product_slug (supporting visible <input> first; else native <select> or Radix [role="combobox"])
        product_input_candidates = [
            main_scope.locator('input[name="product"], input[name="productSlug"]'),
            main_scope.get_by_label(re.compile(r"product|[üu]r[üu]n", re.IGNORECASE)),
            main_scope.get_by_placeholder(re.compile(r"product|slug", re.IGNORECASE)),
        ]
        product_input = None
        for cand in product_input_candidates:
            vis = cand.filter(visible=True)
            if vis.count() > 0:
                tag_name = str(vis.first.evaluate("el => el.tagName.toLowerCase()"))
                if tag_name in ("input", "textarea"):
                    product_input = vis.first
                    break

        if product_input is not None:
            product_input.fill(product_slug)
        elif len(_find_visible_native_selects(main_scope)) > 0 or main_scope.locator('[role="combobox"]').filter(visible=True).count() > 0:
            _select_dialog_dropdown(page, main_scope, 0, product_slug)
        else:
            fallback_prod_input = _first_visible(product_input_candidates, timeout_ms=10_000)
            fallback_prod_input.fill(product_slug)

        key_input = _first_visible(
            [
                main_scope.locator('input[name="licenseKey"], input[name="key"]'),
                main_scope.get_by_label(re.compile(r"license\s*key|lisans\s*anahtar", re.IGNORECASE)),
                main_scope.get_by_placeholder(re.compile(r"XXXX|license|key", re.IGNORECASE)),
            ],
            timeout_ms=10_000,
        )
        key_input.fill(license_key)

        run_btn = _first_visible(
            [
                main_scope.locator('form button[type="submit"], button[type="submit"]'),
                main_scope.get_by_role(
                    "button",
                    name=re.compile(
                        r"run|send|execute|test\s+request|verify\s+signature|[çcÇC]al[ıiİI][şsŞS]t[ıiİI]r|g[öoÖO]nder|do[ğgĞG]rula",
                        re.IGNORECASE,
                    ),
                ),
                main_scope.get_by_role(
                    "button",
                    name=re.compile(r"validate|verify", re.IGNORECASE),
                ),
            ],
            timeout_ms=8_000,
        )
        with page.expect_response(
            lambda r: (
                ("/api/v1/client/validate" in r.url or "/api/v1/licenses/validate" in r.url)
                and r.request.method == "POST"
            ),
            timeout=15_000,
        ) as val_resp_info:
            run_btn.click()
        val_resp = val_resp_info.value
        if val_resp.status != 200:
            raise AssertionError(
                f"Expected HTTP 200 from Playground live validate request, got {val_resp.status} ({val_resp.url})"
            )

        # Wait for real signature artifacts + scoped Web Crypto badge (excluding <pre> and "Simulate Tampered" controls)
        page.wait_for_function(
            f"""() => {{
                const res = ({_PLAYGROUND_VERIFY_JS})();
                return Boolean(res.failureBadge || (res.hasArtifacts && res.positiveBadge));
            }}""",
            timeout=15_000,
        )
        verify_res = page.evaluate(_PLAYGROUND_VERIFY_JS)
        if verify_res.get("failureBadge"):
            raise AssertionError(
                f"Playground reported verification failure badge on authentic response: {verify_res['failureBadge']!r}"
            )
        if not verify_res.get("hasArtifacts"):
            raise AssertionError(
                "Playground response viewer did not render signature artifacts (x-license-signature / sha-256= / keyid=)"
            )
        if not verify_res.get("positiveBadge"):
            raise AssertionError("Playground did not render a positive Web Crypto Ed25519 verification badge")

        ctx.assert_no_storage_tokens(page, extra_secrets=[admin["password"]])
        ctx.assert_clean_audit()
        ctx.emit_json(
            {
                "case": "T1-F19-05",
                "validateHttpStatus": val_resp.status,
                "signatureArtifactsObserved": True,
                "signatureValidBadge": True,
                "badgeText": verify_res["positiveBadge"],
            }
        )


def _click_dropdown_menuitem_if_open(page: Page, pattern: str) -> bool:
    """If clicking a toggle opened a Radix/Menu dropdown, click the matching [role='menuitem']."""
    page.wait_for_timeout(120)
    menuitems = page.locator('[role="menuitem"]').filter(visible=True)
    if menuitems.count() == 0:
        return False
    matched = menuitems.filter(has_text=re.compile(pattern, re.IGNORECASE))
    if matched.count() > 0:
        matched.first.click()
        return True
    menuitems.first.click()
    return True


def case_t1_f19_06(env: dict[str, Any]) -> None:
    """Dark/Light (canvas sRGB) + TR/EN toggles and zero horizontal overflow across 4 viewports."""
    base_url = env["baseUrl"]
    admin = env["admin"]

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}, headless=True) as ctx:
        page = ctx.page
        assert page is not None

        ctx.login_admin(page, base_url, admin["username"], admin["password"])

        # 1. Theme toggle (Dark <-> Light) verified via canvas 1x1 sRGB compositor
        theme_before = _sample_page_bg_srgb(page)
        started_dark = float(theme_before["luminance"]) < 128.0
        theme_btn = _first_visible(
            [
                page.get_by_role("button", name=re.compile(r"theme|dark|light|mode|tema|karanl[ıi]k|ayd[ıi]nl[ıi]k", re.IGNORECASE)),
                page.locator('[data-theme-toggle], [data-testid="theme-toggle"], button[aria-label*="theme" i]'),
            ],
            timeout_ms=10_000,
        )
        theme_btn.click()
        _click_dropdown_menuitem_if_open(
            page,
            r"light|ayd[ıi]nl[ıi]k" if started_dark else r"dark|karanl[ıi]k",
        )

        page.wait_for_function(
            f"""(before) => {{
                const cur = ({_CANVAS_BG_COMPOSITE_JS})();
                const lumDelta = Math.abs(cur.luminance - before.luminance);
                const rgbChanged = cur.r !== before.r || cur.g !== before.g || cur.b !== before.b;
                const rootChanged = cur.cls !== before.cls || cur.attr !== before.attr;
                return lumDelta >= 40.0 || (rootChanged && rgbChanged && cur.luminance !== before.luminance);
            }}""",
            arg=theme_before,
            timeout=4_000,
        )
        theme_after = _sample_page_bg_srgb(page)
        lum_delta = abs(float(theme_after["luminance"]) - float(theme_before["luminance"]))
        root_changed = (theme_after["cls"] != theme_before["cls"]) or (theme_after["attr"] != theme_before["attr"])
        rgb_changed = (theme_after["r"], theme_after["g"], theme_after["b"]) != (
            theme_before["r"],
            theme_before["g"],
            theme_before["b"],
        )
        theme_toggled = (lum_delta >= 40.0) or (
            root_changed and rgb_changed and float(theme_after["luminance"]) != float(theme_before["luminance"])
        )
        if not theme_toggled:
            raise AssertionError(
                f"Theme toggle did not produce a real visual Dark/Light transition: before={theme_before!r}, after={theme_after!r}"
            )

        # Toggle back to original Dark Obsidian state
        theme_btn.click()
        _click_dropdown_menuitem_if_open(
            page,
            r"dark|karanl[ıiİI]k" if started_dark else r"light|ayd[ıiİI]nl[ıiİI]k",
        )
        page.wait_for_function(
            f"""([before, after]) => {{
                const cur = ({_CANVAS_BG_COMPOSITE_JS})();
                if (cur.luminance === after.luminance) return false;
                if (before.luminance < 60.0) {{
                    return Math.abs(cur.luminance - before.luminance) <= 15.0 || cur.luminance < 60.0;
                }}
                return Math.abs(cur.luminance - before.luminance) <= 15.0;
            }}""",
            arg=[theme_before, theme_after],
            timeout=4_000,
        )
        theme_restored = _sample_page_bg_srgb(page)

        # 2. Locale toggle (EN <-> TR) verified strictly via static shell/navigation copy (excluding live SSE & locale buttons)
        shell_before = str(page.evaluate(_EXTRACT_STATIC_SHELL_TEXT_JS))
        tr_hits_before = len(_TR_SHELL_RE.findall(shell_before))
        en_hits_before = len(_EN_SHELL_RE.findall(shell_before))
        if tr_hits_before == 0 and en_hits_before == 0:
            raise AssertionError(
                f"Expected recognizable EN or TR shell/navigation copy before locale toggle, got: {shell_before[:300]!r}"
            )
        started_turkish = tr_hits_before > en_hits_before

        locale_btn = _first_visible(
            [
                page.get_by_role(
                    "button",
                    name=re.compile(
                        r"^(EN|TR)$|tr\s*[/]\s*en|en\s*[/]\s*tr|language|locale|dil|t[üuÜU]rk[çcÇC]e|english",
                        re.IGNORECASE,
                    ),
                ),
                page.locator(
                    '[data-locale-toggle], [data-testid="locale-toggle"], [data-testid="language-toggle"], '
                    'button[aria-label*="lang" i], button[aria-label*="locale" i]'
                ),
            ],
            timeout_ms=10_000,
        )
        locale_btn.click()
        _click_dropdown_menuitem_if_open(
            page,
            r"english|\bEN\b" if started_turkish else r"t[üuÜU]rk[çcÇC]e|\bTR\b",
        )
        target_lang = "en" if started_turkish else "tr"
        page.wait_for_function(
            f"""([before, targetLang]) => {{
                const cur = ({_EXTRACT_STATIC_SHELL_TEXT_JS})();
                if (!cur || cur === before) return false;
                const enRe = /\\b(overview|licenses|products|policies|settings|security|sessions)\\b/i;
                const trRe = /(?:^|[^\\p{{L}}\\p{{N}}_])(l[ıiİI]sanslar|ayarlar|genel\\s+bak[ıiİI][şsŞS]|[üuÜU]r[üuÜU]nler|g[üuÜU]venl[ıiİI]k|oturumlar|pol[ıiİI]t[ıiİI]kalar)(?:$|[^\\p{{L}}\\p{{N}}_])/iu;
                return targetLang === 'tr' ? trRe.test(cur) : enRe.test(cur);
            }}""",
            arg=[shell_before, target_lang],
            timeout=4_000,
        )
        shell_after = str(page.evaluate(_EXTRACT_STATIC_SHELL_TEXT_JS))
        expected_after_re = _EN_SHELL_RE if started_turkish else _TR_SHELL_RE
        if shell_after == shell_before or not expected_after_re.search(shell_after):
            raise AssertionError(
                f"Locale TR/EN toggle did not translate static shell copy to {target_lang.upper()}: "
                f"before={shell_before[:200]!r}, after={shell_after[:200]!r}"
            )

        # Toggle back cleanly and confirm original language copy restores
        locale_btn.click()
        _click_dropdown_menuitem_if_open(
            page,
            r"t[üuÜU]rk[çcÇC]e|\bTR\b" if started_turkish else r"english|\bEN\b",
        )
        restore_lang = "tr" if started_turkish else "en"
        page.wait_for_function(
            f"""([after, restoreLang]) => {{
                const cur = ({_EXTRACT_STATIC_SHELL_TEXT_JS})();
                if (!cur || cur === after) return false;
                const enRe = /\\b(overview|licenses|products|policies|settings|security|sessions)\\b/i;
                const trRe = /(?:^|[^\\p{{L}}\\p{{N}}_])(l[ıiİI]sanslar|ayarlar|genel\\s+bak[ıiİI][şsŞS]|[üuÜU]r[üuÜU]nler|g[üuÜU]venl[ıiİI]k|oturumlar|pol[ıiİI]t[ıiİI]kalar)(?:$|[^\\p{{L}}\\p{{N}}_])/iu;
                return restoreLang === 'tr' ? trRe.test(cur) : enRe.test(cur);
            }}""",
            arg=[shell_after, restore_lang],
            timeout=4_000,
        )
        shell_restored = str(page.evaluate(_EXTRACT_STATIC_SHELL_TEXT_JS))
        expected_restore_re = _TR_SHELL_RE if started_turkish else _EN_SHELL_RE
        if shell_restored == shell_after or not expected_restore_re.search(shell_restored):
            raise AssertionError(
                f"Locale toggle back did not restore {restore_lang.upper()} static shell copy: "
                f"after={shell_after[:200]!r}, restored={shell_restored[:200]!r}"
            )

        # 3. Responsive overflow verification across all 4 required viewports
        viewports = [(1440, 900), (1280, 720), (768, 1024), (390, 844)]
        checked: list[str] = []
        for width, height in viewports:
            ctx.assert_no_horizontal_overflow(page, width, height)
            checked.append(f"{width}x{height}")

        ctx.assert_no_storage_tokens(page, extra_secrets=[admin["password"]])
        ctx.assert_clean_audit()
        ctx.emit_json(
            {
                "case": "T1-F19-06",
                "themeToggled": theme_toggled,
                "luminanceBefore": theme_before["luminance"],
                "luminanceAfter": theme_after["luminance"],
                "luminanceRestored": theme_restored["luminance"],
                "localeToggled": True,
                "checkedViewports": checked,
            }
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Tier 1 Playwright UI E2E runner for F19.")
    parser.add_argument(
        "--case",
        required=True,
        choices=["T1-F19-01", "T1-F19-02", "T1-F19-03", "T1-F19-04", "T1-F19-05", "T1-F19-06"],
    )
    parser.add_argument("--product-slug", default="")
    parser.add_argument("--product-name", default="")
    parser.add_argument("--policy-name", default="")
    parser.add_argument("--license-key", default="")
    parser.add_argument("--license-id", default="")
    parser.add_argument("--key-prefix", default="")
    parser.add_argument("--key-last4", default="")
    args = parser.parse_args()

    env = load_e2e_env()
    if args.case == "T1-F19-01":
        case_t1_f19_01(env)
    elif args.case == "T1-F19-02":
        case_t1_f19_02(env)
    elif args.case == "T1-F19-03":
        case_t1_f19_03(env, args.product_slug, args.license_key)
    elif args.case == "T1-F19-04":
        case_t1_f19_04(
            env,
            args.product_name,
            args.policy_name,
            args.license_id,
            args.key_prefix,
            args.key_last4,
        )
    elif args.case == "T1-F19-05":
        case_t1_f19_05(env, args.product_slug, args.license_key)
    elif args.case == "T1-F19-06":
        case_t1_f19_06(env)


if __name__ == "__main__":
    main()
