#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import re
import secrets
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any, Callable

_LIB_DIR = str(Path(__file__).resolve().parent.parent / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from playwright_helper import (  # noqa: E402
    BrowserAuditContext,
    emit_json_result,
    load_e2e_env,
)

CROCKFORD_KEY_RE = re.compile(r"\b[A-Z0-9]{2,6}(?:-[A-Z0-9]{4,5})+(?:-[A-Z0-9]{2,5})?\b")
REVOKED_EXACT_RE = re.compile(r"^(revoked|[iİ]ptal)$", re.I)
REVOKED_WORD_RE = re.compile(r"\brevoked\b|\b[iİ]ptal\b", re.I)
AUDIT_POSITIVE_RE = re.compile(
    r"(?<!\bnot\s)(?<!\bnot\sa\s)(?<!\bnot\san\s)(?<!\bno\s)"
    r"(?<!\bnot\sbe\s)(?<!\bnot\sbe\sa\s)(?<!\bnot\sbe\san\s)(?<!\bnot\sbeen\s)(?<!\bnot\syet\s)(?<!\bnot\syet\sbe\s)(?<!\bnot\syet\sbeen\s)"
    r"(?<!\bcannot\sbe\s)(?<!\bcannot\sbe\sa\s)(?<!\bcannot\sbe\san\s)(?<!\bcannot\syet\sbe\s)"
    r"(?<!\bcan['’]t\sbe\s)(?<!\bcan['’]t\syet\sbe\s)"
    r"(?<!\bcouldn['’]t\sbe\s)(?<!\bcouldn['’]t\syet\sbe\s)"
    r"(?<!\bwon['’]t\sbe\s)(?<!\bwouldn['’]t\sbe\s)(?<!\bshouldn['’]t\sbe\s)"
    r"(?<!\bnever\s)(?<!\bnever\sa\s)(?<!\bnever\san\s)(?<!\bnever\sbe\s)(?<!\bnever\sbeen\s)"
    r"(?<!\bno\slonger\s)(?<!\bno\slonger\sa\s)(?<!\bno\slonger\san\s)(?<!\bno\slonger\sbe\s)"
    r"(?<!\bisn['’]t\s)(?<!\bisn['’]t\sa\s)(?<!\bisn['’]t\san\s)(?<!\bisn['’]t\syet\s)(?<!\bwasn['’]t\s)(?<!\bwasn['’]t\sa\s)(?<!\bwasn['’]t\san\s)(?<!\bwasn['’]t\syet\s)"
    r"(?<!\baren['’]t\s)(?<!\bweren['’]t\s)"
    r"(?<!\bhasn['’]t\s)(?<!\bhasn['’]t\sbeen\s)(?<!\bhasn['’]t\syet\sbeen\s)"
    r"(?<!\bhaven['’]t\sbeen\s)(?<!\bhaven['’]t\syet\sbeen\s)(?<!\bhadn['’]t\s)(?<!\bhadn['’]t\sbeen\s)"
    r"(?<!\bunable\sto\sbe\s)(?<!\bneither\s)(?<!\bnor\s)"
    r"\b(?:verified|intact|valid)\b|"
    r"(?<!\w)(?:do[ğg]ruland[ıiİ]|sa[ğg]lam|ge[çc]erl[iİ])(?!\w)(?!\s+de[ğg][iİ]l(?:d[iİ]r)?(?!\w))",
    re.I,
)
AUDIT_NEGATIVE_RE = re.compile(
    r"\bbroken\b|\binvalid\b|\btampered\b|\bcorrupt(?:ed)?\b|\bmismatch(?:es)?\b|"
    r"\bfail(?:ed|ures?)?\b|\bunverified\b|"
    r"\b(?:(?:not|never|isn['’]t|wasn['’]t|aren['’]t|weren['’]t|hasn['’]t|haven['’]t|hadn['’]t)\s+(?:(?:yet|be|been)\s+){0,2}|"
    r"(?:cannot|(?:ca|could|wo|would|should)n['’]t)\s+(?:yet\s+)?be\s+|"
    r"no\s+(?:longer\s+(?:be\s+)?)?|unable\s+to\s+be\s+|(?:neither|nor)\s+)"
    r"(?:(?:a|an)\s+)?(?:valid(?:ated)?|verified|intact)\b|"
    r"\b(?:unable\s+to|(?:cannot|can\s+not|could\s+not|did\s+not|does\s+not|(?:ca|could|wo|would|should|did|does)n['’]t))\s+(?:verify|validate)\b|"
    r"(?<!\w)bozuk(?!\w)|"
    r"(?<!\w)(?:ge[çc]ers[iİ]z|hatal[ıiİ]|ba[şs]ar[ıiİ]s[ıiİ]z|do[ğg]rulan(?:a)?mad[ıiİ]|do[ğg]rulanmam[ıiİ][şs])(?!\w)|"
    r"(?<!\w)(?:ge[çc]erl[iİ]|sa[ğg]lam)\s+de[ğg][iİ]l(?:d[iİ]r)?(?!\w)",
    re.I,
)
AUDIT_ZERO_FAIL_RE = re.compile(
    r"\b(?:0|zero|no)\s+"
    r"(?:broken|invalid|tampered|corrupt(?:ed)?|mismatch(?:es)?|fail(?:ed|ures?)?|unverified|"
    r"bozuk|ge[çc]ers[iİ]z|hatal[ıiİ]|ba[şs]ar[ıiİ]s[ıiİ]z|do[ğg]rulanmam[ıiİ][şs])(?!\w)",
    re.I,
)
AUDIT_IN_PROGRESS_RE = re.compile(
    r"\b(?:verifying|validating|checking|loading|pending|in\s+progress)\b|"
    r"(?<!\w)(?:do[ğg]rulan[ıiİ]yor|kontrol\s+ed[iİ]l[iİ]yor)(?!\w)",
    re.I,
)


def _has_audit_negative(text: str) -> bool:
    cleaned = AUDIT_ZERO_FAIL_RE.sub("", text)
    return bool(AUDIT_NEGATIVE_RE.search(cleaned))


SIG_VALID_RE = re.compile(
    r"^(?:valid\s*[✓✔]?|[✓✔]\s*valid|verified\s*[✓✔]?|[✓✔]\s*verified|"
    r"(?:[✓✔]\s*)?(?:valid|verified)\s+(?:ed25519\s+)?signature\s*[✓✔]?|"
    r"(?:[✓✔]\s*)?signature\s*(?:valid|verified)\s*[✓✔]?|(?:[✓✔]\s*)?ed25519\s*(?:valid|verified)\s*[✓✔]?|"
    r"(?:[✓✔]\s*)?[iİ]mza\s*(?:ge[çc]erl[iİ]|do[ğg]ruland[ıiİ])\s*[✓✔]?|"
    r"(?:[✓✔]\s*)?ge[çc]erl[iİ](?:\s+[iİ]mza)?\s*[✓✔]?)$|"
    r"(?:\bsignature(?:\s*:\s*|\s+(?:is\s+)?)\b(?:valid|verified)\b|"
    r"\bed25519(?:(?!\b(?:not|no|never|cannot|unable|(?:ca|could|is|was|are|were|has|have|had|wo|would|should)n['’]t|failed?|invalid|tampered|unverified)\b)[^.\n]){0,30}\b(?:valid|verified)\b|"
    r"\bweb\s*crypto(?:(?!\b(?:not|no|never|cannot|unable|(?:ca|could|is|was|are|were|has|have|had|wo|would|should)n['’]t|failed?|invalid|tampered|unverified)\b)[^.\n]){0,30}\b(?:valid|verified)\b|"
    r"(?<!\bnot\s)(?<!\bnot\sa\s)(?<!\bnot\san\s)(?<!\bno\s)(?<!\bisn['’]t\s)(?<!\bwasn['’]t\s)\b(?:valid|verified)\s+(?:ed25519\s+)?signature\s*[✓✔]|"
    r"(?<!\bnot\s)[✓✔]\s*(?:valid|verified)\s+(?:ed25519\s+)?signature\b|"
    r"(?<!\bnot\s)(?<!\bisn['’]t\s)(?<!\bwasn['’]t\s)\bvalid\s*[✓✔]|(?<!\bnot\s)[✓✔]\s*valid\b|"
    r"(?<!\w)[iİ]mza\s+(?:ge[çc]erl[iİ]|do[ğg]ruland[ıiİ])(?!\w)(?!\s+de[ğg][iİ]l(?:d[iİ]r)?(?!\w)))",
    re.I,
)
SIG_TAMPERED_RE = re.compile(
    r"^(?:tampered\s*[✗✘✕×]?|[✗✘✕×]\s*tampered|signature\s*(?:invalid|tampered|failed)\s*[✗✘✕×]?|"
    r"(?:[✗✘✕×]\s*)?(?:invalid|tampered)\s+(?:ed25519\s+)?signature\s*[✗✘✕×]?|"
    r"invalid\s*signature\s*[✗✘✕×]?|verification\s*failed\s*[✗✘✕×]?|ed25519\s*(?:invalid|tampered|failed)\s*[✗✘✕×]?|"
    r"(?:[✗✘✕×]\s*)?bozuldu\s*[✗✘✕×]?|(?:[✗✘✕×]\s*)?ge[çc]ers[iİ]z\s*[iİ]mza\s*[✗✘✕×]?)$|"
    r"(?:\btampered\s*[✗✘✕×]|[✗✘✕×]\s*tampered\b|"
    r"\bsignature(?:\s*:\s*|\s+(?:(?:is|was|are|were|has|have|had|could|can|will|would|should)\s+)?)\b"
    r"(?:(?:not|never|(?:is|was|are|were|has|have|had)n['’]t)\s+(?:(?:yet|be|been|a|an)\s+){0,2}(?:valid|verified)|"
    r"(?:cannot|(?:ca|could|wo|would|should)n['’]t)\s+(?:yet\s+)?be\s+(?:valid|verified)|"
    r"(?:unable\s+to|(?:cannot|can\s+not|could\s+not|(?:ca|could)n['’]t))\s+(?:verify|validate)|"
    r"invalid|tampered|mismatch|verification\s+failed)\b|"
    r"\binvalid\s+(?:ed25519\s+)?signature\b|\btampered\s+(?:ed25519\s+)?signature\s*[✗✘✕×]|[✗✘✕×]\s*tampered\s+(?:ed25519\s+)?signature\b|"
    r"\bverification\s+failed\b|"
    r"\bed25519[^.\n]{0,30}\b"
    r"(?:(?:not|never|(?:is|was|are|were|has|have|had)n['’]t)\s+(?:(?:yet|be|been|a|an)\s+){0,2}(?:valid|verified)|"
    r"(?:cannot|(?:ca|could|wo|would|should)n['’]t)\s+(?:yet\s+)?be\s+(?:valid|verified)|"
    r"(?:unable\s+to|(?:cannot|can\s+not|could\s+not|(?:ca|could)n['’]t))\s+(?:verify|validate)|"
    r"invalid|tampered|failed)\b|"
    r"\bweb\s*crypto[^.\n]{0,30}\b"
    r"(?:(?:not|never|(?:is|was|are|were|has|have|had)n['’]t)\s+(?:(?:yet|be|been|a|an)\s+){0,2}(?:valid|verified)|"
    r"(?:cannot|(?:ca|could|wo|would|should)n['’]t)\s+(?:yet\s+)?be\s+(?:valid|verified)|"
    r"(?:unable\s+to|(?:cannot|can\s+not|could\s+not|(?:ca|could)n['’]t))\s+(?:verify|validate)|"
    r"invalid|tampered|failed)\b|"
    r"(?<!\w)ge[çc]ers[iİ]z\s+[iİ]mza(?!\w)|"
    r"(?<!\w)[iİ]mza\s+(?:ge[çc]ers[iİ]z|ge[çc]erl[iİ]\s+de[ğg][iİ]l(?:d[iİ]r)?|bozuldu|do[ğg]rulanamad[ıiİ])(?!\w))",
    re.I,
)

KPI_COUNT_JS = r"""() => {
    const main = document.querySelector('main, [role="main"]');
    if (!main) return 0;
    const els = main.querySelectorAll('[data-kpi], [data-testid*="kpi"], .tabular-nums');
    let count = 0;
    for (const el of els) {
        const r = el.getBoundingClientRect();
        const s = window.getComputedStyle(el);
        if (r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && /\d/.test(el.innerText || '')) {
            count++;
        }
    }
    return count;
}"""

LIVE_FEED_SNAPSHOT_JS = r"""() => {
    const main = document.querySelector('main, [role="main"]') || document.body;
    const isVisible = (el) => {
        const s = window.getComputedStyle(el);
        if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
    };
    const isEventItemEl = (node) => {
        const tid = (node.getAttribute('data-testid') || '').toLowerCase();
        if (!tid) return false;
        if (/(?:kpi|count|total|stat|metric|header|title|badge|status|card|panel|wrapper|container)/.test(tid)) return false;
        if (node.matches('[data-kpi], .tabular-nums, h1, h2, h3, h4, section, article, ul, ol, table')) return false;
        return true;
    };
    const countItems = (el) => {
        const directSelector = 'li, tbody tr, [role="listitem"], [data-testid*="feed-item"], [data-testid*="event-item"], [data-testid*="event-row"]';
        let n = el.querySelectorAll(directSelector).length;
        for (const node of el.querySelectorAll('[data-testid*="event"]')) {
            if (!node.matches(directSelector) && isEventItemEl(node)) {
                n++;
            }
        }
        return n;
    };
    const isListRoot = (el) => el.matches('ul, ol, table, [role="list"]');
    const hasListStructure = (el) => {
        if (isListRoot(el)) return true;
        if (el.querySelector('ul, ol, table, [role="list"], [data-testid*="feed-item"], [data-testid*="event-item"], [data-testid*="event-row"]')) {
            return true;
        }
        for (const node of el.querySelectorAll('[data-testid*="event"]')) {
            if (isEventItemEl(node)) return true;
        }
        return false;
    };
    const isExplicitKpiCard = (el) => {
        if (hasListStructure(el) || countItems(el) > 0) return false;
        return el.matches('[data-kpi], [data-testid*="kpi"]')
            || Boolean(el.querySelector('[data-kpi], [data-testid*="kpi"]'));
    };
    const isTabularKpiCard = (el) => {
        if (hasListStructure(el) || countItems(el) > 0) return false;
        return Boolean(el.querySelector('.tabular-nums'));
    };
    const isChartToggleCard = (el) => {
        for (const btn of el.querySelectorAll('button, [role="tab"]')) {
            const bt = (btn.innerText || btn.getAttribute('aria-label') || '').trim().replace(/\u0130/g, 'I');
            if (/view\s+as\s+(?:chart|table)|chart\s+view|table\s+view/i.test(bt)) return true;
        }
        return false;
    };
    const isCardSubpart = (el) => {
        const cls = typeof el.className === 'string' ? el.className : '';
        return /\bcard-(?:header|title|description|footer)\b/i.test(cls)
            || el.matches('[data-slot="card-header"], [data-slot="card-title"], [data-slot="card-description"], [data-slot="card-footer"]');
    };
    const findFeedAncestor = (el) => {
        let cur = el.parentElement;
        let cardCandidate = null;
        while (cur && cur !== main && cur !== document.body && cur !== document.documentElement) {
            if (isVisible(cur) && !cur.matches('header, nav, aside') && !isCardSubpart(cur)) {
                const r = cur.getBoundingClientRect();
                const cls = typeof cur.className === 'string' ? cur.className : '';
                const hasList = hasListStructure(cur);
                const isPill = /\brounded-full\b/.test(cls) && r.height < 64 && !hasList;
                if (!isPill) {
                    const isCard = cur.matches('section, article, [data-slot="card"], [class*="card"]');
                    if ((isCard && (hasList || r.height >= 64)) || hasList || r.height >= 120) {
                        return cur;
                    }
                    if (isCard && !cardCandidate) {
                        cardCandidate = cur;
                    }
                }
            }
            cur = cur.parentElement;
        }
        return cardCandidate;
    };

    const seen = new Map();
    const addCandidate = (el, rank, order) => {
        if (!el || el === main || el === document.body || el === document.documentElement) return;
        const prev = seen.get(el);
        if (!prev || rank < prev.rank) {
            seen.set(el, { el, rank, order });
        }
    };

    let orderSeq = 0;
    const directSelectors = [
        { sel: '[data-testid*="sse"]', isAriaLive: false, isStrictFeed: true },
        { sel: '[data-testid*="live-feed"]', isAriaLive: false, isStrictFeed: true },
        { sel: '[data-testid*="activity-feed"]', isAriaLive: false, isStrictFeed: true },
        { sel: '[data-testid*="realtime"]', isAriaLive: false, isStrictFeed: true },
        { sel: '[data-testid*="activity"]', isAriaLive: false, isStrictFeed: false },
        { sel: '[data-testid*="live"]', isAriaLive: false, isStrictFeed: false },
        { sel: '[aria-live="polite"]', isAriaLive: true, isStrictFeed: false },
        { sel: '[aria-live="assertive"]', isAriaLive: true, isStrictFeed: false },
    ];
    const tinyFallbacks = [];
    for (const { sel, isAriaLive, isStrictFeed } of directSelectors) {
        for (const el of main.querySelectorAll(sel)) {
            if (!isVisible(el)) continue;
            if (el.matches('button, a, input, select') || el.closest('button')) continue;
            if (el.matches('li, tr, [role="listitem"], [data-testid*="feed-item"], [data-testid*="event-item"], [data-testid*="event-row"]')) {
                continue;
            }
            const r = el.getBoundingClientRect();
            const hasList = hasListStructure(el);
            const items = countItems(el);
            if (!hasList && items === 0 && r.height < 64) {
                if (!isAriaLive && !tinyFallbacks.includes(el)) tinyFallbacks.push(el);
                continue;
            }
            if (isExplicitKpiCard(el)) continue;
            if (!isStrictFeed && isChartToggleCard(el)) {
                addCandidate(el, 8.5, orderSeq++);
                continue;
            }
            if (hasList) {
                addCandidate(el, isAriaLive ? 1 : 0, orderSeq++);
            } else if (!isTabularKpiCard(el)) {
                addCandidate(el, isAriaLive ? 6 : 4, orderSeq++);
            } else if (isStrictFeed) {
                addCandidate(el, 9, orderSeq++);
            }
        }
    }

    const headingRe = /live|realtime|real-time|activity|recent\s*(?:events?|validations?|activity)|event\s*stream|canl[ıi]|anl[ıi]k|son\s*(?:olaylar|do[ğg]rulamalar)/i;
    const strongFeedHeadingRe = /live\s*(?:feed|events?|stream|activity|log|validations?)|realtime|real-time|activity|recent\s*(?:events?|validations?|activity)|event\s*stream|canl[ıi]\s*(?:ak[ıi][şs]|olay)|anl[ıi]k|son\s*(?:olaylar|do[ğg]rulamalar)/i;
    const passes = [
        'h1, h2, h3, h4, [role="heading"]',
        'header, p, span',
    ];
    for (let passIdx = 0; passIdx < passes.length; passIdx++) {
        for (const h of main.querySelectorAll(passes[passIdx])) {
            if (!isVisible(h)) continue;
            if (passIdx === 1 && h.closest('button')) continue;
            const t = (h.innerText || '').trim();
            const normT = t.replace(/\u0130/g, 'I');
            if (t.length === 0 || t.length > 60 || !headingRe.test(normT)) continue;
            const card = findFeedAncestor(h);
            if (!card || card === main) continue;
            if (isExplicitKpiCard(card)) continue;
            if (isChartToggleCard(card)) {
                addCandidate(card, 8.5, orderSeq++);
                continue;
            }
            const hasList = hasListStructure(card);
            const strong = strongFeedHeadingRe.test(normT);
            if (hasList) {
                addCandidate(card, passIdx === 0 ? 2 : 3, orderSeq++);
            } else if (!isTabularKpiCard(card)) {
                addCandidate(card, passIdx === 0 ? (strong ? 5 : 5.5) : 7, orderSeq++);
            } else if (strong) {
                addCandidate(card, 9, orderSeq++);
            }
        }
    }

    for (const tf of tinyFallbacks) {
        const promoted = findFeedAncestor(tf);
        if (promoted && promoted !== main) {
            if (!isExplicitKpiCard(promoted) && !isChartToggleCard(promoted)) {
                const hasList = hasListStructure(promoted);
                if (hasList) {
                    addCandidate(promoted, 3, orderSeq++);
                } else if (!isTabularKpiCard(promoted)) {
                    addCandidate(promoted, 8, orderSeq++);
                }
            }
        } else if (!tf.closest('[data-kpi], [data-testid*="kpi"]') && !isExplicitKpiCard(tf) && !isTabularKpiCard(tf)) {
            addCandidate(tf, 11, orderSeq++);
        }
    }

    let best = null;
    for (const entry of seen.values()) {
        if (!best) {
            best = entry;
            continue;
        }
        if (entry.rank < best.rank) {
            best = entry;
        } else if (entry.rank === best.rank) {
            if (best.el.contains(entry.el) && best.el !== entry.el) {
                best = entry;
            } else if (!entry.el.contains(best.el) && entry.order < best.order) {
                best = entry;
            }
        }
    }

    const feed = best ? best.el : null;
    const target = feed || main;
    const text = (target.innerText || '').replace(/\s+/g, ' ').trim();
    const itemCount = countItems(target);
    return {
        foundContainer: Boolean(feed),
        text,
        itemCount,
        mainText: (main.innerText || '').replace(/\s+/g, ' ').trim(),
    };
}"""

LEAF_PILL_JS = r"""(root) => {
    const exactStatusRe = /^(active|inactive|suspended|frozen|revoked|banned|expired|aktif|pasif|ask[ıi]da|iptal|s[üu]resi\s+dolmu[şs]|yasakl[ıi])$/i;
    const normTr = (s) => s.replace(/\u0130/g, 'I');
    const matches = [];
    const nodes = root.querySelectorAll('span, div, p, [data-status-pill], [data-testid*="status"]');
    for (const el of nodes) {
        const style = window.getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity || '1') === 0) continue;
        const rect = el.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) continue;
        if (rect.width > 260 || rect.height > 64) continue;
        if (el.closest('button') || el.querySelector('button')) continue;
        const svg = el.querySelector('svg');
        if (!svg) continue;
        const svgRect = svg.getBoundingClientRect();
        if (svgRect.width <= 0 || svgRect.height <= 0) continue;
        const text = (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim();
        if (!exactStatusRe.test(normTr(text))) continue;
        const hasNestedPill = Array.from(el.querySelectorAll('span, div, p')).some((child) => {
            const cText = (child.innerText || child.textContent || '').replace(/\s+/g, ' ').trim();
            return Boolean(child.querySelector('svg')) && exactStatusRe.test(normTr(cText));
        });
        if (hasNestedPill) continue;
        matches.push({
            tag: el.tagName.toLowerCase(),
            text,
            width: Math.round(rect.width),
            height: Math.round(rect.height),
        });
    }
    return matches;
}"""

SIGNATURE_STATUS_JS = r"""() => {
    const main = document.querySelector('main, [role="main"]') || document.body;
    const validExactRe = /^(?:valid\s*[✓✔]?|[✓✔]\s*valid|verified\s*[✓✔]?|[✓✔]\s*verified|(?:[✓✔]\s*)?(?:valid|verified)\s+(?:ed25519\s+)?signature\s*[✓✔]?|(?:[✓✔]\s*)?signature\s*(?:valid|verified)\s*[✓✔]?|(?:[✓✔]\s*)?ed25519\s*(?:valid|verified)\s*[✓✔]?|(?:[✓✔]\s*)?[iİ]mza\s*(?:ge[çc]erl[iİ]|do[ğg]ruland[ıiİ])\s*[✓✔]?|(?:[✓✔]\s*)?ge[çc]erl[iİ](?:\s+[iİ]mza)?\s*[✓✔]?)$/i;
    const validPhraseRe = /(?:\bsignature(?:\s*:\s*|\s+(?:is\s+)?)\b(?:valid|verified)\b|\bed25519(?:(?!\b(?:not|no|never|cannot|unable|(?:ca|could|is|was|are|were|has|have|had|wo|would|should)n['’]t|failed?|invalid|tampered|unverified)\b)[^.\n]){0,30}\b(?:valid|verified)\b|\bweb\s*crypto(?:(?!\b(?:not|no|never|cannot|unable|(?:ca|could|is|was|are|were|has|have|had|wo|would|should)n['’]t|failed?|invalid|tampered|unverified)\b)[^.\n]){0,30}\b(?:valid|verified)\b|(?<!\bnot\s)(?<!\bnot\sa\s)(?<!\bnot\san\s)(?<!\bno\s)(?<!\bisn['’]t\s)(?<!\bwasn['’]t\s)\b(?:valid|verified)\s+(?:ed25519\s+)?signature\s*[✓✔]|(?<!\bnot\s)[✓✔]\s*(?:valid|verified)\s+(?:ed25519\s+)?signature\b|(?<!\bnot\s)(?<!\bisn['’]t\s)(?<!\bwasn['’]t\s)\bvalid\s*[✓✔]|(?<!\bnot\s)[✓✔]\s*valid\b|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])[iİ]mza\s+(?:ge[çc]erl[iİ]|do[ğg]ruland[ıiİ])(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])(?!\s+de[ğg][iİ]l(?:d[iİ]r)?(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])))/i;
    const tamperedExactRe = /^(?:tampered\s*[✗✘✕×]?|[✗✘✕×]\s*tampered|signature\s*(?:invalid|tampered|failed)\s*[✗✘✕×]?|(?:[✗✘✕×]\s*)?(?:invalid|tampered)\s+(?:ed25519\s+)?signature\s*[✗✘✕×]?|invalid\s*signature\s*[✗✘✕×]?|verification\s*failed\s*[✗✘✕×]?|ed25519\s*(?:invalid|tampered|failed)\s*[✗✘✕×]?|(?:[✗✘✕×]\s*)?bozuldu\s*[✗✘✕×]?|(?:[✗✘✕×]\s*)?ge[çc]ers[iİ]z\s*[iİ]mza\s*[✗✘✕×]?)$/i;
    const tamperedPhraseRe = /(?:\btampered\s*[✗✘✕×]|[✗✘✕×]\s*tampered\b|\bsignature(?:\s*:\s*|\s+(?:(?:is|was|are|were|has|have|had|could|can|will|would|should)\s+)?)\b(?:(?:not|never|(?:is|was|are|were|has|have|had)n['’]t)\s+(?:(?:yet|be|been|a|an)\s+){0,2}(?:valid|verified)|(?:cannot|(?:ca|could|wo|would|should)n['’]t)\s+(?:yet\s+)?be\s+(?:valid|verified)|(?:unable\s+to|(?:cannot|can\s+not|could\s+not|(?:ca|could)n['’]t))\s+(?:verify|validate)|invalid|tampered|mismatch|verification\s+failed)\b|\binvalid\s+(?:ed25519\s+)?signature\b|\btampered\s+(?:ed25519\s+)?signature\s*[✗✘✕×]|[✗✘✕×]\s*tampered\s+(?:ed25519\s+)?signature\b|\bverification\s+failed\b|\bed25519[^.\n]{0,30}\b(?:(?:not|never|(?:is|was|are|were|has|have|had)n['’]t)\s+(?:(?:yet|be|been|a|an)\s+){0,2}(?:valid|verified)|(?:cannot|(?:ca|could|wo|would|should)n['’]t)\s+(?:yet\s+)?be\s+(?:valid|verified)|(?:unable\s+to|(?:cannot|can\s+not|could\s+not|(?:ca|could)n['’]t))\s+(?:verify|validate)|invalid|tampered|failed)\b|\bweb\s*crypto[^.\n]{0,30}\b(?:(?:not|never|(?:is|was|are|were|has|have|had)n['’]t)\s+(?:(?:yet|be|been|a|an)\s+){0,2}(?:valid|verified)|(?:cannot|(?:ca|could|wo|would|should)n['’]t)\s+(?:yet\s+)?be\s+(?:valid|verified)|(?:unable\s+to|(?:cannot|can\s+not|could\s+not|(?:ca|could)n['’]t))\s+(?:verify|validate)|invalid|tampered|failed)\b|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])ge[çc]ers[iİ]z\s+[iİ]mza(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])[iİ]mza\s+(?:ge[çc]ers[iİ]z|ge[çc]erl[iİ]\s+de[ğg][iİ]l(?:d[iİ]r)?|bozuldu|do[ğg]rulanamad[ıiİ])(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F]))/i;
    const toggleCopyRe = /\b(simulate|toggle|enable\s+tamper|tamper\s+mode|corrupt\s+(?:payload|signature|response)|detect(?:s|ing)?\s+(?:invalid|tampered)|checks?\s+(?:whether|for)|verif(?:y|ies|ying)\s+(?:that|whether)|s[iİ]m[üu]le)\b/i;

    const isVisible = (el) => {
        const s = window.getComputedStyle(el);
        if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
    };

    const isExcluded = (el) => {
        if (el.closest('pre, code, textarea, label, input, select, option, button, [role="switch"], [role="checkbox"], script, style')) return true;
        if (el.querySelector('pre, code, textarea, input, select, button, table, [role="table"], [role="switch"], [role="checkbox"]')) return true;
        return false;
    };

    const hasWordText = (t) => /[A-Za-z0-9\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F]{2,}/.test(t);
    const isIconOnly = (el, text) => (
        el.matches('svg, svg *, [aria-hidden="true"], [data-testid*="icon"]')
        || !hasWordText(text)
    );

    const dedicatedSel = '[data-testid="signature-status-valid"], [data-testid="signature-status-tampered"], [data-testid*="signature-status"], [data-testid*="verify-status"], [data-testid*="ed25519-status"]';
    const dedicated = [];
    for (const el of main.querySelectorAll(dedicatedSel)) {
        if (!isVisible(el) || isExcluded(el)) continue;
        const hasNestedDedicated = Array.from(el.querySelectorAll(dedicatedSel)).some(
            (c) => (
                isVisible(c)
                && !isExcluded(c)
                && !c.matches('svg, svg *, [aria-hidden="true"], [data-testid*="icon"]')
                && hasWordText((c.innerText || '').trim())
            ),
        );
        if (hasNestedDedicated) continue;
        const text = (el.innerText || '').replace(/\s+/g, ' ').trim();
        if (!text || text.length > 160 || isIconOnly(el, text) || toggleCopyRe.test(text.replace(/\u0130/g, 'I'))) continue;
        dedicated.push({ testId: el.getAttribute('data-testid') || '', text });
    }

    const validMatches = [];
    const tamperedMatches = [];
    const nodes = main.querySelectorAll('span, div, p, strong, b, h2, h3, h4, [role="status"], [role="alert"]');
    for (const el of nodes) {
        if (!isVisible(el) || isExcluded(el)) continue;
        const text = (el.innerText || '').replace(/\s+/g, ' ').trim();
        if (!text || text.length > 140 || isIconOnly(el, text) || toggleCopyRe.test(text.replace(/\u0130/g, 'I'))) continue;
        const hasIdenticalChild = Array.from(el.children).some(
            (c) => ((c.innerText || '').replace(/\s+/g, ' ').trim() === text),
        );
        if (hasIdenticalChild) continue;
        const sigAncestor = el.closest('[data-testid*="signature-status"], [data-testid*="signature-result"], [data-testid*="signature-badge"], [data-testid*="verify-status"], [data-testid*="verify-result"], [data-testid*="ed25519-status"], [data-testid*="crypto-status"]');
        const sigContext = Boolean(sigAncestor && !sigAncestor.querySelector('form, input, textarea'))
            || /signature|ed25519|crypto|[iİ]mza|✓|✔|✗|✘|✕|×/i.test(text.replace(/\u0130/g, 'I'));
        if (tamperedExactRe.test(text) || tamperedPhraseRe.test(text)) {
            tamperedMatches.push({ text, sigContext });
        } else if (validExactRe.test(text) || validPhraseRe.test(text)) {
            validMatches.push({ text, sigContext });
        }
    }

    const mainText = (main.innerText || '').replace(/\u0130/g, 'I');
    const hasCryptoArtifacts = /x-license-signature|ed25519|digest/i.test(mainText);
    return { dedicated, validMatches, tamperedMatches, hasCryptoArtifacts };
}"""

MOBILE_SHEET_INSPECT_JS = r"""(root) => {
    const hasCmdk = root.matches('[cmdk-root], [cmdk-input], [cmdk-list]') || Boolean(root.querySelector('[cmdk-root], [cmdk-input], [cmdk-list]'));
    const navRe = /overview|dashboard|licenses|products|policies|machines|sessions|users|vault|files|variables|security|audit|webhooks|api\s*keys|playground|settings|genel|lisans|[üu]r[üu]n|g[üu]venlik|denetim|imza|ayarlar/i;
    const seen = new Set();
    for (const el of root.querySelectorAll('a[href], [role="link"], nav a, nav button, button')) {
        const s = window.getComputedStyle(el);
        if (s.display === 'none' || s.visibility === 'hidden') continue;
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        const txt = (el.innerText || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
        if (txt && navRe.test(txt.replace(/\u0130/g, 'I'))) seen.add(txt.toLowerCase());
    }
    return { hasCmdk, navCount: seen.size, navLabels: Array.from(seen) };
}"""

AUDIT_VERIFY_STATUS_JS = r"""(root) => {
    const dedicatedSel = [
        '[data-testid="audit-verify-status"]',
        '[data-testid*="audit-verify-status"]',
        '[data-testid*="audit-verify-result"]',
        '[data-testid*="audit-verify-banner"]',
    ].join(', ');
    const roleSel = '[role="status"], [role="alert"]';
    const isVisible = (el) => {
        const s = window.getComputedStyle(el);
        if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
    };
    const isExcluded = (el) => {
        if (el.closest('table, thead, tbody, tr, td, [role="table"], [role="row"], [role="cell"], button')) return true;
        if (el.querySelector('button, table, [role="table"]')) return true;
        return false;
    };
    const hasWordText = (t) => /[A-Za-z0-9\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F]{2,}/.test(t);
    const isIconOnly = (el, text) => (
        el.matches('svg, svg *, [aria-hidden="true"], [data-testid*="icon"]')
        || !hasWordText(text)
    );
    const collect = (selector, nestedSelector = selector) => {
        const out = [];
        for (const el of root.querySelectorAll(selector)) {
            if (!isVisible(el) || isExcluded(el)) continue;
            const hasNestedDedicated = Array.from(el.querySelectorAll(nestedSelector)).some(
                (c) => (
                    isVisible(c)
                    && !isExcluded(c)
                    && !c.matches('svg, svg *, [aria-hidden="true"], [data-testid*="icon"]')
                    && hasWordText((c.innerText || '').trim())
                ),
            );
            if (hasNestedDedicated) continue;
            const t = (el.innerText || '').replace(/\s+/g, ' ').trim();
            if (t && !isIconOnly(el, t)) out.push(t);
        }
        return out;
    };
    return {
        dedicated: collect(dedicatedSel, `${dedicatedSel}, ${roleSel}`),
        roles: collect(roleSel),
    };
}"""

AUDIT_FALLBACK_SCAN_JS = r"""(root) => {
    const posRe = /(?<!\bnot\s)(?<!\bnot\sa\s)(?<!\bnot\san\s)(?<!\bno\s)(?<!\bnot\sbe\s)(?<!\bnot\sbe\sa\s)(?<!\bnot\sbe\san\s)(?<!\bnot\sbeen\s)(?<!\bnot\syet\s)(?<!\bnot\syet\sbe\s)(?<!\bnot\syet\sbeen\s)(?<!\bcannot\sbe\s)(?<!\bcannot\sbe\sa\s)(?<!\bcannot\sbe\san\s)(?<!\bcannot\syet\sbe\s)(?<!\bcan['’]t\sbe\s)(?<!\bcan['’]t\syet\sbe\s)(?<!\bcouldn['’]t\sbe\s)(?<!\bcouldn['’]t\syet\sbe\s)(?<!\bwon['’]t\sbe\s)(?<!\bwouldn['’]t\sbe\s)(?<!\bshouldn['’]t\sbe\s)(?<!\bnever\s)(?<!\bnever\sa\s)(?<!\bnever\san\s)(?<!\bnever\sbe\s)(?<!\bnever\sbeen\s)(?<!\bno\slonger\s)(?<!\bno\slonger\sa\s)(?<!\bno\slonger\san\s)(?<!\bno\slonger\sbe\s)(?<!\bisn['’]t\s)(?<!\bisn['’]t\sa\s)(?<!\bisn['’]t\san\s)(?<!\bisn['’]t\syet\s)(?<!\bwasn['’]t\s)(?<!\bwasn['’]t\sa\s)(?<!\bwasn['’]t\san\s)(?<!\bwasn['’]t\syet\s)(?<!\baren['’]t\s)(?<!\bweren['’]t\s)(?<!\bhasn['’]t\s)(?<!\bhasn['’]t\sbeen\s)(?<!\bhasn['’]t\syet\sbeen\s)(?<!\bhaven['’]t\sbeen\s)(?<!\bhaven['’]t\syet\sbeen\s)(?<!\bhadn['’]t\s)(?<!\bhadn['’]t\sbeen\s)(?<!\bunable\sto\sbe\s)(?<!\bneither\s)(?<!\bnor\s)\b(?:verified|intact|valid)\b|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])(?:do[ğg]ruland[ıiİ]|sa[ğg]lam|ge[çc]erl[iİ])(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])(?!\s+de[ğg][iİ]l(?:d[iİ]r)?(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F]))/i;
    const negRe = /\bbroken\b|\binvalid\b|\btampered\b|\bcorrupt(?:ed)?\b|\bmismatch(?:es)?\b|\bfail(?:ed|ures?)?\b|\bunverified\b|\b(?:(?:not|never|isn['’]t|wasn['’]t|aren['’]t|weren['’]t|hasn['’]t|haven['’]t|hadn['’]t)\s+(?:(?:yet|be|been)\s+){0,2}|(?:cannot|(?:ca|could|wo|would|should)n['’]t)\s+(?:yet\s+)?be\s+|no\s+(?:longer\s+(?:be\s+)?)?|unable\s+to\s+be\s+|(?:neither|nor)\s+)(?:(?:a|an)\s+)?(?:valid(?:ated)?|verified|intact)\b|\b(?:unable\s+to|(?:cannot|can\s+not|could\s+not|did\s+not|does\s+not|(?:ca|could|wo|would|should|did|does)n['’]t))\s+(?:verify|validate)\b|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])bozuk(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])(?:ge[çc]ers[iİ]z|hatal[ıiİ]|ba[şs]ar[ıiİ]s[ıiİ]z|do[ğg]rulan(?:a)?mad[ıiİ]|do[ğg]rulanmam[ıiİ][şs])(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])(?:ge[çc]erl[iİ]|sa[ğg]lam)\s+de[ğg][iİ]l(?:d[iİ]r)?(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])/i;
    const zeroFailRe = /\b(?:0|zero|no)\s+(?:broken|invalid|tampered|corrupt(?:ed)?|mismatch(?:es)?|fail(?:ed|ures?)?|unverified|bozuk|ge[çc]ers[iİ]z|hatal[ıiİ]|ba[şs]ar[ıiİ]s[ıiİ]z|do[ğg]rulanmam[ıiİ][şs])(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])/gi;
    const matched = [];
    for (const el of root.querySelectorAll('div, span, p, strong, b, li')) {
        if (el.closest('table, thead, tbody, tr, td, [role="table"], [role="row"], [role="cell"], button, [aria-hidden="true"], [data-testid*="icon"]')) continue;
        if (el.querySelector('button, table, [role="table"]')) continue;
        const s = window.getComputedStyle(el);
        if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) continue;
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        const t = (el.innerText || '').replace(/\s+/g, ' ').trim();
        if (!t || t.length > 200) continue;
        const cleaned = t.replace(zeroFailRe, '');
        const isPos = posRe.test(t);
        const isNeg = negRe.test(cleaned);
        if (isPos || isNeg) {
            matched.push({ el, text: t, isPos, isNeg });
        }
    }
    return matched
        .filter((a) => !matched.some(
            (b) => a !== b && a.el.contains(b.el) && (!a.isNeg || matched.some((c) => a !== c && a.el.contains(c.el) && c.isNeg)),
        ))
        .map((m) => m.text);
}"""

AUDIT_BAD_ALERTS_JS = r"""(root) => {
    const roleSel = '[role="alert"], [role="status"]';
    const sel = [
        '[role="alert"]',
        '[role="status"]',
        '[data-testid="audit-verify-status"]',
        '[data-testid*="audit-verify-status"]',
        '[data-testid*="audit-verify-result"]',
        '[data-testid*="audit-verify-banner"]',
    ].join(', ');
    const isVisible = (el) => {
        const s = window.getComputedStyle(el);
        if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) return false;
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
    };
    const isExcluded = (el) => {
        if (el.closest('table, thead, tbody, tr, td, [role="table"], [role="row"], [role="cell"], button')) return true;
        if (el.querySelector('button, table, [role="table"]')) return true;
        return false;
    };
    const hasWordText = (t) => /[A-Za-z0-9\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F]{2,}/.test(t);
    const isIconOnly = (el, text) => (
        el.matches('svg, svg *, [aria-hidden="true"], [data-testid*="icon"]')
        || !hasWordText(text)
    );
    const zeroFailRe = /\b(?:0|zero|no)\s+(?:broken|invalid|tampered|corrupt(?:ed)?|mismatch(?:es)?|fail(?:ed|ures?)?|unverified|bozuk|ge[çc]ers[iİ]z|hatal[ıiİ]|ba[şs]ar[ıiİ]s[ıiİ]z|do[ğg]rulanmam[ıiİ][şs])(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])/gi;
    const badRe = /\bbroken\b|\btampered\b|\bcorrupt(?:ed)?\b|\bmismatch(?:es)?\b|\b(?:audit|chain|hash|verif(?:y|ied|ication))[^\n.]{0,60}\bfail(?:ed|ures?)?\b|\bfail(?:ed|ures?)?\s+(?:to\s+(?:verify|validate)|(?:audit|chain|hash|verif(?:y|ication)))\b|\b(?:audit|chain|hash)[^\n.]{0,60}\b(?:unverified|invalid)\b|\b(?:unverified|invalid)\s+(?:audit|chain|hash)\b|\b(?:(?:not|never|isn['’]t|wasn['’]t|aren['’]t|weren['’]t|hasn['’]t|haven['’]t|hadn['’]t)\s+(?:(?:yet|be|been)\s+){0,2}|(?:cannot|(?:ca|could|wo|would|should)n['’]t)\s+(?:yet\s+)?be\s+|no\s+(?:longer\s+(?:be\s+)?)?|unable\s+to\s+be\s+|(?:neither|nor)\s+)(?:(?:a|an)\s+)?(?:valid(?:ated)?|verified|intact)\b|\b(?:unable\s+to|(?:cannot|can\s+not|could\s+not|did\s+not|does\s+not|(?:ca|could|wo|would|should|did|does)n['’]t))\s+(?:verify|validate)\b|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])bozuk(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])(?:do[ğg]rulan(?:a)?mad[ıiİ]|do[ğg]rulanmam[ıiİ][şs])(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])(?:ge[çc]erl[iİ]|sa[ğg]lam)\s+de[ğg][iİ]l(?:d[iİ]r)?(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])(?:z[iİ]nc[iİ]r|denet[iİ]m|do[ğg]rulama)[^\n.]{0,60}(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])(?:ge[çc]ers[iİ]z|hatal[ıiİ]|ba[şs]ar[ıiİ]s[ıiİ]z)(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])|(?<![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])(?:ge[çc]ers[iİ]z|hatal[ıiİ]|ba[şs]ar[ıiİ]s[ıiİ]z)\s+(?:z[iİ]nc[iİ]r|denet[iİ]m|do[ğg]rulama)(?![A-Za-z0-9_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F])/i;
    const found = [];
    for (const el of root.querySelectorAll(sel)) {
        if (!isVisible(el) || isExcluded(el)) continue;
        const nestedSelector = el.matches(roleSel) ? roleSel : sel;
        const hasNestedDedicated = Array.from(el.querySelectorAll(nestedSelector)).some(
            (c) => (
                isVisible(c)
                && !isExcluded(c)
                && !c.matches('svg, svg *, [aria-hidden="true"], [data-testid*="icon"]')
                && hasWordText((c.innerText || '').trim())
            ),
        );
        if (hasNestedDedicated) continue;
        const t = (el.innerText || '').replace(/\s+/g, ' ').trim();
        if (!t || isIconOnly(el, t)) continue;
        const cleaned = t.replace(zeroFailRe, '');
        if (badRe.test(cleaned)) found.push(t);
    }
    return found;
}"""


def _require_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        raise AssertionError(f"Required E2E UI environment variable {name!r} is missing or empty")
    return val


def _first_visible(candidates: list[Any], timeout_ms: int = 8_000) -> Any:
    visible_list = [loc.filter(visible=True) for loc in candidates]
    for loc in visible_list:
        if loc.count() > 0:
            return loc.first
    combined = visible_list[0]
    for loc in visible_list[1:]:
        combined = combined.or_(loc)
    combined.first.wait_for(state="visible", timeout=timeout_ms)
    for loc in visible_list:
        if loc.count() > 0:
            return loc.first
    return combined.first


def _trigger_live_validation(base_url: str, product_slug: str, license_key: str) -> dict[str, Any]:
    nonce = secrets.token_urlsafe(24)
    ts_ms = int(time.time() * 1000)
    payload = json.dumps(
        {
            "product": product_slug,
            "licenseKey": license_key,
            "nonce": nonce,
            "timestamp": ts_ms,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/v1/client/validate",
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept-Encoding": "identity",
            "X-Request-Nonce": nonce,
            "X-Request-Timestamp": str(ts_ms),
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        status = resp.status
        body = json.loads(resp.read().decode("utf-8"))
        if status != 200 or body.get("valid") is not True or body.get("code") != "VALID":
            raise AssertionError(f"Live SSE trigger validation failed: status={status}, body={body}")
        return body


def _open_nav_section(page: Any, pattern: re.Pattern[str]) -> None:
    nav_target = _first_visible(
        [
            page.get_by_role("link", name=pattern),
            page.get_by_role("button", name=pattern),
            page.locator("nav a, aside a").filter(has_text=pattern),
        ],
        timeout_ms=8_000,
    )
    nav_target.click()
    page.locator("main, [role='main']").first.wait_for(state="visible", timeout=8_000)
    page.wait_for_timeout(350)


def _select_form_choice(
    page: Any,
    container: Any,
    field_re: re.Pattern[str],
    label_text: str,
    value_candidates: list[str] | None = None,
    fallback_index: int = 0,
    required: bool = False,
) -> bool:
    """Radix-safe selection helper supporting visible native <select> and Radix [role='combobox']."""
    values = [v for v in (value_candidates or []) if v]
    label_re = re.compile(re.escape(label_text), re.I)

    # 1. Native visible <select> — explicitly EXCLUDE Radix hidden BubbleSelect (<select aria-hidden="true">)
    native_selects = container.locator("select:not([aria-hidden='true'])").filter(visible=True)
    target_select = None
    labeled_ctrl = container.get_by_label(field_re).filter(visible=True)
    if labeled_ctrl.count() > 0:
        tag = labeled_ctrl.first.evaluate("el => el.tagName.toUpperCase()")
        aria_hidden = labeled_ctrl.first.get_attribute("aria-hidden")
        if tag == "SELECT" and aria_hidden != "true":
            target_select = labeled_ctrl.first
    if target_select is None and native_selects.count() > fallback_index:
        target_select = native_selects.nth(fallback_index)

    if target_select is not None:
        options_meta: list[dict[str, str]] = target_select.evaluate(
            "sel => Array.from(sel.options).map(o => ({ value: o.value, text: (o.textContent || '').trim() }))"
        )
        for v in values:
            if any(o["value"] == v for o in options_meta):
                target_select.select_option(value=v)
                return True
        for o in options_meta:
            if label_re.search(o["text"]):
                target_select.select_option(value=o["value"])
                return True
        if required:
            raise AssertionError(
                f"Native <select> did not contain option matching {label_text!r} / {values!r}: {options_meta}"
            )
        return False

    # 2. Radix UI Select trigger ([role="combobox"]) — options render in document.body portal on `page`
    comboboxes = container.get_by_role("combobox").filter(visible=True)
    target_combo = None
    named_combo = container.get_by_role("combobox", name=field_re).filter(visible=True)
    if named_combo.count() > 0:
        target_combo = named_combo.first
    elif labeled_ctrl.count() > 0:
        role = labeled_ctrl.first.get_attribute("role") or ""
        tag = labeled_ctrl.first.evaluate("el => el.tagName.toUpperCase()")
        if role == "combobox" or tag == "BUTTON":
            target_combo = labeled_ctrl.first
    if target_combo is None and comboboxes.count() > fallback_index:
        target_combo = comboboxes.nth(fallback_index)

    if target_combo is not None:
        current_text = (target_combo.inner_text() or "").strip()
        if label_re.search(current_text) or any(v in current_text for v in values):
            return True
        target_combo.click()
        options = page.get_by_role("option").filter(visible=True)
        options.first.wait_for(state="visible", timeout=5_000)
        matched = options.filter(has_text=label_re)
        if matched.count() > 0:
            matched.first.click()
            page.wait_for_timeout(200)
            return True
        for v in values:
            m_val = options.filter(has_text=re.compile(re.escape(v), re.I))
            if m_val.count() > 0:
                m_val.first.click()
                page.wait_for_timeout(200)
                return True
        all_opts = [options.nth(i).inner_text() for i in range(min(options.count(), 20))]
        page.keyboard.press("Escape")
        if required:
            raise AssertionError(
                f"Radix combobox had no option matching {label_text!r} / {values!r}: {all_opts}"
            )
        return False

    if required:
        raise AssertionError(f"No visible native <select> or Radix [role='combobox'] found for {field_re.pattern!r}")
    return False


def _poll_sidebar_width(
    page: Any,
    sidebar: Any,
    predicate: Callable[[float], bool],
    timeout_ms: int = 1_200,
) -> tuple[bool, float]:
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    last_w = 0.0
    while True:
        box = sidebar.bounding_box()
        last_w = float(box["width"]) if box else 0.0
        if predicate(last_w):
            return True, last_w
        if time.monotonic() >= deadline:
            return False, last_w
        page.wait_for_timeout(80)


def _snapshot_live_feed(page: Any) -> dict[str, Any]:
    return page.evaluate(LIVE_FEED_SNAPSHOT_JS)


def _count_event_markers(
    text: str,
    *,
    license_prefix: str,
    license_last4: str,
    product_slug: str,
    license_id: str,
) -> int:
    markers = [
        r"\bVALID\b",
        r"\bvalidat(?:e|ed|ion)\b",
        r"do[ğg]ruland[ıi]",
        re.escape(license_prefix),
        re.escape(license_last4),
        re.escape(product_slug),
        re.escape(license_id),
    ]
    return sum(len(re.findall(pat, text, re.I)) for pat in markers if pat)


def _inspect_signature_status(page: Any) -> dict[str, Any]:
    return page.evaluate(SIGNATURE_STATUS_JS)


def _is_dedicated_valid(entry: dict[str, str]) -> bool:
    text = entry.get("text", "")
    return bool(SIG_VALID_RE.search(text)) and not bool(SIG_TAMPERED_RE.search(text))


def _is_dedicated_tampered(entry: dict[str, str]) -> bool:
    text = entry.get("text", "")
    return bool(SIG_TAMPERED_RE.search(text))


def _find_target_license_row(
    page: Any,
    *,
    revoke_last4: str,
    revoke_id: str,
    license_last4: str,
    require_unrevoked: bool = True,
) -> Any:
    rows = page.locator("main tbody tr").filter(visible=True)
    if rows.count() == 0:
        rows = page.locator("main [role='row']").filter(visible=True)

    count = rows.count()
    dumped: list[str] = []
    id_fallback = None
    last4_lower = revoke_last4.lower()
    play_last4_lower = license_last4.lower()
    rev_id_lower = revoke_id.lower()

    for i in range(count):
        row = rows.nth(i)
        if row.locator("th, [role='columnheader']").count() > 0 and row.locator("td, [role='cell']").count() == 0:
            continue
        text = " ".join((row.inner_text() or "").split())
        dumped.append(text[:160])
        lower = text.lower()
        is_revoked = bool(REVOKED_WORD_RE.search(text))
        if require_unrevoked and is_revoked:
            continue
        if last4_lower in lower and play_last4_lower not in lower:
            return row
        if rev_id_lower in lower and id_fallback is None:
            id_fallback = row

    if id_fallback is not None:
        return id_fallback

    raise AssertionError(
        f"Could not locate target revoke license row (revoke_last4={revoke_last4!r}, revoke_id={revoke_id!r}, "
        f"require_unrevoked={require_unrevoked}). Visible rows ({len(dumped)}): {dumped}"
    )


def _extract_dialog_key_candidate(page: Any, dialog: Any, exclude_key: str) -> str | None:
    containers = [dialog]
    extra_dialogs = page.locator("[role='dialog'], [role='alertdialog']").filter(visible=True)
    for i in range(extra_dialogs.count()):
        containers.append(extra_dialogs.nth(i))

    for container in containers:
        if not container.is_visible():
            continue
        blobs: list[str] = container.evaluate(
            r"""(root) => {
                const out = [root.innerText || ''];
                for (const el of root.querySelectorAll('input, textarea')) {
                    if (typeof el.value === 'string' && el.value.trim()) out.push(el.value.trim());
                }
                return out;
            }"""
        )
        for blob in blobs:
            for match in CROCKFORD_KEY_RE.findall(blob):
                if len(match) >= 16 and match != exclude_key:
                    return match
    return None


def main(progress_state: dict[str, Any] | None = None) -> int:
    env = load_e2e_env()
    base_url: str = env["baseUrl"].rstrip("/")
    admin = env["admin"]

    product_id = _require_env("E2E_UI_PRODUCT_ID")
    product_slug = _require_env("E2E_UI_PRODUCT_SLUG")
    product_name = _require_env("E2E_UI_PRODUCT_NAME")
    policy_id = _require_env("E2E_UI_POLICY_ID")
    policy_name = _require_env("E2E_UI_POLICY_NAME")
    license_id = _require_env("E2E_UI_LICENSE_ID")
    license_key = _require_env("E2E_UI_LICENSE_KEY")
    license_prefix = _require_env("E2E_UI_LICENSE_PREFIX")
    license_last4 = _require_env("E2E_UI_LICENSE_LAST4")
    revoke_id = _require_env("E2E_UI_REVOKE_ID")
    _ = _require_env("E2E_UI_REVOKE_PREFIX")
    revoke_last4 = _require_env("E2E_UI_REVOKE_LAST4")

    steps: dict[str, bool] = {
        "login": False,
        "zeroStorageTokens": False,
        "sidebarToggle": False,
        "commandPalette": False,
        "overviewBentoTableAndSse": False,
        "licensesGenerateDrawerRevoke": False,
        "auditChainVerify": False,
        "themeAndLocaleToggles": False,
        "ed25519PlaygroundValidAndTamper": False,
        "responsiveSweep": False,
    }
    details: dict[str, Any] = {}
    viewports_result: dict[str, Any] = {}
    sse_responses: list[dict[str, Any]] = []
    revoke_responses: list[dict[str, Any]] = []
    if progress_state is not None:
        progress_state["steps"] = steps
        progress_state["details"] = details

    extra_secrets = [admin["password"], env["masterKek"], env["metricsToken"]]

    with BrowserAuditContext(viewport={"width": 1440, "height": 900}) as audit:
        assert audit.context is not None
        assert audit.page is not None
        page = audit.page

        audit.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=base_url)

        def _on_response(resp: Any) -> None:
            url = resp.url
            if "/api/v1/admin/realtime/stream" in url:
                sse_responses.append(
                    {
                        "url": url,
                        "status": resp.status,
                        "contentType": resp.headers.get("content-type", ""),
                    }
                )
            if resp.request.method == "POST" and re.search(r"/api/v1/admin/licenses/[^/?#]+/revoke", url):
                revoke_responses.append({"url": url, "status": resp.status})

        page.on("response", _on_response)

        # 1. Login + Zero Storage Tokens + HttpOnly Cookie Verification
        landed_url = audit.login_admin(page, base_url, admin["username"], admin["password"])
        if landed_url.rstrip("/").endswith("/login"):
            raise AssertionError(f"Expected redirect away from /login after admin login, got {landed_url}")
        cookies = page.context.cookies()
        http_only_cookies = [c for c in cookies if c.get("httpOnly")]
        if not http_only_cookies:
            raise AssertionError("Admin login must set at least one HttpOnly session cookie")
        steps["login"] = True

        audit.assert_no_storage_tokens(page, extra_secrets=extra_secrets)
        steps["zeroStorageTokens"] = True

        # 2. Collapsible Sidebar + Mandatory Cmd/Ctrl+B + Real Desktop Focus Non-Trap
        sidebar = _first_visible(
            [
                page.locator("aside"),
                page.locator("[data-testid='sidebar']"),
                page.locator("[data-sidebar='sidebar']"),
                page.get_by_role("complementary"),
            ],
            timeout_ms=8_000,
        )
        if sidebar.get_attribute("aria-modal") == "true":
            raise AssertionError("Desktop docked sidebar MUST NOT set aria-modal='true' (no focus trap)")

        before_box = sidebar.bounding_box()
        if not before_box or before_box["width"] < 80:
            raise AssertionError(f"Sidebar bounding box invalid before toggle: {before_box}")
        before_w = float(before_box["width"])

        page.evaluate(
            r"""() => {
                const ae = document.activeElement;
                if (ae && ['INPUT', 'TEXTAREA', 'SELECT'].includes(ae.tagName) && typeof ae.blur === 'function') {
                    ae.blur();
                }
            }"""
        )

        shortcut_used: str | None = None
        collapsed_w = before_w
        for candidate_shortcut in ("Control+b", "Meta+b"):
            page.keyboard.press(candidate_shortcut)
            changed, measured_w = _poll_sidebar_width(
                page,
                sidebar,
                lambda w: abs(w - before_w) >= 16,
                timeout_ms=1_200,
            )
            collapsed_w = measured_w
            if changed:
                shortcut_used = candidate_shortcut
                break

        if shortcut_used is None:
            raise AssertionError(
                f"Sidebar width did not change after Control+b or Meta+b keyboard shortcut "
                f"(before={before_w}, after={collapsed_w})"
            )
        details["sidebarShortcutUsed"] = shortcut_used

        # Restore sidebar via the SAME keyboard shortcut & verify expanded width restored
        page.keyboard.press(shortcut_used)
        restored, restored_w = _poll_sidebar_width(
            page,
            sidebar,
            lambda w: w > 0 and abs(w - before_w) <= 40 and w > collapsed_w + 10,
            timeout_ms=1_200,
        )
        if not restored:
            raise AssertionError(
                f"Sidebar did not restore to expanded width after pressing {shortcut_used} again "
                f"(before={before_w}, collapsed={collapsed_w}, restored={restored_w})"
            )
        details["sidebarRestored"] = True

        # Real Desktop Focus Non-Trap Verification: focus inside sidebar, Tab out into <main>
        page.locator("main, [role='main']").first.wait_for(state="visible", timeout=5_000)
        focused_in_sidebar = page.evaluate(
            r"""() => {
                const sidebar = document.querySelector('aside, [data-testid="sidebar"], [data-sidebar="sidebar"], [role="complementary"]');
                if (!sidebar) return false;
                const focusables = sidebar.querySelectorAll(
                    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
                );
                for (const el of focusables) {
                    const s = window.getComputedStyle(el);
                    const r = el.getBoundingClientRect();
                    if (s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0) {
                        el.focus();
                        if (sidebar.contains(document.activeElement)) return true;
                    }
                }
                return false;
            }"""
        )
        if not focused_in_sidebar:
            raise AssertionError("Could not focus any visible focusable element inside desktop sidebar")

        reached_main = False
        tabs_to_main = 0
        visited_tags: list[str] = []
        for tab_step in range(1, 61):
            page.keyboard.press("Tab")
            info = page.evaluate(
                r"""() => {
                    const ae = document.activeElement;
                    if (!ae || ae === document.body || ae === document.documentElement) {
                        return { inMain: false, inSidebar: false, tag: ae ? ae.tagName.toLowerCase() : 'none' };
                    }
                    const sidebar = document.querySelector('aside, [data-testid="sidebar"], [data-sidebar="sidebar"], [role="complementary"]');
                    const main = document.querySelector('main, [role="main"]');
                    const inSidebar = Boolean(sidebar && sidebar.contains(ae));
                    const inMain = Boolean(main && main.contains(ae) && !inSidebar);
                    return { inMain, inSidebar, tag: ae.tagName.toLowerCase() };
                }"""
            )
            visited_tags.append(str(info.get("tag", "unknown")))
            if info.get("inMain"):
                reached_main = True
                tabs_to_main = tab_step
                break
        if not reached_main:
            raise AssertionError(
                f"Desktop keyboard Tab focus trapped; never exited sidebar into <main> after 60 Tabs "
                f"(visited={visited_tags[:15]})"
            )
        details["desktopFocusReachedMain"] = True
        details["tabsToMain"] = tabs_to_main
        steps["sidebarToggle"] = True

        # 3. Cmd+K / Ctrl+K Command Palette (cmdk)
        page.keyboard.press("Control+k")
        page.wait_for_timeout(300)
        palette_input = None
        for locator in (
            page.locator("[cmdk-input]").filter(visible=True),
            page.locator("[role='dialog'] input").filter(visible=True),
            page.get_by_placeholder(re.compile(r"search|command|jump|ara|komut", re.I)).filter(visible=True),
        ):
            if locator.count() > 0:
                palette_input = locator.first
                break
        if palette_input is None:
            page.keyboard.press("Meta+k")
            page.wait_for_timeout(300)
            palette_input = _first_visible(
                [
                    page.locator("[cmdk-input]"),
                    page.locator("[role='dialog'] input"),
                    page.get_by_placeholder(re.compile(r"search|command|jump|ara|komut", re.I)),
                ],
                timeout_ms=5_000,
            )
        palette_input.fill("Licenses")
        _first_visible(
            [
                page.locator("[cmdk-item], [role='option'], [role='dialog'] button, [role='dialog'] a").filter(
                    has_text=re.compile(r"licenses|lisans", re.I)
                ),
            ],
            timeout_ms=5_000,
        )
        page.keyboard.press("Escape")
        palette_input.wait_for(state="hidden", timeout=5_000)
        steps["commandPalette"] = True

        # 4. Overview Bento KPI Cards + "View as Table" + Live SSE Stream DOM Update
        _open_nav_section(page, re.compile(r"overview|dashboard|genel bak[ıi][şs]", re.I))

        page.wait_for_function(f"() => ({KPI_COUNT_JS})() >= 1", timeout=8_000)
        kpi_count = int(page.evaluate(KPI_COUNT_JS))
        if kpi_count < 1:
            raise AssertionError(f"Expected >= 1 visible Bento KPI card on Overview, got {kpi_count}")
        details["kpiCardCount"] = kpi_count

        view_as_table_btn = _first_visible(
            [
                page.locator("[data-testid='view-as-table']"),
                page.get_by_role("button", name=re.compile(r"view\s+as\s+table|table\s+view|tablo", re.I)),
                page.get_by_role("tab", name=re.compile(r"table|tablo", re.I)),
            ],
            timeout_ms=8_000,
        )
        view_as_table_btn.click()
        page.wait_for_timeout(300)
        chart_table = _first_visible(
            [
                page.locator("main table, main [role='table']"),
                page.get_by_role("table"),
            ],
            timeout_ms=6_000,
        )
        header_cells = chart_table.locator("th, [role='columnheader']").count()
        data_cells = chart_table.locator("td, [role='cell']").count()
        if header_cells < 1 or data_cells < 1:
            raise AssertionError(
                f"'View as Table' toggle must render populated headers and cells (th={header_cells}, td={data_cells})"
            )
        details["viewAsTableHasCells"] = True

        # Wait for SSE 200 text/event-stream connection BEFORE triggering live validation
        sse_deadline = time.monotonic() + 8.0
        sse_ok = False
        while time.monotonic() < sse_deadline:
            sse_ok = any(
                r["status"] == 200 and "text/event-stream" in r["contentType"].lower()
                for r in sse_responses
            )
            if sse_ok:
                break
            page.wait_for_timeout(150)
        if not sse_ok:
            raise AssertionError(
                f"Expected live SSE /api/v1/admin/realtime/stream HTTP 200 text/event-stream connection, saw: {sse_responses}"
            )
        details["sseStreamConnected"] = True

        # Wait briefly so server-side SSE subscription is fully registered
        page.wait_for_timeout(250)
        baseline_feed = _snapshot_live_feed(page)
        if not baseline_feed.get("foundContainer"):
            raise AssertionError("Overview must visibly render a Live / Realtime / Activity SSE feed container")

        _trigger_live_validation(base_url, product_slug, license_key)

        baseline_markers = _count_event_markers(
            baseline_feed["text"],
            license_prefix=license_prefix,
            license_last4=license_last4,
            product_slug=product_slug,
            license_id=license_id,
        )
        live_rendered = False
        last_feed = baseline_feed
        feed_deadline = time.monotonic() + 10.0
        while time.monotonic() < feed_deadline:
            page.wait_for_timeout(200)
            after_feed = _snapshot_live_feed(page)
            last_feed = after_feed
            text_changed = after_feed["text"] != baseline_feed["text"]
            items_grew = after_feed["itemCount"] > baseline_feed["itemCount"]
            after_markers = _count_event_markers(
                after_feed["text"],
                license_prefix=license_prefix,
                license_last4=license_last4,
                product_slug=product_slug,
                license_id=license_id,
            )
            markers_grew = after_markers > baseline_markers
            new_specific_token = any(
                tok and tok.lower() in after_feed["text"].lower() and tok.lower() not in baseline_feed["text"].lower()
                for tok in (license_prefix, license_last4, license_id, product_slug, "VALID")
            )
            if text_changed and (markers_grew or new_specific_token or (items_grew and after_markers > 0)):
                live_rendered = True
                break
        if not live_rendered:
            raise AssertionError(
                "Overview Live SSE feed DOM did not render incoming validation event within 10s.\n"
                f"baseline={baseline_feed['text'][:300]!r}\n"
                f"after={last_feed['text'][:300]!r}"
            )
        details["sseLiveEventRendered"] = True
        steps["overviewBentoTableAndSse"] = True

        # 5. Licenses Vault: Generate (Radix-safe) + Crockford Key + Scoped Copy + Targeted Drawer + Leaf Pill + Scoped Revoke
        _open_nav_section(page, re.compile(r"^licenses$|licenses|lisanslar", re.I))

        gen_btn = _first_visible(
            [
                page.locator("[data-testid='generate-license-btn']"),
                page.get_by_role("button", name=re.compile(r"generate|create\s*license|new\s*license|olu[şs]tur", re.I)),
            ],
            timeout_ms=8_000,
        )
        gen_btn.click()
        page.wait_for_timeout(300)

        dialog = _first_visible(
            [
                page.get_by_role("dialog"),
                page.locator("[role='dialog']"),
            ],
            timeout_ms=6_000,
        )

        _select_form_choice(
            page,
            dialog,
            re.compile(r"product|[üu]r[üu]n", re.I),
            product_name,
            value_candidates=[product_id, product_slug],
            fallback_index=0,
            required=False,
        )
        page.wait_for_timeout(200)
        _select_form_choice(
            page,
            dialog,
            re.compile(r"policy|politika", re.I),
            policy_name,
            value_candidates=[policy_id],
            fallback_index=1,
            required=False,
        )

        submit_gen_btn = _first_visible(
            [
                dialog.locator("button[type='submit']"),
                dialog.get_by_role("button", name=re.compile(r"generate|create|issue|save|olu[şs]tur", re.I)),
            ],
            timeout_ms=5_000,
        )
        with page.expect_response(
            lambda r: "/api/v1/admin/licenses" in r.url and r.request.method == "POST",
            timeout=10_000,
        ) as gen_resp_info:
            submit_gen_btn.click()
        gen_resp = gen_resp_info.value
        if gen_resp.status not in (200, 201):
            raise AssertionError(f"UI Generate License POST returned HTTP {gen_resp.status}")

        # Assert a newly generated Crockford license key is visibly rendered inside dialog
        gen_key_match: str | None = None
        gen_deadline = time.monotonic() + 6.0
        while time.monotonic() < gen_deadline:
            gen_key_match = _extract_dialog_key_candidate(page, dialog, exclude_key=license_key)
            if gen_key_match:
                break
            page.wait_for_timeout(150)
        if not gen_key_match:
            raise AssertionError(
                f"Generate License modal did not display a newly generated Crockford key inside dialog: "
                f"{(dialog.inner_text() if dialog.is_visible() else '')[:300]!r}"
            )
        details["generatedKeyMatched"] = True

        # Scoped Copy strictly inside dialog (NEVER global page)
        copy_btn = _first_visible(
            [
                dialog.locator("[data-testid='copy-license-key']"),
                dialog.locator("button[data-testid*='copy']"),
                dialog.get_by_role("button", name=re.compile(r"copy|kopyala", re.I)),
            ],
            timeout_ms=8_000,
        )
        copy_btn.click()
        page.wait_for_timeout(250)

        # Close generate modal cleanly and verify hidden
        if dialog.is_visible():
            page.keyboard.press("Escape")
            page.wait_for_timeout(250)
        if dialog.is_visible():
            close_candidates = dialog.get_by_role(
                "button",
                name=re.compile(r"close|done|cancel|kapat|tamam", re.I),
            ).filter(visible=True)
            if close_candidates.count() > 0:
                close_candidates.first.click()
        dialog.wait_for(state="hidden", timeout=5_000)

        # Target dedicated revokeTargetLicense row (NEVER playgroundLicense or already-revoked rows)
        page.locator("main tbody tr, main [role='row']").filter(visible=True).first.wait_for(
            state="visible",
            timeout=8_000,
        )
        target_row = _find_target_license_row(
            page,
            revoke_last4=revoke_last4,
            revoke_id=revoke_id,
            license_last4=license_last4,
            require_unrevoked=True,
        )
        inspect_btns = target_row.get_by_role(
            "button",
            name=re.compile(r"view|inspect|details|open|incele", re.I),
        ).filter(visible=True)
        if inspect_btns.count() > 0:
            inspect_btns.first.click()
        else:
            target_row.click()
        page.wait_for_timeout(350)

        drawer = _first_visible(
            [
                page.locator("[data-testid='license-drawer']"),
                page.get_by_role("dialog"),
                page.locator("[role='dialog']"),
                page.locator("[data-drawer], [data-sheet]"),
            ],
            timeout_ms=8_000,
        )

        # Compact leaf WCAG-AA icon+text status pill check inside drawer
        pre_pills: list[dict[str, Any]] = drawer.evaluate(LEAF_PILL_JS)
        if not pre_pills:
            raise AssertionError(
                "License slide-over drawer must render a compact leaf WCAG-AA status pill containing both "
                "visible <svg> icon and standalone status text"
            )
        if any(REVOKED_EXACT_RE.match(p["text"]) for p in pre_pills):
            raise AssertionError(
                f"Target revoke license must NOT already be revoked before clicking Revoke: {pre_pills}"
            )
        details["wcagPillVerified"] = True
        details["revokePreStatusNotRevoked"] = True
        details["revokePreStatus"] = pre_pills[0]["text"]

        # Scoped Revoke action strictly inside drawer
        revoke_resp_count_before = len(revoke_responses)
        revoke_btn = _first_visible(
            [
                drawer.locator("button[data-testid*='revoke']"),
                drawer.get_by_role("button", name=re.compile(r"revoke|iptal", re.I)),
            ],
            timeout_ms=6_000,
        )
        dialogs_before_revoke = page.locator("[role='dialog']").filter(visible=True).count()
        revoke_btn.click()
        page.wait_for_timeout(300)

        # Handle optional confirmation modal (alertdialog, new dialog, or inline confirm inside drawer)
        confirm_name_re = re.compile(r"confirm|yes|revoke|iptal|onayla", re.I)
        cancel_name_re = re.compile(r"cancel|close|vazge[çc]|kapat", re.I)

        def _click_confirm_in(container: Any, *, inline_only: bool = False) -> bool:
            btn_re = (
                re.compile(r"confirm.*revoke|yes.*revoke|confirm|onayla", re.I)
                if inline_only
                else confirm_name_re
            )
            btns = container.get_by_role("button", name=btn_re).filter(visible=True)
            chosen_btn = None
            for idx in range(btns.count()):
                btn = btns.nth(idx)
                label = (btn.inner_text() or btn.get_attribute("aria-label") or "").strip()
                if cancel_name_re.search(label):
                    continue
                chosen_btn = btn
                break
            if chosen_btn is None:
                return False
            inputs = container.locator("input:not([type='hidden']), textarea").filter(visible=True)
            if inputs.count() > 0:
                inputs.first.fill("Playwright E2E UI Revoke")
            chosen_btn.click()
            return True

        alertdialogs = page.locator("[role='alertdialog']").filter(visible=True)
        dialogs_now = page.locator("[role='dialog']").filter(visible=True)
        if alertdialogs.count() > 0:
            _click_confirm_in(alertdialogs.last)
        elif dialogs_now.count() > dialogs_before_revoke:
            _click_confirm_in(dialogs_now.last)
        elif drawer.is_visible():
            _click_confirm_in(drawer, inline_only=True)

        # Poll up to 8.0s for BOTH POST .../revoke HTTP 200 AND scoped leaf pill transition to revoked/iptal
        revoked_ui_confirmed = False
        revoked_http_confirmed = False
        last_post_pills: list[dict[str, Any]] = []
        revoke_deadline = time.monotonic() + 8.0
        while time.monotonic() < revoke_deadline:
            revoked_http_confirmed = any(
                r["status"] == 200 for r in revoke_responses[revoke_resp_count_before:]
            )
            if drawer.is_visible():
                last_post_pills = drawer.evaluate(LEAF_PILL_JS)
            else:
                updated_row = _find_target_license_row(
                    page,
                    revoke_last4=revoke_last4,
                    revoke_id=revoke_id,
                    license_last4=license_last4,
                    require_unrevoked=False,
                )
                last_post_pills = updated_row.evaluate(LEAF_PILL_JS)
            revoked_ui_confirmed = any(REVOKED_EXACT_RE.match(p["text"]) for p in last_post_pills)
            if revoked_http_confirmed and revoked_ui_confirmed:
                break
            page.wait_for_timeout(200)

        if not revoked_http_confirmed:
            raise AssertionError(
                f"Expected HTTP 200 from POST /api/v1/admin/licenses/.../revoke, saw: "
                f"{revoke_responses[revoke_resp_count_before:]}"
            )
        if not revoked_ui_confirmed:
            raise AssertionError(
                f"Target license status pill did not transition to revoked/iptal inside drawer or target row: "
                f"{last_post_pills}"
            )
        details["revokePostStatusRevoked"] = True

        # Close drawer if still visible before Step 6
        if drawer.is_visible():
            page.keyboard.press("Escape")
            page.wait_for_timeout(250)
        if drawer.is_visible():
            close_drawer_btns = drawer.get_by_role(
                "button",
                name=re.compile(r"close|done|kapat", re.I),
            ).filter(visible=True)
            if close_drawer_btns.count() > 0:
                close_drawer_btns.first.click()
        if drawer.is_visible():
            drawer.wait_for(state="hidden", timeout=5_000)
        steps["licensesGenerateDrawerRevoke"] = True

        # 6. Security Center / Audit Logs -> Verify Chain (Live HTTP 200 + Strict Positive & Negative Text Check)
        _open_nav_section(page, re.compile(r"security|audit|g[üu]venlik|denetim", re.I))

        audit_tabs = page.get_by_role("tab", name=re.compile(r"audit|chain|denetim|zincir", re.I)).filter(visible=True)
        if audit_tabs.count() > 0:
            audit_tabs.first.click()
            page.wait_for_timeout(300)

        verify_chain_btn = _first_visible(
            [
                page.locator("[data-testid='verify-audit-chain']"),
                page.get_by_role(
                    "button",
                    name=re.compile(r"verify.*chain|verify.*audit|verify|zinciri do[ğg]rula|do[ğg]rula", re.I),
                ),
            ],
            timeout_ms=8_000,
        )
        main_el = page.locator("main, [role='main']").first
        pre_status_snap: dict[str, list[str]] = main_el.evaluate(AUDIT_VERIFY_STATUS_JS)
        pre_dedicated_counts: Counter[str] = Counter(pre_status_snap.get("dedicated", []))
        pre_role_counts: Counter[str] = Counter(pre_status_snap.get("roles", []))
        pre_fallback_counts: Counter[str] = Counter(main_el.evaluate(AUDIT_FALLBACK_SCAN_JS))
        with page.expect_response(
            lambda r: "/api/v1/admin/audit-logs/verify" in r.url,
            timeout=10_000,
        ) as verify_resp_info:
            verify_chain_btn.click()
        verify_resp = verify_resp_info.value
        if verify_resp.status != 200:
            raise AssertionError(f"Audit Chain Verify endpoint returned HTTP {verify_resp.status}")
        details["auditVerifyHttp200"] = True

        verify_text = ""
        verify_deadline = time.monotonic() + 8.0
        while time.monotonic() < verify_deadline:
            status_snap: dict[str, list[str]] = main_el.evaluate(AUDIT_VERIFY_STATUS_JS)
            raw_dedicated = status_snap.get("dedicated", [])
            post_d_counts: Counter[str] = Counter(raw_dedicated)
            d_texts = list(dict.fromkeys(raw_dedicated))
            raw_roles = status_snap.get("roles", [])
            post_r_counts: Counter[str] = Counter(raw_roles)
            r_texts = [
                t
                for t in dict.fromkeys(raw_roles)
                if (AUDIT_POSITIVE_RE.search(t) or _has_audit_negative(t))
                and (
                    post_r_counts[t] > pre_role_counts[t]
                    or bool(re.search(r"chain|audit|z[iİ]nc[iİ]r|denet[iİ]m", t, re.I))
                )
            ]
            semantic_texts = list(dict.fromkeys([*d_texts, *r_texts]))
            if semantic_texts:
                verify_text = " | ".join(semantic_texts)
                has_clean_positive = bool(
                    AUDIT_POSITIVE_RE.search(verify_text) and not _has_audit_negative(verify_text)
                )
                has_new_negative = (
                    not AUDIT_POSITIVE_RE.search(verify_text)
                    and not AUDIT_IN_PROGRESS_RE.search(verify_text)
                    and (
                        any(
                            post_d_counts[t] > pre_dedicated_counts[t] and _has_audit_negative(t)
                            for t in d_texts
                        )
                        or any(
                            post_r_counts[t] > pre_role_counts[t] and _has_audit_negative(t)
                            for t in r_texts
                        )
                    )
                )
                if has_clean_positive or has_new_negative:
                    break

            if not semantic_texts or not _has_audit_negative(verify_text):
                post_fallback_texts: list[str] = main_el.evaluate(AUDIT_FALLBACK_SCAN_JS)
                post_counts: Counter[str] = Counter(post_fallback_texts)
                new_fallback = [t for t in post_fallback_texts if post_counts[t] > pre_fallback_counts[t]]
                if new_fallback:
                    verify_text = " | ".join(dict.fromkeys(new_fallback))
                    has_clean_fb_pos = bool(
                        AUDIT_POSITIVE_RE.search(verify_text) and not _has_audit_negative(verify_text)
                    )
                    has_pure_fb_neg = bool(
                        _has_audit_negative(verify_text)
                        and not AUDIT_POSITIVE_RE.search(verify_text)
                        and not AUDIT_IN_PROGRESS_RE.search(verify_text)
                    )
                    if has_clean_fb_pos or has_pure_fb_neg:
                        break
            page.wait_for_timeout(200)

        if not verify_text or not AUDIT_POSITIVE_RE.search(verify_text):
            raise AssertionError(
                f"Audit Chain Verify did not render positive integrity message inside <main>: {verify_text!r}"
            )
        if _has_audit_negative(verify_text):
            raise AssertionError(
                f"Audit Chain Verify rendered failure/broken text: {verify_text!r}"
            )

        bad_alerts: list[str] = main_el.evaluate(AUDIT_BAD_ALERTS_JS)
        if bad_alerts:
            raise AssertionError(f"Audit Chain Verify surfaced failure alert inside <main>: {bad_alerts}")
        details["auditVerifyPositive"] = True
        details["auditVerifyText"] = verify_text[:120]
        steps["auditChainVerify"] = True

        # 7. Dark/Light Theme Toggle & TR/EN Locale Toggle (Verify Real DOM Changes & Restore)
        theme_js = r"""() => ({
            cls: document.documentElement.className,
            attr: document.documentElement.getAttribute('data-theme') || '',
            bg: window.getComputedStyle(document.body).backgroundColor
        })"""
        theme_before = page.evaluate(theme_js)
        theme_btn = _first_visible(
            [
                page.locator("[data-testid='theme-toggle'], [data-theme-toggle]"),
                page.get_by_role("button", name=re.compile(r"theme|dark|light|mode|tema|karanl[ıi]k|ayd[ıi]nl[ıi]k", re.I)),
            ],
            timeout_ms=8_000,
        )
        theme_btn.click()
        page.wait_for_timeout(250)
        theme_after = page.evaluate(theme_js)
        if theme_after == theme_before:
            raise AssertionError(f"Theme toggle did not update DOM class/data-theme/background: {theme_before}")
        theme_btn.click()
        page.wait_for_timeout(250)
        theme_restored = page.evaluate(theme_js)
        if theme_restored != theme_before:
            raise AssertionError(
                f"Theme toggle did not restore original state: before={theme_before}, restored={theme_restored}"
            )

        locale_text_before = page.locator("aside, nav").first.inner_text()
        locale_btn = _first_visible(
            [
                page.locator("[data-testid='locale-toggle'], [data-testid='language-toggle'], [data-locale-toggle]"),
                page.get_by_role(
                    "button",
                    name=re.compile(r"^(tr|en)$|tr\s*[/]\s*en|en\s*[/]\s*tr|language|locale|dil|t[üu]rk[çc]e|english", re.I),
                ),
            ],
            timeout_ms=8_000,
        )
        locale_btn.click()
        page.wait_for_timeout(300)
        locale_text_after = page.locator("aside, nav").first.inner_text()
        if locale_text_after.strip() == locale_text_before.strip():
            raise AssertionError("TR/EN locale toggle did not translate visible navigation copy")
        locale_btn.click()
        page.wait_for_timeout(300)
        locale_text_restored = page.locator("aside, nav").first.inner_text()
        if locale_text_restored.strip() != locale_text_before.strip():
            raise AssertionError("TR/EN locale toggle did not restore original navigation copy")
        steps["themeAndLocaleToggles"] = True

        # 8. Live Web Crypto Ed25519 Signature Playground (Strict Inputs, Live Request, Excluded JSON/Labels, Valid -> Tampered)
        _open_nav_section(page, re.compile(r"playground|signature|ed25519|imza", re.I))
        main_el = page.locator("main, [role='main']").first

        # REQUIRE filling Product (select/combobox OR visible text input)
        product_selected = _select_form_choice(
            page,
            main_el,
            re.compile(r"product|[üu]r[üu]n", re.I),
            product_name,
            value_candidates=[product_slug, product_id],
            fallback_index=0,
            required=False,
        )
        if not product_selected:
            prod_input = None
            for cand in (
                main_el.locator("input[name*='product' i], input[data-testid*='product'], input[id*='product' i]").filter(visible=True),
                main_el.get_by_label(re.compile(r"product|[üu]r[üu]n", re.I)).filter(visible=True),
                main_el.locator("input[placeholder*='product' i], input[placeholder*='slug' i]").filter(visible=True),
            ):
                if cand.count() > 0:
                    tag = cand.first.evaluate("el => el.tagName.toUpperCase()")
                    if tag in ("INPUT", "TEXTAREA"):
                        prod_input = cand.first
                        break
            if prod_input is None:
                raise AssertionError("Playground Product control (select/combobox/input) not found inside <main>")
            prod_input.fill(product_slug)
            if prod_input.input_value() != product_slug:
                raise AssertionError(
                    f"Playground Product input value mismatch: expected {product_slug!r}, got {prod_input.input_value()!r}"
                )

        # REQUIRE filling License Key (playgroundLicense — guaranteed active)
        key_input = None
        for cand in (
            main_el.locator(
                "input[name*='license' i], input[name*='key' i], input[data-testid*='license'], input[data-testid*='key'], "
                "textarea[name*='license' i], textarea[name*='key' i]"
            ).filter(visible=True),
            main_el.get_by_label(re.compile(r"license\s*key|lisans\s*anahtar|\bkey\b", re.I)).filter(visible=True),
            main_el.locator(
                "input[placeholder*='key' i], input[placeholder*='XXXX' i], input[placeholder*='license' i], "
                "textarea[placeholder*='key' i], textarea[placeholder*='license' i]"
            ).filter(visible=True),
        ):
            if cand.count() > 0:
                tag = cand.first.evaluate("el => el.tagName.toUpperCase()")
                if tag in ("INPUT", "TEXTAREA"):
                    key_input = cand.first
                    break
        if key_input is None:
            raise AssertionError("Playground License Key input/textarea not found inside <main>")
        key_input.fill(license_key)
        if key_input.input_value() != license_key:
            raise AssertionError(
                f"Playground License Key input value mismatch: expected {license_key!r}, got {key_input.input_value()!r}"
            )

        run_playground_btn = _first_visible(
            [
                main_el.locator("[data-testid='playground-run']"),
                main_el.locator("button[data-testid*='validate']"),
                main_el.locator("button[data-testid*='verify']"),
                main_el.get_by_role(
                    "button",
                    name=re.compile(r"validate|verify|send|run|execute|test|do[ğg]rula|[çc]al[ıi][şs]t[ıi]r", re.I),
                ),
                main_el.locator("button[type='submit']"),
            ],
            timeout_ms=8_000,
        )
        with page.expect_response(
            lambda r: "/api/v1/client/validate" in r.url and r.request.method == "POST",
            timeout=12_000,
        ) as val_resp_info:
            run_playground_btn.click()
        val_resp = val_resp_info.value
        if val_resp.status != 200:
            raise AssertionError(f"Playground POST /api/v1/client/validate returned HTTP {val_resp.status}, expected 200")
        if not val_resp.headers.get("x-license-signature"):
            raise AssertionError("Playground POST /api/v1/client/validate response missing X-License-Signature header")
        details["playgroundValidateHttp200"] = True

        # Pre-Tamper Verification (poll up to 8.0s; strictly excludes <pre>/<code>/<label>/toggle copy)
        pre_sig_status: dict[str, Any] = {}
        pre_verified = False
        pre_deadline = time.monotonic() + 8.0
        while time.monotonic() < pre_deadline:
            pre_sig_status = _inspect_signature_status(page)
            dedicated = pre_sig_status.get("dedicated", [])
            valid_matches = pre_sig_status.get("validMatches", [])
            tampered_matches = pre_sig_status.get("tamperedMatches", [])
            has_artifacts = bool(pre_sig_status.get("hasCryptoArtifacts"))

            if dedicated:
                if any(_is_dedicated_valid(e) for e in dedicated) and not any(_is_dedicated_tampered(e) for e in dedicated):
                    pre_verified = True
                    break
            elif len(valid_matches) >= 1 and len(tampered_matches) == 0 and has_artifacts:
                pre_verified = True
                break
            page.wait_for_timeout(200)

        if not pre_verified:
            raise AssertionError(
                f"Playground did not render authentic Web Crypto Ed25519 VALID signature verification: {pre_sig_status}"
            )
        details["playgroundValidSignatureVerified"] = True

        before_valid_entries = pre_sig_status.get("validMatches", [])
        before_scoped = {m["text"] for m in before_valid_entries if m.get("sigContext")}
        before_sig_texts = before_scoped if before_scoped else {m["text"] for m in before_valid_entries}

        # Toggle Tamper Simulation & Assert Valid -> Tampered Flip
        tamper_ctrl = _first_visible(
            [
                main_el.locator("[data-testid='playground-tamper-toggle']"),
                main_el.locator(
                    "[role='switch'][data-testid*='tamper'], [role='checkbox'][data-testid*='tamper'], "
                    "input[data-testid*='tamper'], button[data-testid*='tamper']"
                ),
                main_el.get_by_role("switch", name=re.compile(r"tamper|corrupt|mutate|boz|manip", re.I)),
                main_el.get_by_role("checkbox", name=re.compile(r"tamper|corrupt|mutate|boz|manip", re.I)),
                main_el.get_by_role("button", name=re.compile(r"tamper|corrupt|mutate|boz|manip", re.I)),
                main_el.locator("label[data-testid*='tamper']"),
                main_el.get_by_label(re.compile(r"tamper|corrupt|mutate|boz|manip", re.I)),
            ],
            timeout_ms=8_000,
        )
        tamper_ctrl.click()

        def _check_tampered_flip(st: dict[str, Any]) -> bool:
            ded = st.get("dedicated", [])
            val_m = st.get("validMatches", [])
            tamp_m = st.get("tamperedMatches", [])
            has_tampered = any(_is_dedicated_tampered(e) for e in ded) or len(tamp_m) >= 1
            if not has_tampered:
                return False
            if ded:
                return not any(_is_dedicated_valid(e) for e in ded)
            after_scoped = {m["text"] for m in val_m if m.get("sigContext")}
            if after_scoped:
                return False
            after_all = {m["text"] for m in val_m}
            if before_sig_texts and before_sig_texts.issubset(after_all):
                return False
            return True

        tamper_verified = False
        post_sig_status: dict[str, Any] = {}
        tamp_deadline_1 = time.monotonic() + 4.0
        while time.monotonic() < tamp_deadline_1:
            post_sig_status = _inspect_signature_status(page)
            if _check_tampered_flip(post_sig_status):
                tamper_verified = True
                break
            page.wait_for_timeout(200)

        if not tamper_verified:
            run_playground_btn.click()
            tamp_deadline_2 = time.monotonic() + 8.0
            while time.monotonic() < tamp_deadline_2:
                post_sig_status = _inspect_signature_status(page)
                if _check_tampered_flip(post_sig_status):
                    tamper_verified = True
                    break
                page.wait_for_timeout(200)

        if not tamper_verified:
            raise AssertionError(
                f"Playground tamper simulation did not flip signature status from VALID to TAMPERED/INVALID.\n"
                f"before={pre_sig_status}\nafter={post_sig_status}"
            )
        details["playgroundTamperDetected"] = True
        steps["ed25519PlaygroundValidAndTamper"] = True

        # 9. Full 4-Viewport Responsive Sweep (1440x900, 1280x720, 768x1024, 390x844 + Strict Mobile Sheet)
        _open_nav_section(page, re.compile(r"overview|dashboard|genel bak[ıi][şs]", re.I))

        for vw, vh in [(1440, 900), (1280, 720), (768, 1024), (390, 844)]:
            metrics = audit.assert_no_horizontal_overflow(page, vw, vh)
            key = f"{vw}x{vh}"
            viewports_result[key] = dict(metrics)
            if vw == 390:
                wide_docked_sidebar = page.evaluate(
                    r"""() => {
                        for (const el of document.querySelectorAll('aside')) {
                            if (el.closest('[role="dialog"]')) continue;
                            const s = window.getComputedStyle(el);
                            if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity || '1') === 0) continue;
                            const r = el.getBoundingClientRect();
                            if (r.width >= 160 && r.right > 0 && r.left < 390) {
                                return { width: r.width, left: r.left, right: r.right };
                            }
                        }
                        return null;
                    }"""
                )
                if wide_docked_sidebar is not None:
                    raise AssertionError(
                        f"Mobile 390x844 viewport still displays wide docked desktop <aside>: {wide_docked_sidebar}"
                    )

                mobile_menu_btn = _first_visible(
                    [
                        page.locator("[data-testid='mobile-menu-trigger']"),
                        page.locator(
                            "button[data-testid*='mobile-menu'], button[data-testid*='mobile-nav'], button[data-testid*='sidebar-mobile']"
                        ),
                        page.get_by_role(
                            "button",
                            name=re.compile(r"(open\s*)?(menu|nav(?:igation)?|sidebar|drawer|men[üu]|kenar)", re.I),
                        ),
                        page.locator(
                            "button[aria-label*='menu' i], button[aria-label*='nav' i], button[aria-label*='sidebar' i], "
                            "button[aria-label*='menü' i], button[aria-label*='drawer' i]"
                        ),
                    ],
                    timeout_ms=6_000,
                )
                trigger_label = mobile_menu_btn.evaluate(
                    "el => ((el.getAttribute('aria-label') || '') + ' ' + (el.innerText || '')).trim()"
                )
                if re.search(r"command|palette|search|⌘\s*k|ctrl\s*\+\s*k|\bara\b|komut", trigger_label, re.I):
                    raise AssertionError(
                        f"Mobile menu trigger matched Command Palette / Search instead of nav drawer: {trigger_label!r}"
                    )

                mobile_menu_btn.click()
                page.wait_for_timeout(350)

                mobile_sheet = _first_visible(
                    [
                        page.locator("[data-testid='mobile-nav-sheet']"),
                        page.locator(
                            "[role='dialog'][data-testid*='mobile-drawer'], "
                            "[role='dialog'][data-testid*='mobile-nav']"
                        ),
                        page.locator("[data-sheet][data-state='open']"),
                        page.get_by_role("dialog"),
                        page.locator("[role='dialog']"),
                        page.locator(
                            "[data-testid*='mobile-drawer']:not(button):not([data-testid*='trigger'])"
                            ":not([data-testid*='overlay']):not([data-testid*='backdrop'])"
                        ),
                    ],
                    timeout_ms=6_000,
                )
                sheet_info: dict[str, Any] = mobile_sheet.evaluate(MOBILE_SHEET_INSPECT_JS)
                if sheet_info.get("hasCmdk"):
                    raise AssertionError(
                        f"Mobile menu opened Command Palette (cmdk) instead of navigation Sheet: {sheet_info}"
                    )
                if int(sheet_info.get("navCount", 0)) < 3:
                    raise AssertionError(
                        f"Mobile navigation Sheet must render >= 3 visible nav links, got: {sheet_info}"
                    )

                sheet_metrics = audit.assert_no_horizontal_overflow(page, 390, 844)
                viewports_result[key]["mobileSheetScrollWidth"] = sheet_metrics["scrollWidth"]
                viewports_result[key]["mobileSheetNavCount"] = int(sheet_info["navCount"])
                viewports_result[key]["mobileSheetVerified"] = True

                page.keyboard.press("Escape")
                page.wait_for_timeout(250)
                if mobile_sheet.is_visible():
                    close_sheet_btns = mobile_sheet.get_by_role(
                        "button",
                        name=re.compile(r"close|kapat", re.I),
                    ).filter(visible=True)
                    if close_sheet_btns.count() > 0:
                        close_sheet_btns.first.click()
                        page.wait_for_timeout(250)
                if mobile_sheet.is_visible():
                    raise AssertionError("Mobile navigation Sheet did not close cleanly after Escape/close")

        steps["responsiveSweep"] = True

        # Final zero-storage-tokens & clean browser audit assertions
        audit.assert_no_storage_tokens(page, extra_secrets=extra_secrets)
        audit.assert_clean_audit()
        audit.emit_json({"steps": steps, "details": details, "viewports": viewports_result})

    return 0


if __name__ == "__main__":
    _state: dict[str, Any] = {}
    try:
        raise SystemExit(main(_state))
    except Exception as exc:
        emit_json_result(
            {
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
                "steps": _state.get("steps", {}),
                "details": _state.get("details", {}),
            }
        )
        print(f"s11_admin_ui_workflow.py failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
