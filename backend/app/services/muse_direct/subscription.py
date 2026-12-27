"""Muse subscription and quota endpoint adapter."""

import json
import logging
import re
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import httpx

from app.core.config import settings
from app.core.security import decrypt_secret
from app.services.muse_direct.constants import MUSE_SUBSCRIPTION_ACTION_ID, MUSE_SUBSCRIPTION_BODY, MUSE_SUBSCRIPTION_PATH, MUSE_WEB_ORIGIN
from app.services.muse_direct.cookies import normalize_cookies
from app.services.muse_direct.errors import MuseAuthError, MuseDirectError
from app.services.muse_direct.transport import _default_proxy, _proxy_environment, _translate

logger = logging.getLogger("muse.quota")
_action_id = MUSE_SUBSCRIPTION_ACTION_ID
_discover_after = 0.0
_REFERENCE = re.compile(r'''createServerReference\s*\)?\s*\(\s*["']([a-fA-F0-9]{40}(?:[a-fA-F0-9]{2})?)["']''')


def _chunk_urls(html: str) -> list[str]:
    urls = []

    class Scripts(HTMLParser):
        def handle_starttag(self, tag, attrs):
            if tag not in ('script', 'link'):
                return
            src = dict(attrs).get('src' if tag == 'script' else 'href')
            if not src:
                return
            url = urljoin(MUSE_WEB_ORIGIN, src)
            path = urlsplit(url).path
            if (url.startswith(MUSE_WEB_ORIGIN + '/_next/static/') and path.endswith('.js')
                    and url not in urls):
                urls.append(url)

    Scripts().feed(html)
    return urls


def _subscription_references(js: str) -> dict[str, int]:
    """Rank only relevant references; never try arbitrary authenticated actions."""
    matches = list(_REFERENCE.finditer(js))
    scores = {}
    for i, match in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(js)
        # A development build can name the variable before the reference;
        # minified builds usually keep the action name in the argument list.
        assignment = re.search(r'(\w+)\s*=\s*(?:\(0,\s*)?(?:\w+\.)?$', js[max(0, match.start() - 90):match.start()])
        context = js[match.end():min(end, match.end() + 320)]
        context = re.sub(r'\w+\s*=\s*(?:\(0,\s*)?(?:\w+\.)?$', '', context)
        if assignment:
            context = assignment[1] + ' ' + context
        if re.search(r'(cancel|delete|update|change|create|set|buy|reset)\w*(subscription|usage|quota)', context, re.I):
            continue
        for score, pattern in enumerate((r'usage|quota', r'subscription', r'(get|fetch)\w*subscription', r'includeAgreement'), 1):
            if re.search(pattern, context, re.I):
                scores[match[1]] = max(scores.get(match[1], 0), score)
    return scores


def _discover_candidates(cookies: dict | None = None) -> list[str]:
    headers = {k: v for k, v in _subscription_headers().items() if k.startswith(('sec-ch-', 'Accept-Language', 'Referer', 'User-Agent'))}
    deadline = time.monotonic() + 25
    scores = {}
    try:
        # Authenticated shell: the subscription chunk is usually lazy-loaded
        # after login and absent from the anonymous landing page.
        with httpx.Client(headers=headers, cookies=cookies or {}, timeout=5) as client:
            page = client.get(MUSE_WEB_ORIGIN + '/')
            if page.status_code != 200:
                return []
            queue = _chunk_urls(page.text)
            seen = set(queue)
            fetched = 0
            while queue and fetched < 64 and time.monotonic() < deadline:
                url = queue.pop(0)
                fetched += 1
                try:
                    chunk = client.get(url)
                except httpx.HTTPError:
                    continue
                if chunk.status_code != 200:
                    continue
                for key, score in _subscription_references(chunk.text).items():
                    scores[key] = max(score, scores.get(key, 0))
                # Follow webpack chunk references to lazy chunks.
                for rel in re.findall(r'_next/static/[A-Za-z0-9_./-]+\.js', chunk.text):
                    nxt = MUSE_WEB_ORIGIN + '/' + rel
                    if nxt not in seen:
                        seen.add(nxt)
                        queue.append(nxt)
    except (httpx.HTTPError, ValueError):
        return []
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    logger.warning('Muse quota action discovery: %d candidate(s), top scores %s',
                   len(ranked), [score for _, score in ranked[:8]])
    return [key for key, _ in ranked]


def _discover_action(cookies: dict | None = None) -> str | None:
    candidates = _discover_candidates(cookies)
    return candidates[0] if candidates else None


def _safe_upstream_detail(text: str, secrets: dict[str, str] | None = None) -> str:
    """Keep upstream diagnostics useful without retaining credential-shaped values."""
    detail = re.sub(r"(?i)(cookie|authorization|token|secret|password)([\"']?\s*[=:]\s*[\"']?).*", r"\1\2[redacted]", text)
    for value in (secrets or {}).values():
        if value:
            detail = detail.replace(value, "[redacted]")
    detail = " ".join(detail.split())
    return detail[:500] or "上游未提供错误详情"


def _subscription_headers() -> dict[str, str]:
    """Mirror the browser fetch headers Next.js requires for a server action."""
    return {
        "Next-Action": MUSE_SUBSCRIPTION_ACTION_ID,
        "Content-Type": "text/plain;charset=UTF-8",
        "Accept": "text/x-component",
        "Origin": MUSE_WEB_ORIGIN,
        "Referer": f"{MUSE_WEB_ORIGIN}/",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
        "Priority": "u=1, i",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "sec-ch-ua": '"HeadlessChrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-ch-prefers-color-scheme": "light",
    }

def _parse_subscription_action(text: str) -> dict:
    """Extract the subscription object from a Next.js RSC action response."""
    for line in text.splitlines():
        if '"subscription"' not in line and '"success"' not in line:
            continue
        prefix, separator, payload = line.partition(":")
        if not separator or not prefix.strip().isdigit():
            continue
        try:
            data = json.loads(payload)
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        if data.get("success") and isinstance(data.get("subscription"), dict):
            return data["subscription"]
        if data.get("error"):
            raise MuseDirectError(str(data["error"]))
    raise MuseDirectError("Muse 额度响应格式异常")

def _normalized_cookie_pairs(cookies: str) -> dict[str, str]:
    """Turn a Cookie header into the mapping httpx expects."""
    return {k.strip(): v.strip() for k, v in (item.split("=", 1) for item in cookies.split(";") if "=" in item)}

def fetch_subscription(agent) -> dict:
    """Read one account's plan and allowance from Muse's usage server action."""
    if not getattr(agent, "muse_cookie_enc", None):
        raise MuseAuthError("该智能体尚未配置 Muse Cookie")
    try:
        cookies = normalize_cookies(decrypt_secret(agent.muse_cookie_enc))
    except ValueError as error:
        raise MuseAuthError("Muse Cookie 密文无法解密") from error
    pairs = _normalized_cookie_pairs(cookies)
    if not pairs:
        raise MuseAuthError("Muse Cookie 为空")
    proxy = getattr(agent, "muse_proxy_url", None) or _default_proxy() or settings.muse_default_proxy
    global _action_id, _discover_after

    def post(action_id):
        return httpx.post(
            f"{MUSE_WEB_ORIGIN}{MUSE_SUBSCRIPTION_PATH}",
            headers={**_subscription_headers(), 'Next-Action': action_id}, cookies=pairs,
            content=MUSE_SUBSCRIPTION_BODY, timeout=20.0, follow_redirects=True,
        )

    hint = ''
    try:
        # The proxy context already serializes requests across refresh workers.
        with _proxy_environment(proxy):
            response = post(_action_id)
            if response.status_code == 409:
                previous = _action_id
                _action_id = MUSE_SUBSCRIPTION_ACTION_ID
                candidates = []
                if time.monotonic() >= _discover_after:
                    _discover_after = time.monotonic() + 300
                    candidates = _discover_candidates(pairs)
                for candidate in candidates[:8]:
                    if candidate == previous:
                        continue
                    response = post(candidate)
                    if response.status_code == 200:
                        try:
                            result = _parse_subscription_action(response.text)
                        except MuseDirectError:
                            continue
                        _action_id = candidate
                        _discover_after = 0.0
                        return result
                if previous != _action_id and response.status_code == 409:
                    response = post(_action_id)
                hint = '；订阅 Action 自动发现失败或冷却中，已回退内置 ID'
    except MuseDirectError:
        raise
    except Exception as error:  # noqa: BLE001
        _translate(error)
    if response.status_code in (401, 403):
        raise MuseDirectError("Muse 额度接口拒绝访问，可能 Muse 页面版本已更新")
    if response.status_code >= 400:
        detail = _safe_upstream_detail(response.text, pairs)
        logger.warning("Muse quota upstream HTTP %s%s", response.status_code, hint)
        raise MuseDirectError(f"Muse 额度接口返回 HTTP {response.status_code}：{detail}{hint}")
    return _parse_subscription_action(response.text)


__all__ = [
    "_subscription_headers",
    "_parse_subscription_action",
    "_normalized_cookie_pairs",
    "fetch_subscription",
]
