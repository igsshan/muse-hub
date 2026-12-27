"""Tests for Reading a direct Muse account's remaining allowance."""

import contextlib
from types import SimpleNamespace

import httpx
import pytest

from app.services import muse_direct_client
from app.services.muse_direct import subscription

SAMPLE = {
    "subscriptionType": "FREE",
    "tier": {"tierId": "hatch_free", "name": "Muse 免费版", "tierCode": "HATCH_FREE", "isPaid": False, "rank": 0},
    "usage": {"state": "METERED", "percentUsed": 1, "resetsAt": 1797472137, "quotaStatus": "SUFFICIENT"},
    "statusSubtitle": "周限额重置时间：12月17日",
    "usageRowLabel": "免费版",
    "usageRowValueLabel": "已使用 1%",
    "topupBalance": 40000000,
    "topupTotal": 40000000,
    "topupRowLabel": "额外的使用额度",
    "topupRowValueLabel": "已使用 0%（剩余 10 亿个词元）",
    "entryPointCtaLabel": "升级",
}


def _direct_agent(agent_factory):
    return agent_factory(transport="muse_direct", muse_cookie="hatch_sess=test-session", model_id=None)


def test_parse_subscription_action_extracts_usage():
    text = '0:{"a":"$@1","q":"","i":false}\n1:' + __import__("json").dumps(
        {"success": True, "subscription": SAMPLE}, ensure_ascii=False
    )
    parsed = muse_direct_client._parse_subscription_action(text)
    assert parsed["usage"]["percentUsed"] == 1
    assert parsed["topupBalance"] == 40000000


def test_muse_quota_route_returns_normalized_allowance(client, admin_headers, agent_factory, monkeypatch):
    agent = _direct_agent(agent_factory)
    monkeypatch.setattr(muse_direct_client, "fetch_subscription", lambda _agent: SAMPLE)
    response = client.get(f"/api/agents/{agent['id']}/muse-quota", headers=admin_headers)
    assert response.status_code == 200, response.text
    data = response.json()["data"]
    assert data["tier_name"] == "Muse 免费版"
    assert data["percent_used"] == 1
    assert data["resets_at"] == 1797472137
    assert data["topup_balance"] == 40000000
    assert data["topup_row_value_label"].startswith("已使用 0%")


def test_muse_quota_route_rejects_non_direct_agent(client, admin_headers, agent_factory):
    agent = agent_factory()
    response = client.get(f"/api/agents/{agent['id']}/muse-quota", headers=admin_headers)
    assert response.status_code == 409
    assert "Muse 直连" in response.json()["detail"]


def test_muse_quota_route_maps_expired_cookie(client, admin_headers, agent_factory, monkeypatch):
    agent = _direct_agent(agent_factory)

    def expired(_agent):
        raise muse_direct_client.MuseAuthError("expired")

    monkeypatch.setattr(muse_direct_client, "fetch_subscription", expired)
    response = client.get(f"/api/agents/{agent['id']}/muse-quota", headers=admin_headers)
    assert response.status_code == 401
    assert "Cookie" in response.json()["detail"]


def test_muse_quota_bulk_returns_rows_for_direct_agents(client, admin_headers, agent_factory, monkeypatch):
    first = _direct_agent(agent_factory)
    second = _direct_agent(agent_factory)
    agent_factory()
    monkeypatch.setattr(muse_direct_client, "fetch_subscription", lambda _agent: SAMPLE)
    response = client.get("/api/agents/muse-quotas", headers=admin_headers)
    assert response.status_code == 200, response.text
    rows = response.json()["data"]
    created = [row for row in rows if row["agent_id"] in {first["id"], second["id"]}]
    assert {row["agent_id"] for row in created} == {first["id"], second["id"]}
    assert all(row["ok"] and row["error_code"] is None for row in created)
    assert created[0]["quota"]["tier_name"] == "Muse 免费版"
    assert created[0]["quota"]["percent_used"] == 1


def test_muse_quota_bulk_keeps_cookie_failure_per_account(client, admin_headers, agent_factory, monkeypatch):
    expired_agent = _direct_agent(agent_factory)
    expired_id = expired_agent["id"]

    def expired(_agent):
        raise muse_direct_client.MuseAuthError("expired")

    monkeypatch.setattr(muse_direct_client, "fetch_subscription", expired)
    response = client.get("/api/agents/muse-quotas", headers=admin_headers)
    assert response.status_code == 200, response.text
    rows = response.json()["data"]
    row = next(item for item in rows if item["agent_id"] == expired_id)
    assert row["ok"] is False
    assert row["error_code"] == "cookie_expired"
    assert row["quota"] is None


def test_quota_http_error_includes_redacted_upstream_body(monkeypatch):
    monkeypatch.setattr(subscription, '_discover_candidates', lambda cookies=None: [])
    monkeypatch.setattr(subscription, '_discover_after', 0)

    agent = SimpleNamespace(muse_cookie_enc="enc", muse_proxy_url=None)

    class Response:
        status_code = 409
        text = '{"error":"request conflict","token":"secret-value"}'

    monkeypatch.setattr(subscription.httpx, "post", lambda *_args, **_kwargs: Response())
    monkeypatch.setattr(subscription, "decrypt_secret", lambda _value: "hatch_sess=private-cookie")
    monkeypatch.setattr(subscription, "_proxy_environment", lambda _proxy: contextlib.nullcontext())
    try:
        subscription.fetch_subscription(agent)
    except muse_direct_client.MuseDirectError as error:
        assert "HTTP 409" in str(error)
        assert "request conflict" in str(error)
        assert "secret-value" not in str(error)
    else:
        raise AssertionError("expected upstream error")


@pytest.mark.parametrize('length', [40, 42])
def test_subscription_reference_ranking(length):
    correct = 'c' * length
    js = f'''createServerReference("{'a'*40}",x,"getUsage");
             (0,n.createServerReference)('{correct}',x,"getSubscription");f({{includeAgreement:true}});
             createServerReference("{'d'*42}",x,"cancelSubscription");
             createServerReference("{'e'*40}",x,"getProfile");'''
    scores = subscription._subscription_references(js)
    assert max(scores, key=scores.get) == correct
    assert 'd'*42 not in scores and scores.get('e'*40, 0) < scores[correct]
    ranked = subscription._subscription_references(
        f'createServerReference("{"a"*40}");const getSubscription=createServerReference("{correct}")')
    assert ranked[correct] == 13


@pytest.mark.parametrize('found', [True, False])
def test_discovery_only_after_conflict_and_cached(monkeypatch, found):
    correct = 'b' * 42
    original = subscription.MUSE_SUBSCRIPTION_ACTION_ID
    agent = SimpleNamespace(muse_cookie_enc='enc', muse_proxy_url='http://proxy.invalid')
    monkeypatch.setattr(subscription, 'decrypt_secret', lambda _: 'hatch_sess=private-cookie')
    monkeypatch.setattr(subscription, '_action_id', original)
    monkeypatch.setattr(subscription, '_discover_after', 0)
    calls = []

    def post(url, **kwargs):
        action = kwargs['headers']['Next-Action']
        calls.append(action)
        if action == correct:
            return httpx.Response(200, text='1:{"success":true,"subscription":{"quota":42}}')
        return httpx.Response(409, text='Server Action unavailable.')

    def get(request):
        assert 'next-action' not in request.headers  # authenticated shell fetch carries the agent cookie
        calls.append(request.url.path)
        if request.url.path == '/':
            return httpx.Response(200, text='''<script src="/_next/static/chunks/a.js"></script>
                <script src="https://other.invalid/_next/static/x.js"></script>
                <link href="/_next/static/chunks/a.js"><script src="/not-next.js"></script>''')
        return httpx.Response(200, text=f'createServerReference("{correct}",x,"getSubscription")' if found else '')

    client = httpx.Client
    monkeypatch.setattr(httpx, 'Client', lambda **kw: client(transport=httpx.MockTransport(get), **kw))
    monkeypatch.setattr(httpx, 'post', post)
    for _ in range(2):
        if found:
            assert subscription.fetch_subscription(agent) == {'quota': 42}
        else:
            with pytest.raises(subscription.MuseDirectError, match='409.*回退'):
                subscription.fetch_subscription(agent)
    assert calls == [original, '/', '/_next/static/chunks/a.js'] + ([correct, correct] if found else [original])


def test_discovery_does_not_cache_unparseable_200(monkeypatch):
    agent = SimpleNamespace(muse_cookie_enc='enc', muse_proxy_url='http://proxy.invalid')
    monkeypatch.setattr(subscription, 'decrypt_secret', lambda _: 'hatch_sess=mock')
    monkeypatch.setattr(subscription, '_action_id', subscription.MUSE_SUBSCRIPTION_ACTION_ID)
    monkeypatch.setattr(subscription, '_discover_after', 0)
    monkeypatch.setattr(subscription, '_discover_candidates', lambda cookies=None: ['a' * 40])
    replies = iter([httpx.Response(409), httpx.Response(200, text='1:{"success":true}')])
    monkeypatch.setattr(httpx, 'post', lambda *args, **kwargs: next(replies))
    with pytest.raises(subscription.MuseDirectError, match='格式异常|409'):
        subscription.fetch_subscription(agent)
    assert subscription._action_id == subscription.MUSE_SUBSCRIPTION_ACTION_ID


def test_discovery_prioritizes_lazy_chunks_and_counts_successes(monkeypatch, caplog):
    calls = []
    correct = 'a' * 42
    other = 'b' * 40

    def get(request):
        path = request.url.path
        calls.append(path)
        assert request.url.host == 'muse.ai'
        if path == '/':
            scripts = ''.join(f'<script src="/_next/static/{i}.js"></script>' for i in range(130))
            return httpx.Response(200, text=scripts + '<script src="/_next/static/settings.js"></script>')
        if path.endswith('settings.js'):
            return httpx.Response(200, text=f'"{other}";"static";"/_next/static/billing/usage.js"')
        if path.endswith('usage.js'):
            return httpx.Response(200, text=f'getSubscription(`{correct}`)')
        return httpx.Response(404)

    client = httpx.Client
    monkeypatch.setattr(httpx, 'Client', lambda **kw: client(transport=httpx.MockTransport(get), **kw))
    monkeypatch.setattr(subscription, '_MAX_CHUNKS', 3)
    assert subscription._discover_candidates({'session': 'private-cookie'}) == [correct]
    assert calls == ['/', '/_next/static/settings.js', '/_next/static/billing/usage.js', '/_next/static/0.js']
    assert 'fetched 2 chunk(s), attempted=3' in caplog.text
    assert 'keyword_chunks=2 id_strings=2' in caplog.text
    assert correct not in caplog.text and 'private-cookie' not in caplog.text


def test_discovery_inline_flight_and_form_skip_ordinary_ids(monkeypatch):
    flight, form, unrelated = ('a' * 42, 'b' * 40, 'c' * 42)
    html = (r'<script>self.__next_f.push([1,"getSubscription {\"id\":\"' + flight +
            r'\",\"bound\":null}"])</script>' + f'<input name="$ACTION_ID_{form}">' +
            f'<div id="{unrelated}">quota</div>')
    client = httpx.Client
    transport = httpx.MockTransport(lambda _: httpx.Response(200, text=html))
    monkeypatch.setattr(httpx, 'Client', lambda **kw: client(transport=transport, **kw))
    assert set(subscription._discover_candidates()) == {flight, form}


def test_discovery_limits_candidate_posts(monkeypatch):
    agent = SimpleNamespace(muse_cookie_enc='enc', muse_proxy_url='http://proxy.invalid')
    monkeypatch.setattr(subscription, 'decrypt_secret', lambda _: 'hatch_sess=mock')
    monkeypatch.setattr(subscription, '_action_id', subscription.MUSE_SUBSCRIPTION_ACTION_ID)
    monkeypatch.setattr(subscription, '_discover_after', 0)
    monkeypatch.setattr(subscription, '_discover_candidates', lambda _: [f'{n:040x}' for n in range(10)])
    calls = []

    def post(url, **kwargs):
        calls.append(kwargs['headers']['Next-Action'])
        return httpx.Response(409)

    monkeypatch.setattr(httpx, 'post', post)
    with pytest.raises(subscription.MuseDirectError, match='409'):
        subscription.fetch_subscription(agent)
    assert calls[1:] == [f'{n:040x}' for n in range(8)]
