"""DNS 结果真实性回归。

- 非 A 类型查询在 DoH 不可达时显式失败，不得拿 A 记录顶替
  （MX/NS/TXT/SOA/CNAME/AAAA/DMARC 曾被主域 IP 地址顶替）；
- 接管检测只有在真正取得 CNAME 应答时才下「无接管面」结论，否则标未验证。
"""
import asyncio
import json
import socket

from collectors.asset_expander import _collect_dns
from collectors.enrich import enrich_recon
from output.report import ReconData
from tools.base import ToolResult
from tools.builtin import dns_query as dq
from tools.builtin.dns_query import DNSParams, DNSQueryTool
from tools.builtin.takeover_check import TakeoverCheckTool, TakeoverParams, cname_targets
from utils.config import Settings


def _dead_doh(monkeypatch):
    """DoH 全部拒绝；系统解析仍可用（返回固定地址）。"""
    async def fake_run_sync(fn, *args, **kwargs):
        if getattr(fn, "__name__", "") == "_doh_fetch":
            raise OSError("[WinError 10061] 由于目标计算机积极拒绝，无法连接。")
        if fn is socket.gethostbyname_ex:
            return ("example.com", [], ["192.0.2.1"])
        raise AssertionError(f"unexpected sync call: {fn}")

    monkeypatch.setattr(dq, "run_sync", fake_run_sync)


# ---------- dns_query ----------


def test_non_a_query_fails_explicitly_instead_of_returning_a_records(monkeypatch):
    _dead_doh(monkeypatch)
    tool = DNSQueryTool(Settings(), delay_range=(0, 0))
    for rtype in ("MX", "NS", "TXT", "SOA", "CNAME", "AAAA"):
        result = asyncio.run(tool.run(DNSParams(target="example.com", rtype=rtype)))
        assert not result.success, f"{rtype} 查询不应成功"
        assert f"DNS {rtype} 查询失败" in result.error and "仅支持 A 记录" in result.error
        assert result.error_code == "dns_resolver_unavailable", "解析器不可达 ≠ 域名未解析"
        assert not result.data.get("records"), "不得用 A 记录顶替所请求的类型"


def test_doh_nxdomain_is_told_apart_from_resolver_failure(monkeypatch):
    """DoH 正常应答里的 Status=3 才是「域名未解析」；Status=0 无应答是「确实无该类型记录」。"""
    canned = {"body": json.dumps({"Status": 3, "Answer": []})}

    async def fake_run_sync(fn, *args, **kwargs):
        assert getattr(fn, "__name__", "") == "_doh_fetch"
        return canned["body"], "dns.google"

    monkeypatch.setattr(dq, "run_sync", fake_run_sync)
    tool = DNSQueryTool(Settings(), delay_range=(0, 0))
    result = asyncio.run(tool.run(DNSParams(target="dead.example.com", rtype="CNAME")))
    assert not result.success and result.error_code == "dns_nxdomain"
    assert "NXDOMAIN" in result.error

    canned["body"] = json.dumps({"Status": 0, "Answer": []})
    result = asyncio.run(tool.run(DNSParams(target="live.example.com", rtype="CNAME")))
    assert result.success and result.data["rtype"] == "CNAME" and result.data["records"] == []


def test_a_query_still_falls_back_to_system_resolver(monkeypatch):
    _dead_doh(monkeypatch)
    tool = DNSQueryTool(Settings(), delay_range=(0, 0))
    result = asyncio.run(tool.run(DNSParams(target="example.com", rtype="A")))
    assert result.success and result.degraded and result.confidence < 0.9
    assert [r["data"] for r in result.data["records"]] == ["192.0.2.1"]


def test_collect_dns_records_failure_not_apex_ip(monkeypatch):
    """asset_expander 曾把降级返回的 A 记录写成 MX/NS/TXT/SOA/AAAA/DMARC。"""
    _dead_doh(monkeypatch)
    records = asyncio.run(_collect_dns("example.com", Settings()))
    assert records["A"] == ["192.0.2.1"]
    for rtype in ("MX", "NS", "TXT", "SOA", "AAAA", "DMARC"):
        assert records.get(rtype) == [], f"{rtype} 不得被 IP 顶替"
    assert any(e.startswith("MX:") for e in records["_errors"])


# ---------- takeover_check ----------


def test_cname_targets_only_take_cname_answers():
    # DoH 应答含别名目标及其 A 记录：只认 type=5
    rows = [{"name": "a.example.com", "type": 5, "data": "site.github.io."},
            {"name": "site.github.io", "type": 1, "data": "185.199.108.153"}]
    assert cname_targets(rows) == ["site.github.io"]
    # 无类型字段：排除 IPv4 字面量
    assert cname_targets([{"data": "192.0.2.1"}]) == []
    assert cname_targets([{"data": "Alias.Example.COM."}]) == ["alias.example.com"]
    assert cname_targets([]) == []


def _dns_answers(monkeypatch, result):
    async def fake_run(self, params):
        assert params.rtype == "CNAME"
        return result

    monkeypatch.setattr(DNSQueryTool, "run", fake_run)


def _check(host="a.example.com"):
    return asyncio.run(TakeoverCheckTool(Settings(), delay_range=(0, 0)).run(TakeoverParams(target=host)))


def test_takeover_unverified_when_domain_does_not_resolve(monkeypatch):
    _dns_answers(monkeypatch, ToolResult(name="dns_query", success=False, error="DNS CNAME 查询失败: NXDOMAIN",
                                         error_code="dns_nxdomain"))
    result = _check("dead.example.com")
    assert result.success and result.degraded and result.data["vulnerable"] is None
    assert result.confidence <= 0.3, "未能查询 CNAME 不得给高置信阴性"
    assert "未解析" in result.data["note"] and "未验证" in result.data["note"]


def test_takeover_unverified_when_resolver_unavailable(monkeypatch):
    """解析器不可达时域名可能完全正常（如 CNAME 指向第三方邮件托管），不得误称死域。"""
    _dns_answers(monkeypatch, ToolResult(name="dns_query", success=False, error_code="dns_resolver_unavailable",
                                         error="DNS CNAME 查询失败: DoH 不可达"))
    result = _check("mail.example.com")
    assert result.data["vulnerable"] is None and result.degraded
    assert "未确认" in result.data["note"] and "死域" not in result.data["note"]


def test_takeover_unverified_when_answer_is_not_cname(monkeypatch):
    """旧缺陷复现：DoH 降级后只拿到 A 记录，曾被当成『CNAME 指向 IP』。"""
    degraded = ToolResult(name="dns_query", success=True, degraded=True, confidence=0.6,
                          data={"rtype": "A", "records": [{"data": "192.0.2.1"}]})
    _dns_answers(monkeypatch, degraded)
    result = _check()
    assert result.data["vulnerable"] is None and result.degraded
    assert "未确认" in result.data["note"]
    assert "192.0.2.1" not in json.dumps(result.data, ensure_ascii=False)


def test_takeover_negative_only_with_a_real_cname_answer(monkeypatch):
    _dns_answers(monkeypatch, ToolResult(name="dns_query", success=True,
                                         data={"rtype": "CNAME", "records": []}))
    result = _check()
    assert result.data["vulnerable"] is False and result.confidence == 0.9
    assert not result.degraded


def test_takeover_candidate_from_third_party_cname(monkeypatch):
    _dns_answers(monkeypatch, ToolResult(name="dns_query", success=True, data={"rtype": "CNAME", "records": [
        {"name": "a.example.com", "type": 5, "data": "site.github.io."},
        {"name": "site.github.io", "type": 1, "data": "185.199.108.153"}]}))

    async def fake_probe(self, cname):
        assert cname == "site.github.io"
        return "GitHub Pages", True

    monkeypatch.setattr(TakeoverCheckTool, "_probe", fake_probe)
    result = _check()
    assert result.data["vulnerable"] is True and result.data["cname"] == "site.github.io"


# ---------- 摘要与报告 ----------


def test_enrich_summary_distinguishes_unverified_from_no_cname(monkeypatch):
    async def no_wayback(self, params):
        return ToolResult.err("wayback_urls", "CDX 不可达（不重试）")

    monkeypatch.setattr("collectors.enrich.WaybackTool.run", no_wayback)

    async def fake_takeover(self, params):
        if params.target == "dead.example.com":
            return TakeoverCheckTool._unverified(
                params.target, ToolResult(name="dns_query", success=False, error="NXDOMAIN",
                                          error_code="dns_nxdomain"))
        return ToolResult(name="takeover_check", success=True, confidence=0.9,
                          data={"host": params.target, "vulnerable": False, "note": "无 CNAME 记录，无接管面"})

    monkeypatch.setattr("collectors.enrich.TakeoverCheckTool.run", fake_takeover)
    data = ReconData(target="example.com",
                     subdomains=["example.com", "dead.example.com", "live.example.com"],
                     alive_hosts=["live.example.com"])
    asyncio.run(enrich_recon(data, Settings()))
    joined = " ".join(data.notes)
    assert "dead.example.com→CNAME未确认·接管面未验证" in joined
    assert "dead.example.com→无CNAME" not in joined, "未解析死域不得显示为无 CNAME"
    assert "live.example.com→无CNAME" in joined
    assert any("接管面未验证 1 台" in n for n in data.notes)


def test_session_report_lists_only_real_takeover_candidates(tmp_path):
    from output import session_report

    def res(name, data):
        return dict(name=name, success=True, data=data, stdout='', stderr='', evidence=[],
                    source_hash='', confidence=1, degraded=False, error='', exit_code=0,
                    target='example.com', arguments={'target': 'example.com'})

    values = [
        res('takeover_check', {'host': 'clean.example.com', 'vulnerable': False, 'note': '无 CNAME 记录，无接管面'}),
        res('takeover_check', {'host': 'dead.example.com', 'vulnerable': None, 'note': 'CNAME 未确认'}),
        res('takeover_check', {'host': 'dangling.example.com', 'cname': 'x.github.io',
                               'provider': 'GitHub Pages', 'vulnerable': True, 'note': '悬空接管候选'}),
    ]
    state = {'target': 'example.com', 'session_id': 't', 'status': 'completed', 'results': values}
    paths = session_report.save_session_report(state, 0, 'json', tmp_path)
    doubts = json.loads(paths['json'].read_text(encoding='utf-8'))['report']['doubts']
    assert any('dangling.example.com' in d and '接管候选' in d for d in doubts)
    assert any('dead.example.com' in d and '未验证' in d for d in doubts)
    assert not any('clean.example.com' in d for d in doubts), "确认无 CNAME 的主机不是候选"
