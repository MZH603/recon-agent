"""报告真实性回归（来自 hubu.edu.cn 实扫对比暴露的误报）。

- 页面按字符集解码：GBK 站点标题不再是替换符，中文关键词指纹能匹配；
- 指纹「页面特征」只在本站内容上匹配：链接到别的系统 ≠ 本站运行该系统；
- 云存储候选桶名必须自带主域标签：通用名探测的是任意第三方的桶；
- L2 目录枚举剔除兜底页（任意路径都回同一页面的主机不得报出一串「可访问」）；
- dns_enum 的 NS 过滤兼容 DoH 的数字类型。
"""
import asyncio

from tools.builtin.cloud_enum import bucket_candidates
from tools.builtin.dir_enum import DirEnumTool
from tools.builtin.dns_enum import DnsEnumTool
from tools.builtin.fingerprint import _apply_body, strip_external_anchors
from tools.builtin.fingerprint_loader import get_signatures
from tools.builtin.webfetch import decode_body
from tools.base import ToolResult
from utils.config import Settings

GBK_TITLE = "<html><head><title>湖北大学电子邮件系统</title></head><body>邮件</body></html>"


# ---------- 字符集解码 ----------


def test_decode_body_honors_charset():
    assert decode_body(GBK_TITLE.encode("gbk")) == GBK_TITLE, "未声明charset的 GBK 页面"
    assert decode_body(GBK_TITLE.encode("gb2312"), "text/html; charset=gb2312") == GBK_TITLE
    utf8 = "<title>湖北大学</title>".encode("utf-8")
    assert decode_body(utf8, "text/html; charset=utf-8") == "<title>湖北大学</title>"
    # 响应被截断在多字节字符中间：按 UTF-8 解码并替换末尾，而不是误判成别的编码
    assert decode_body(utf8[:-1]).startswith("<title>湖北大")
    # 声明的 charset 与实际不符：声明解码失败后回退到真实编码
    assert decode_body(GBK_TITLE.encode("gbk"), "text/html; charset=utf-8") == GBK_TITLE
    # 都不是：退回历史行为（替换符），不抛异常
    assert decode_body(b"\xff\xfe\x00abc") == b"\xff\xfe\x00abc".decode("utf-8", errors="replace")


# ---------- 指纹：外部链接不是本站特征 ----------


def test_strip_external_anchors_keeps_only_same_host_links():
    hub = "www.hubu.edu.cn"
    page = ('<nav><a href="http://oa.hubu.edu.cn/seeyon/petitionLetter.do?mothed=index" title="">'
            '<span>办公系统</span></a>'
            '<a href="/xww/index.htm">新闻网</a>'
            '<a href="https://www.hubu.edu.cn/xsxx/a.zip">下载</a>'
            '<a href="//cdn.example.com/lib.js">CDN</a></nav>')
    out = strip_external_anchors(page, hub)
    assert "seeyon" not in out and "办公系统" not in out, "指向其他主机的整段链接被剔除"
    assert 'href="/xww/index.htm"' in out and "新闻网" in out
    assert 'href="https://www.hubu.edu.cn/xsxx/a.zip"' in out
    assert "cdn.example.com" not in out


def test_fingerprint_does_not_adopt_systems_the_page_links_to():
    sigs = get_signatures(Settings())
    linked = ('<title>湖北大学</title><a href="http://oa.hubu.edu.cn/seeyon/index.jsp">OA</a>')
    findings: dict = {}
    _apply_body(linked, findings, sigs, host="www.hubu.edu.cn")
    assert not any(v["name"] == "致远OA" for v in findings.values()), "链接到致远 ≠ 本站是致远"
    own = '<title>协同办公</title><script src="/seeyon/common/js/login.js"></script>'
    findings = {}
    _apply_body(own, findings, sigs, host="oa.hubu.edu.cn")
    assert findings["system"]["name"] == "致远OA", "本站资源里的特征仍然识别"
    # 未给 host：保持历史行为（不做链接剔除）
    findings = {}
    _apply_body(linked, findings, sigs)
    assert findings["system"]["name"] == "致远OA"


# ---------- 云存储候选 ----------


def test_bucket_candidates_must_carry_the_org_token():
    cands = bucket_candidates("hubu.edu.cn", 40, ["admin.hubu.edu.cn", "ai.hubu.edu.cn",
                                                   "api.hubu.edu.cn", "evil.com"])
    assert cands and all("hubu" in c for c in cands)
    for generic in ("admin", "ai-static", "api", "edu", "edu-cn", "edu-cn-static"):
        assert generic not in cands, f"通用名 {generic} 会探测到任意第三方的桶"
    assert cands[0] == "hubu", "主域派生名排最前，数量上限优先留给最可能是自有资产的候选"
    assert "admin-hubu" in cands and "ai-hubu-edu-cn" in cands, "子域按完整主机名派生"
    assert len(bucket_candidates("hubu.edu.cn", 10)) == 10


# ---------- 目录枚举：兜底页基线 ----------


def _dir_tool(monkeypatch, responses, default=(404, "<h1>Not Found</h1>")):
    """responses: URL 后缀 → (status, body)；未命中的 URL 返回 default。"""
    async def fake(fn, url, *args, **kwargs):
        for suffix, value in responses.items():
            if url.endswith(suffix):
                return value
        return default

    monkeypatch.setattr("tools.builtin.dir_enum.run_sync", fake)
    return DirEnumTool(Settings(), delay_range=(0, 0))


def test_dir_enum_suppresses_catch_all_hits(monkeypatch):
    """单页应用主机：任意路径都回同一页面，不得报成 /.env、/.git/HEAD 等「可访问」。"""
    shell = (200, "<html><div id=app></div></html>")
    tool = _dir_tool(monkeypatch, {}, default=shell)
    params = tool.params_model.model_validate({"target": "capp.example.com"})
    result = asyncio.run(tool.run(params))
    assert result.success and result.data["found"] == []
    assert result.data["soft_404_suppressed"], "被剔除的路径要留痕"
    assert any("兜底页基线" in e for e in result.evidence)


def test_dir_enum_keeps_real_hits_on_a_normal_site(monkeypatch):
    tool = _dir_tool(monkeypatch, {"/admin": (200, "<html>admin console</html>"),
                                   "/.git/HEAD": (200, "ref: refs/heads/main")})
    params = tool.params_model.model_validate({"target": "normal.example.com"})
    result = asyncio.run(tool.run(params))
    paths = {f["path"] for f in result.data["found"]}
    assert {"/admin", "/.git/HEAD"} <= {"/" + p.lstrip("/") for p in paths}
    assert result.data["soft_404_suppressed"] == []


# ---------- dns_enum：NS 类型 ----------


def test_dns_enum_ns_filter_accepts_doh_numeric_type(monkeypatch):
    from tools.builtin.dns_query import DNSQueryTool

    async def fake_run(self, params):
        return ToolResult(name="dns_query", success=True, data={"rtype": "NS", "records": [
            {"name": "example.com", "type": 2, "data": "dns1.example.com."},
            {"name": "example.com", "type": 1, "data": "192.0.2.1"}]})

    monkeypatch.setattr(DNSQueryTool, "run", fake_run)
    assert asyncio.run(DnsEnumTool(Settings())._query_ns("example.com")) == ["dns1.example.com."]
