"""template_verify 工具测试：模板加载/匹配器判定/结构校验/端到端运行（桩网络）。"""
import asyncio

import pytest

from tools.builtin.template_verify import (TemplateSpec, TemplateVerifyTool,
                                           evaluate_matchers, load_templates)
from utils.config import Settings


def test_load_templates_builtin_presets():
    """内置 3 个预置模板可加载且结构合法。"""
    templates, errors = load_templates()
    assert not errors, f"内置模板存在结构错误: {errors}"
    assert {"spring-actuator-exposure", "swagger-ui-exposure",
            "druid-console-exposure"} <= set(templates)


def test_evaluate_matchers_status_word_regex():
    from tools.builtin.template_verify import MatcherSpec

    m = [MatcherSpec(type="status", status=200),
         MatcherSpec(type="word", words=["_links", "self"], condition="and")]
    ok, hits = evaluate_matchers(m, 200, '{"_links": {"self": {}}}', "")
    assert ok and len(hits) == 2
    ok, _ = evaluate_matchers(m, 200, '{"other": 1}', "")      # word 缺失
    assert not ok
    ok, _ = evaluate_matchers(m, 403, '{"_links": {}}', "")    # 状态不符
    assert not ok
    ok, _ = evaluate_matchers(m, 0, "", "")                    # 连接层失败 ≠ 发现（HARD）
    assert not ok
    # or 条件
    m_or = [MatcherSpec(type="word", words=["swagger", "openapi"], condition="or")]
    ok, _ = evaluate_matchers(m_or, 200, "contains OPENAPI", "")
    assert ok
    # regex
    m_re = [MatcherSpec(type="status", status=200),
            MatcherSpec(type="regex", pattern=r"Druid Stat")]
    ok, hits = evaluate_matchers(m_re, 200, "welcome Druid Stat Index", "")
    assert ok and any("regex" in h for h in hits)
    # headers part
    m_h = [MatcherSpec(type="word", part="headers", words=["nginx"], condition="and")]
    ok, _ = evaluate_matchers(m_h, 200, "", "Server: nginx/1.24")
    assert ok


def test_template_spec_rejects_query_in_path():
    """HARD：模板 path 不允许查询串（防模板夹带参数注入面）。"""
    with pytest.raises(Exception):
        TemplateSpec.model_validate({
            "id": "evil", "name": "evil", "severity": "low", "method": "GET",
            "path": "/admin?cmd=1", "matchers": [{"type": "status", "status": 200}]})


def test_run_matched_and_unmatched(monkeypatch):
    """端到端（桩网络）：命中判 candidate；未命中为阴性证据。"""
    import tools.builtin.template_verify as tv

    calls = {"n": 0}

    async def fake_run_sync(fn, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:  # https 探测
            return 200, {"Server": "test"}, '{"_links": {"self": {"href": "/"}}}'
        return 0, {}, ""

    monkeypatch.setattr(tv, "run_sync", fake_run_sync)
    tool = TemplateVerifyTool(Settings())
    result = asyncio.run(tool.run(tv.TemplateVerifyParams(
        target="example.com", template="spring-actuator-exposure")))
    assert result.success and result.data["matched"]
    assert result.data["severity"] == "high"
    assert "候选" in result.data["note"]

    calls["n"] = 0
    async def fake_run_sync_miss(fn, *args, **kwargs):
        return 403, {}, "denied"
    monkeypatch.setattr(tv, "run_sync", fake_run_sync_miss)
    result = asyncio.run(tool.run(tv.TemplateVerifyParams(
        target="example.com", template="spring-actuator-exposure")))
    assert result.success and not result.data["matched"]
    assert "阴性" in result.data["note"]


def test_run_unknown_template():
    tool = TemplateVerifyTool(Settings())
    result = asyncio.run(tool.run(tv_params("no-such-template")))
    assert not result.success and "可用" in result.error


def tv_params(template):
    from tools.builtin.template_verify import TemplateVerifyParams

    return TemplateVerifyParams(target="example.com", template=template)
