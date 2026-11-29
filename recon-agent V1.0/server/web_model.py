"""模型接入管理（v1.2 Web 控制台「LLM API 接入」面板后端）。

能力：模型连接配置保存（合并进 config.yaml model 段）+ 单次连通性测试
（LLMService + connection_override，HARD：测试时临时清空 fallback，
防止主模型故障被 fallback 静默掩盖；独立 BudgetGuard，不影响会话预算）。
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import yaml

from utils.config import ModelConfig, Settings, get_settings
from utils.logger import audit

# 表单可编辑的 model 段字段（HARD：temperature 恒 0，不在可编辑列）
EDITABLE_FIELDS = ("name", "api_base", "api_key_env", "max_retries", "timeout", "fallback")


def model_info(settings: Settings) -> dict[str, Any]:
    """当前模型配置（HARD：api_key 只写不读——响应恒为 None/掩码）。"""
    m = settings.model
    return {
        "name": m.name,
        "provider": m.provider,
        "api_base": m.api_base or "",
        "api_key_env": m.api_key_env or "",
        "api_key_configured": bool(m.api_key),
        "temperature": m.temperature,
        "max_retries": m.max_retries,
        "timeout": m.timeout,
        "fallback": list(m.fallback or []),
        "custom_endpoints_count": len(m.custom_endpoints or []),
        "env_overrides": {
            "RECON_MODEL": bool(__import__("os").environ.get("RECON_MODEL")),
            "RECON_API_BASE": bool(__import__("os").environ.get("RECON_API_BASE")),
            "RECON_API_KEY": bool(__import__("os").environ.get("RECON_API_KEY")),
        },
        "editable_fields": list(EDITABLE_FIELDS),
    }


def save_model_form(settings: Settings, form: dict[str, Any]) -> dict[str, Any]:
    """表单字段合并进 config.yaml 的 model 段（safe_load→更新→校验→写盘）。

    注意：写盘采用 yaml.safe_dump 整文件重写——原文注释会丢失，精细编辑请用
    配置管理面板的 YAML 原文编辑器。
    """
    path = Path("config.yaml")
    data: dict = {}
    if path.exists():
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    model_data = dict(data.get("model") or {})
    name = str(form.get("name") or "").strip()
    if name:
        model_data["name"] = name
    if "api_base" in form:
        base = str(form.get("api_base") or "").strip().rstrip("/")
        if base:
            model_data["api_base"] = base
        else:
            model_data.pop("api_base", None)
    if "api_key_env" in form:
        env_name = str(form.get("api_key_env") or "").strip()
        if env_name:
            model_data["api_key_env"] = env_name
        else:
            model_data.pop("api_key_env", None)
    api_key = str(form.get("api_key") or "")
    if api_key:  # HARD：api_key 只写不读——空值不覆盖既有配置
        model_data["api_key"] = api_key
    for field, key in (("max_retries", "max_retries"), ("timeout", "timeout")):
        raw = form.get(field)
        if raw is None or raw == "":
            continue
        try:
            model_data[key] = int(raw)
        except (TypeError, ValueError):
            return {"ok": False, "error": f"{key} 必须是整数（收到 {raw!r}）；未保存"}
    if "fallback" in form:
        fallback = [s.strip() for s in str(form.get("fallback") or "").split(",") if s.strip()]
        if fallback:
            model_data["fallback"] = fallback
        else:
            model_data.pop("fallback", None)
    # 校验（失败拒绝写盘）
    probe = Settings(**{k: v for k, v in data.items() if k != "model"})
    probe.model = ModelConfig(**model_data)
    data["model"] = model_data
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False),
                    encoding="utf-8", newline="")
    audit("web_model_save", {"name": model_data.get("name", ""),
                             "api_key_written": bool(api_key)})
    return {"ok": True, "name": model_data.get("name", ""),
            "message": "已保存；点「重载配置」后对后续扫描/会话生效（api_key 已写入，不再回显）"}


async def test_connection(settings: Settings, form: dict[str, Any]) -> dict[str, Any]:
    """单次连通性测试（HARD：临时清空 fallback，主模型故障不被掩盖）。

    form 可覆盖 name/api_base/api_key/api_key_env；api_key 缺省用已配置值。
    """
    from pydantic import SecretStr

    test_settings = settings.model_copy(deep=True)
    m = test_settings.model
    name = str(form.get("name") or "").strip() or m.name
    api_base = str(form.get("api_base") or "").strip() or m.api_base
    api_key_raw = str(form.get("api_key") or "").strip()
    api_key = SecretStr(api_key_raw) if api_key_raw else m.api_key
    api_key_env = str(form.get("api_key_env") or "").strip() or m.api_key_env
    test_settings.model = m.model_copy(update={
        "name": name, "api_base": api_base or None, "api_key": api_key,
        "api_key_env": api_key_env or None, "max_retries": 0,
        "timeout": int(form.get("timeout") or min(m.timeout, 60)),
        "fallback": [],  # HARD：屏蔽 fallback，测试的就是你配的模型
    })
    from model.base import ModelUnavailable
    from model.registry import ModelSpec
    from model.service import LLMService

    spec = ModelSpec(model=name, api_base=api_base or None,
                     api_key_env=api_key_env or None,
                     api_key=SecretStr(api_key_raw) if api_key_raw else None)
    svc = LLMService(test_settings, connection_override=spec)
    started = time.monotonic()
    try:
        resp = await svc.complete([{"role": "user", "content": "ping"}])
    except ModelUnavailable as exc:
        audit("web_model_test", {"ok": False, "name": name})
        return {"ok": False, "error": f"模型 {name} 不可达: {exc}"[:300],
                "name": name}
    except Exception as exc:  # noqa: BLE001 —— 显式失败
        return {"ok": False, "error": f"测试失败: {exc}"[:300], "name": name}
    latency = round((time.monotonic() - started) * 1000, 1)
    usage = resp.token_usage or {}
    audit("web_model_test", {"ok": True, "name": name,
                             "responded_as": resp.model, "latency_ms": latency})
    return {
        "ok": True, "name": name, "responded_as": resp.model,
        "latency_ms": latency,
        "usage": {"input": usage.get("input"), "output": usage.get("output"),
                  "cost": usage.get("cost"), "cost_known": usage.get("cost_known")},
        "content_preview": (resp.content or "")[:120],
    }
