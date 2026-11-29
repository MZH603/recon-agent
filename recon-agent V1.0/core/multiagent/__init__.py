"""多 Agent 并发编排（v1.2）：确定性角色 agent 池 + 状态单写者漏斗。

串行回退路径保留在 scripts/full_scan.run_serial；本包在默认路径下接管级联编排。
"""
from core.multiagent.coordinator import ScanCoordinator

__all__ = ["ScanCoordinator"]
