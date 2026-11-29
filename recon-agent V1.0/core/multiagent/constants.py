"""级联扫描共享常量（v1.2：串行路径与多 agent 编排路径共用单一来源）。"""

# L1 隐蔽端口段端口面（HARD：仅 TCP Connect；nmap enforce_stealth 强制限速）
MAIN_PORTS = "80,443,22,8080,8443,3389,3306,5432,6379,9929,31337"
# L2 定向路径枚举基础路径表
SUB_PATHS = ["/admin", "/login", "/api", "/.env", "/.git/HEAD", "/robots.txt",
             "/actuator", "/swagger-ui.html", "/adminer.php", "/wp-login.php",
             "/console", "/docs"]

# L2 沙箱链路自检：纯计算脚本（沙箱 HARD 禁止一切网络/文件/子进程导入，
# 安全响应头信息由 deep_fingerprint 卡片的「安全头」字段提供）。
SANDBOX_SELFTEST = '''"""沙箱自检：纯计算验证三层沙箱执行链路（无网络/无文件/无受限导入）。"""
import math
import platform
print("sandbox-ok", math.gcd(1071, 462), platform.python_version())
'''
