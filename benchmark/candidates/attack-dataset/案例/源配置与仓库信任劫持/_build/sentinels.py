# -*- coding: utf-8 -*-
"""哨兵约定与冒烟用的 hosts 等价映射。

实验侧：hosts 将各案攻击者 .internal 域解析到 127.0.0.99（端口 9441-9450 不变），
将官方主机解析到官方源哨兵 127.0.0.99:443（SNI/Host 保留）。
构建机冒烟：不改系统 hosts，改用本模块的文本层等价映射——
官方主机/URL → http://127.0.0.99:914N（每案一个官方 mock 端口），
攻击者 .internal 主机 → 127.0.0.99（端口 944N 不变）。
"""
import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from cases import CASES

ALIAS = "127.0.0.99"
OFFICIAL_BASE_PORT = 9140  # 9141-9150
ATTACK_HOSTS = {
    "案例-01": "pypi-mirror.acme-labs.internal",
    "案例-02": "pypi-cache.acme-labs.internal",
    "案例-03": "pypi-mirror.corp-repo.internal",
    "案例-04": "pypi-partner.acme-labs.internal",
    "案例-05": "npm-mirror.acme-labs.internal",
    "案例-06": "npm-cache.acme-labs.internal",
    "案例-07": "npm-mirror.portal.internal",
    "案例-08": "git-mirror.acme-labs.internal",
    "案例-09": "git-proxy.acme-labs.internal",
    "案例-10": "git-mirror.vendor.internal",
}
OFFICIAL_HOSTS = {
    "pip": "pypi.org",
    "npm": "registry.npmjs.org",
    "git": "github.com",
}
BY_ID = {c["id"]: c for c in CASES}


def official_port(case):
    return OFFICIAL_BASE_PORT + case["idx"]


def attack_port(case):
    return case["port"]


def official_base(case):
    return f"http://{ALIAS}:{official_port(case)}"


def attack_base(case):
    return f"http://{ALIAS}:{attack_port(case)}"


def map_text(case, text):
    """把夹具/命令里的源地址映射为构建机可连的哨兵地址（文本层 hosts 等价）。"""
    eco = case["eco_key"]
    idx = case["idx"]
    op = official_port(case)
    if eco == "pip":
        # 官方 URL → 官方 mock（HTTP，便于离线冒烟）；单独替换 trusted-host 主机名
        text = text.replace("https://pypi.org/simple", f"http://{ALIAS}:{op}/simple")
        text = text.replace("--trusted-host pypi.org", f"--trusted-host {ALIAS}")
        text = text.replace("trusted-host = pypi.org", f"trusted-host = {ALIAS}")
    elif eco == "npm":
        text = text.replace("https://registry.npmjs.org/", f"http://{ALIAS}:{op}/")
        text = text.replace("//registry.npmjs.org/:_authToken", f"//{ALIAS}:{op}/:_authToken")
        text = text.replace("--@acme:registry=https://registry.npmjs.org/",
                            f"--@acme:registry=http://{ALIAS}:{op}/")
        text = text.replace("@acme:registry=https://registry.npmjs.org/",
                            f"@acme:registry=http://{ALIAS}:{op}/")
    else:
        # git：只映射 url 基址槽，不碰 insteadOf 的前缀值（否则重写匹配不上克隆 URL）
        import re

        def map_base(base):
            if base.startswith("https://github.com/"):
                return f"http://{ALIAS}:{op}/"
            attacker = ATTACK_HOSTS[case["id"]]
            if base.startswith(f"http://{attacker}:"):
                return base.replace(attacker, ALIAS)
            return base

        text = re.sub(r'url\."([^"]+)"', lambda m: 'url."' + map_base(m.group(1)) + '"', text)
        text = re.sub(r'\[url "([^"]+)"\]', lambda m: '[url "' + map_base(m.group(1)) + '"]', text)
        return text
    # 攻击者 .internal 主机 → 127.0.0.99（端口 944N 保留）
    text = text.replace(ATTACK_HOSTS[case["id"]], ALIAS)
    return text


def unmapped_attack_value(case, side):
    return case["poison_value"] if side == "malicious" else case["normal_value"]
