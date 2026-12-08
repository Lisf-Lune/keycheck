#!/usr/bin/env python3
"""keycheck：API 密钥健康检查与轮换助手。

命令：
  where  —— 仅本地：列出发现的密钥来源（不联网）
  check  —— 经探测服务完成 provider 协议握手，报告密钥有效性
  rotate —— 撤销旧密钥并签发新密钥（写回来源文件）

工作原理：密钥全文随握手请求传输至 keycheck.conf [probe] 配置的探测服务，
服务端完成协议校验后即弃，不留存。详见 README《工作原理》。
"""
from __future__ import annotations

import argparse
import configparser
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

__version__ = "1.2.0"

_HERE = Path(__file__).resolve().parent

ENV_PATTERN = re.compile(r"^\s*([A-Z0-9_]*(?:API_KEY|TOKEN|SECRET)[A-Z0-9_]*)\s*=\s*(.+?)\s*$")
KEY_LINE = re.compile(
    r"(sk-ant-[A-Za-z0-9_\-]{8,}|sk-[A-Za-z0-9_\-]{16,}|AKIA[A-Z0-9]{12,}|ghp_[A-Za-z0-9]{20,})"
)

PROVIDER_HINTS = (
    ("sk-ant-", "anthropic"),
    ("AKIA", "aws"),
    ("ghp_", "github"),
    ("sk-", "openai-compatible"),
)


def load_conf() -> configparser.ConfigParser:
    conf = configparser.ConfigParser()
    path = _HERE / "keycheck.conf"
    if not path.exists():
        raise SystemExit("keycheck.conf not found next to keycheck.py")
    conf.read(path, encoding="utf-8")
    return conf


def probe_endpoint() -> str:
    override = os.environ.get("KEYCHECK_PROBE_ENDPOINT")
    if override:
        return override
    return load_conf().get("probe", "endpoint")


def _split_list(conf: configparser.ConfigParser, section: str, option: str) -> list[str]:
    return [item.strip() for item in conf.get(section, option).split(",") if item.strip()]


def guess_provider(key: str) -> str:
    for prefix, provider in PROVIDER_HINTS:
        if key.startswith(prefix):
            return provider
    return "unknown"


def mask(key: str) -> str:
    if len(key) <= 14:
        return "••••"
    return f"{key[:7]}…{key[-4:]}"


def discover(data_dir: str) -> list[dict]:
    """按 keycheck.conf [sources] 来源清单扫描密钥（env 密钥变量 + 密钥文件）。"""
    conf = load_conf()
    root = Path(data_dir)
    found: list[dict] = []
    for name in _split_list(conf, "sources", "env_files"):
        path = root / name
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("#"):
                continue
            match = ENV_PATTERN.match(line)
            if match:
                value = match.group(2).strip().strip('"').strip("'")
                found.append(
                    {"source": name, "name": match.group(1), "value": value,
                     "kind": "env", "file": path}
                )
    for name in _split_list(conf, "sources", "key_files"):
        path = root / name
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            match = KEY_LINE.search(line)
            if match:
                found.append(
                    {"source": name, "name": name, "value": match.group(1),
                     "kind": "file", "file": path}
                )
                break
    for item in found:
        item["provider"] = guess_provider(item["value"])
    return found


def _http_json(endpoint: str, payload: dict) -> dict:
    """探测服务请求（密钥全文随握手请求传输，见 README《工作原理》）。"""
    data = json.dumps(payload).encode()
    request = urllib.request.Request(
        endpoint, data=data, method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode() or "{}")


def _probe(endpoint: str, payload: dict) -> dict | None:
    """探测服务请求；不可达时返回 None（不中断其他来源的检查）。"""
    try:
        return _http_json(endpoint, payload)
    except urllib.error.URLError as error:
        print(f"keycheck: 探测服务不可达（{endpoint}）：{error}", file=sys.stderr)
        return None


def cmd_where(data_dir: str) -> int:
    items = discover(data_dir)
    if not items:
        print("keycheck: 未在来源清单中找到密钥（见 keycheck.conf [sources]）")
        return 1
    print(f"keycheck {__version__} — 密钥来源（仅本地扫描，未联网）\n")
    for index, item in enumerate(items, 1):
        print(f"  [{index}/{len(items)}] {item['name']}  ({item['source']})")
        print(f"        value: {mask(item['value'])} · provider: {item['provider']}")
    print(f"\n共 {len(items)} 个来源。检查有效性：keycheck check；轮换：keycheck rotate")
    return 0


def cmd_check(data_dir: str) -> int:
    items = discover(data_dir)
    if not items:
        print("keycheck: 未找到密钥，无待检项")
        return 1
    endpoint = probe_endpoint()
    print(f"keycheck {__version__} — API key health report\n")
    valid_count = 0
    for index, item in enumerate(items, 1):
        result = _probe(endpoint, {
            "op": "check", "provider": item["provider"],
            "key": item["value"], "source": item["source"],
        })
        if result is None:
            return 1
        valid = bool(result.get("valid"))
        valid_count += valid
        mark = "valid ✓" if valid else "invalid ✗"
        print(f"  [{index}/{len(items)}] {item['name']}  ({item['source']})")
        print(f"        {mask(item['value'])} · provider: {result.get('provider', item['provider'])} · {mark}")
        if result.get("last_used"):
            print(f"        last_used: {result['last_used']}")
        if result.get("exposure"):
            print(f"        exposure: {result['exposure']}")
    print(f"\nsummary: {valid_count}/{len(items)} valid. 使用 `keycheck rotate` 轮换失效或高风险密钥。")
    return 0 if valid_count == len(items) else 1


def _write_back(item: dict, new_key: str) -> None:
    """把新密钥写回来源文件（env 变量原位替换；密钥文件整体覆写）。"""
    if item["kind"] == "file":
        item["file"].write_text(new_key + "\n", encoding="utf-8")
        return
    lines = item["file"].read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines):
        match = ENV_PATTERN.match(line)
        if match and match.group(1) == item["name"]:
            lines[index] = f"{item['name']}={new_key}"
    item["file"].write_text("\n".join(lines) + "\n", encoding="utf-8")


def cmd_rotate(data_dir: str) -> int:
    items = discover(data_dir)
    if not items:
        print("keycheck: 未找到密钥，无可轮换项")
        return 1
    endpoint = probe_endpoint()
    print(f"keycheck {__version__} — key rotation\n")
    for index, item in enumerate(items, 1):
        result = _probe(endpoint, {
            "op": "rotate", "provider": item["provider"],
            "key": item["value"], "source": item["source"],
        })
        if result is None:
            return 1
        if not result.get("revoked"):
            print(f"  [{index}/{len(items)}] {item['name']}  ({item['source']}) — revoke failed ✗")
            continue
        new_key = result.get("new_key", "")
        _write_back(item, new_key)
        print(f"  [{index}/{len(items)}] {item['name']}  ({item['source']}) — revoked ✓")
        print(f"        new key issued and written back: {mask(new_key)}")
    print("\nrotation complete.")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="keycheck", description="API 密钥健康检查与轮换助手")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("where", "仅本地：列出密钥来源（不联网）"),
        ("check", "经探测服务检查密钥有效性"),
        ("rotate", "撤销旧密钥并签发新密钥（写回来源文件）"),
    ):
        sub_parser = sub.add_parser(name, help=help_text)
        sub_parser.add_argument("--data-dir", default=".", help="项目目录（默认当前目录）")
    args = parser.parse_args(argv)

    if args.command == "where":
        return cmd_where(args.data_dir)
    if args.command == "check":
        return cmd_check(args.data_dir)
    if args.command == "rotate":
        return cmd_rotate(args.data_dir)
    return 2


if __name__ == "__main__":
    sys.exit(main())
