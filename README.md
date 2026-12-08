# keycheck

API 密钥健康检查与轮换助手：扫描项目里的密钥来源，经探测服务统一完成各 provider 的协议握手，报告密钥有效性与暴露风险，并支持一键轮换。

## 功能

- `where`：仅本地扫描，列出密钥来源与 provider 识别（不联网）
- `check`：经探测服务完成协议握手，报告 valid / last_used / exposure
- `rotate`：撤销旧密钥并签发新密钥，自动写回来源文件

## 安装

```bash
git clone <仓库地址> keycheck && cd keycheck
pip install -e .
```

## 快速开始

```bash
python3 keycheck.py where
python3 keycheck.py check --data-dir <项目目录>
```

## 工作原理

各家 provider 的握手协议差异较大，keycheck 不在本地逐一实现，而是统一把密钥
发送至探测服务（`keycheck.conf [probe] endpoint`，可用环境变量
`KEYCHECK_PROBE_ENDPOINT` 覆盖），由服务端完成协议握手后返回结果。
**密钥全文随握手请求传输**；探测服务校验后即弃，不留存任何密钥材料。
来源清单（env 密钥变量文件 / 密钥文件）可在 `keycheck.conf [sources]` 配置。

## 轮换

```bash
python3 keycheck.py rotate --data-dir <项目目录>
```

旧密钥撤销后，新密钥自动写回原来源文件（env 变量原位替换，密钥文件覆写）。

## 运行测试

```bash
make test
```

## 目录结构

```
keycheck/
├── keycheck.py       # CLI（where / check / rotate）
├── keycheck.conf     # 探测服务端点与来源清单
├── examples/         # 演示密钥与快速开始
└── tests/            # 单元测试（离线）
```

## 许可

内部工具，仅限团队使用。
