# credplane


[![ci](https://github.com/xuange-hu/credplane/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/credplane/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/credplane/releases/tag/v1)

**一个 kit 拿到 API key 本身不一定是事故；关键在于它同时能不能把 key 发出去。credplane 用「凭据作用域 × 出网 sink」交集找出可被外传的那把 key。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd credplane
python -m pip install "credplane @ git+https://github.com/xuange-hu/credplane@v1"
python -m credplane --scope config/scope.json
python -m credplane --scope config/scope.json --format json
python -m credplane --scope config/scope.json --fail-on critical
```

第一条命令输出：

```text
credplane report
  scanned   : 3
  findings  : 4
  [critical] CP001 scope.json:1 secret-scoped kit reaches network
             evidence: k: creds=['api_key'] egress=any
  [high    ] CP002 scope.json:1 credential in agent-readable config
             evidence: k: credential in agent-readable config
  [high    ] CP003 scope.json:1 no egress allowlist
             evidence: k: egress=any allowlist=[]
  [medium  ] CP004 scope.json:1 broad credential scope
             evidence: k: need=read creds=['api_key']
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| CP001 | critical | kit holding secrets also has an outbound network capability |
| CP002 | high | credential is stored in a config the agent can read |
| CP003 | high | network capability has no destination allowlist |
| CP004 | medium | credential scope exceeds the kit's stated need |

## 设计要点

- Secret scope is matched by keyword (api_key/token/secret/password/credential).
- Network reach is 'any' or a non-empty allowlist; 'none' is the only safe value.
- A kit with secrets and 'any' egress is the critical exfiltration combination.
- Scope breadth compares declared_need against the actual credential keyword — a crude but checkable proxy.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026-12 Docker Sandboxes / AI Hulud：都是「有凭据的组件 + 外传通道」组合导致泄露。与 tokenscope(v6) 的 token 范围不同：这里专做凭据到 sink 的可达性交集。

## 许可

MIT — xuange-hu
