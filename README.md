# 朱雀 Zhuque（网页端 HTTP 服务版）

<p align="center">
  <img src="assets/logo.png" width="180" />
</p>

<p align="center">
  腾讯朱雀 AI 检测 — 本地 HTTP API · 真实浏览器模拟网页端 · 人工过验证码
</p>

---

> **为什么是修复版？**
>
> 原版走 `matrix.tencent.com` 网页端的 WebSocket + TDC 验证码协议，靠 jsdom 生成指纹。
> 腾讯升级 TDC 校验后 jsdom 指纹被拒（errorCode 51），原版 `zhuque check` 全部失效（上游 issue #1）。
>
> 本修复版用 **Patchright 驱动真实 Chrome 打开朱雀网页**，像人一样填文本、点「立即检测」；
> 验证码由**你手动点**（弹验证码时窗口自动置顶），检测结果以结构化 JSON 返回，供大模型调用。

## 启动

需要 Python 3.10+、Node.js、Chrome、`patchright`（`npm i patchright`，或用已有的全局安装）。

```bash
cd zhuque
python -m zhuque.cli web          # 自动选空闲 5 位端口
# 或指定端口：
python -m zhuque.cli web --port 8765
```

启动后终端打印一行 JSON，例如：

```json
{"ok": true, "service": "zhuque-web", "url": "http://127.0.0.1:54321", "endpoints": ["POST /detect", "GET /health", "GET /stats"]}
```

## 接口

### POST /detect

请求：

```json
{"text": "待检测的小说正文……（至少 350 字，一般 3000 字左右，不切块）"}
```

阻塞等待结果（验证码由人工在浏览器里点，最多等 60 秒）：

```json
{
  "ok": true,
  "ai_rate": 62.5,
  "confidence": 0.8,
  "labels_ratio": {"0": 0.3, "1": 0.4, "2": 0.3},
  "labels_percent": {"human": 30.0, "ai": 40.0, "suspect": 30.0},
  "segments": [
    {"index": 1, "label": 2, "conf": 0.91, "position": [0, 240], "text": "……"}
  ],
  "worst_segments": [ ...按 conf 从高到低排序，方便定位 AI 痕迹最重的段落... ],
  "raw": { ...网页端原始返回... }
}
```

字段：`label` 0=人工 1=AI生成 2=疑似AI；`conf` 是该段 AI 置信度（0–1）；`position` 为字符区间；`ai_rate` = (AI+疑似)×100。

错误（HTTP 502）：

| error | 含义 |
|---|---|
| `captcha_timeout` | 60 秒内没点完验证码 |
| `evil_level` | 触发风控（返回 evil_level 值），按用户要求直接报错不重试 |
| `limited` | 该指纹额度用尽，已自动换指纹并重试一次 |
| `circuit_open` | 任意失败连续 5 次，熔断并返回提示（成功一次清零） |
| `detect_failed` / `timeout` / `driver_error` | 其它检测失败 |

### GET /health、GET /stats

查看服务与计数（总请求、成功/失败、连续失败数、上次错误）。

## 行为约定

- 串行队列：一次只处理一个检测请求。
- 请求间隔 5 秒。
- 每成功检测 **4 次** 自动换指纹（清 localStorage 的 `fp` 并刷新页面）；遇到 `limited` 也自动换指纹。
- 浏览器窗口平时**最小化**，弹验证码时**自动恢复并置顶**提醒你手动点。
- 验证码超时 **60 秒** 返回 `captcha_timeout`。
- 连续失败 5 次（任意失败：超时/evil/limited 重试后仍失败等）熔断返回提示，成功一次清零。
- 使用专用 profile 目录 `~/.zhuque/browser-profile`，不碰你日常浏览器。

## 旧版（已失效）

`matrix_ai_cli/` 和原来的 `check`/`batch`/`doctor` 命令是浏览器/WebSocket/TDC 协议实现，因验证码 errorCode 51 已失效，仅保留作参考。

## 依赖

- Python 3.10+（仅标准库）
- Node.js + `patchright`（`npm i patchright`）
- 本机 Chrome

## License

MIT

---

## 致谢

- 上游项目：[Sophomoresty/zhuque](https://github.com/Sophomoresty/zhuque)
- 原项目开发 agent 能力由 [GenericAgent](https://github.com/lsdefine/GenericAgent) 提供
