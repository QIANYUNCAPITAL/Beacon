# Beacon · 中文本机版

把已接入项目中的 AI 工作记录集中起来，搜索过程、取回经验、准备跨模型交接，并在支持的入口审阅规则。

这是基于 [Asymptote Labs Beacon](https://github.com/Asymptote-Labs/agent-beacon) 的**非官方 MIT 开源适配版**。采集、存储、检索、记忆、Skill、MCP、交接与规则内核复用原版；中文工作台、项目入口、人工规则审批、回滚及严格模式属于本地适配。不是新的模型服务或全机安全沙箱。

## 下载与开始

首个发行包支持 **macOS Apple Silicon（arm64）**，需要 Python 3.11+ 和 Git。模型工具按需接入，不必安装全部。Intel、Linux、Windows 未纳入本次发行验收。

1. 从右侧 **Releases** 下载 `Beacon-v0.1.0-macos-arm64.tar.gz`，解压。
2. 在解压目录运行：

```bash
python3 beacon.py setup
python3 beacon.py start
```

也可使用 `install.command` 执行上述两步。未签名脚本可能受到 macOS 安全提示；终端命令是明确的替代入口，不会关闭系统安全功能。

发行包自带本机二进制，不需要 Go 或模型 API Key。Git 的 **Download ZIP** 下载的是源码；从源码安装需要 Go，安装入口按 go.mod 获取对应工具链并构建。

启动后自动打开带本次认证的本地工作台，默认端口 8960。终端保持运行，按 **Ctrl-C** 停止；没有开机服务。若端口被占用，按[安装指南](docs/installation.md)登记其他端口。

## 首次在前端配置

打开 **规则审阅 → 项目与模型任务**，按顺序操作：

1. **模型连接设置**：核对已检测到的工具路径和可用模型名。Gemini 填写你自己登录的邮箱，保存。先在厂商客户端完成登录。
2. **登记本地项目**：填写已有项目目录，选择并确认启用。初始 Beacon 项目为空，不代表已经接入你的工作目录。
3. **自动记录本项目**：确认范围后开启。只记录选中的项目，工作台关闭后不继续采集。
4. **准备并审阅规则**：查看本次规则。启动任务时选择只读或编辑，以及仅记录、尽力拦截或严格模式。
5. 输入任务并确认启动。需要换模型时，选择已有任务作为接手来源。

只有登记和记录，不代表已经启用拦截。模型报告完成后，仍应检查真实文件和测试结果。

详细说明：[前端操作](docs/usage.md) · [规则与回滚](docs/rules.md) · [隐私和限制](docs/privacy.md) · [故障处理](docs/troubleshooting.md)

## 能做什么

| 功能 | 使用条件 |
| --- | --- |
| 原版会话采集、搜索、回放与用量视图 | 依赖宿主的本地记录格式、明确项目范围和版本 |
| 项目记忆、Skill 与七个只读 MCP 工具 | 记忆需要整理审阅，模型需实际检索或加载 |
| Claude、Codex、Gemini 接手 | 使用本机已有订阅与相应 CLI，交接不转移账号或权限 |
| 人工审阅、部分放行、规则回滚 | 核对候选差异并明确批准；新请求使用相应规则版本 |
| 限时精确文件例外 | 草拟、验证、批准后，任务启动时还须显式启用 |
| 严格模式 | 规则服务异常时拒绝；仍依赖宿主调用 Hook |

Gemini 接入使用 Gemini App 的 **Antigravity CLI（agy）**，不是任意同名 `gemini` 命令。模型型号和工具路径可在前端调整。不同版本是否支持本项目所需参数，应通过实际调用确认。

## 验证与边界

源码可重复构建；隔离安装检查覆盖项目初始化、认证、设置保存、CSRF、模拟策略请求的拒绝/精确放行/相邻拒绝/回滚及进程清理。运行：

```bash
python3 beacon.py doctor
python3 beacon.py self-test
```

`self-test` 不调用模型、不处理私人会话，也不冒充真实宿主执行证明。原有开发演示与当前发行包的实测范围见[验证说明](docs/verification.md)。

- 本机单人使用，不配置 Cloud 或多人工作流。
- 不保证记录所有会话；长记录和交接摘要可能截断。
- 记录不等于拦截。普通客户端的其他入口不自动受到本套规则保护。
- 批准不会自动重跑旧请求。规则回滚不会撤销文件修改或外部动作。
- 本地存储不等于本地推理：模型任务内容仍会交给对应厂商处理。
- 不自训练模型，不根据一次反馈自行扩大权限。

## 源码构建与贡献

```bash
git clone https://github.com/QIANYUNCAPITAL/Beacon.git
cd Beacon
python3 beacon.py setup --build
python3 beacon.py self-test
```

不修改原始用户项目或全局 Hook。修复应附隔离输入、预期与实际结果。不要提交 `settings.local.json`、profiles、模型凭据、私人日志或本地启动令牌。

许可及上游信息：[MIT License](LICENSE) · [第三方声明](THIRD_PARTY_NOTICES.md) · [固定来源](UPSTREAM.json)
