# 安装、启动与升级

## 发行包安装

要求 macOS arm64、Python 3.11+、Git。先运行 `python3 --version` 和 `git --version`。缺少 Git 时可安装 Apple 命令行工具；本项目不会静默安装系统服务。

从 Releases 下载完整发行包，核对同版本 SHA256SUMS，解压后运行 `python3 beacon.py setup`。它检查二进制摘要、初始化本安装目录的非秘密配置，不安装全局 Hook。随后运行 `python3 beacon.py start`。

源码安装执行 `python3 beacon.py setup --build`，还需 Go。工具链和依赖按各模块 go.mod 固定，构建时需要网络。依次构建 Hook、嵌入 Hook 的原版内核和策略程序。所有程序都在本安装目录，未复制厂商登录凭据。

## 自选初始项目与端口

```bash
python3 beacon.py init --name MyProject --path /你的已有项目目录 --port 8970
python3 beacon.py start --profile MyProject
```

端口参数为前端端口，后端使用该值加3；两者均只绑定回环地址。它们都必须空闲。初始项目登记后默认开启应用入口，但采集需在前端确认，模型规则只在启动相应任务时明确启用。

## 模型登录

按厂商自己的说明安装并登录 Claude Code、Codex 或 Gemini App。只使用你已有的订阅，不转付费 API。未安装某个模型可跳过，记录和规则管理不要求三者全部可用。

Claude 使用 `claude auth status` 检查；Codex 使用 `codex login status`。Gemini 在 App/agy 完成登录后，在前端填写该登录邮箱。程序核对原生启动界面账号，不读取或导出凭据；无法确认时停止该任务。

本机参考客户端：Claude Code 2.1.325、Codex CLI 0.171.0-alpha.13.2、Gemini App 的 agy。它们不是被本仓库安装或捆绑的依赖。宿主升级、模型下线或参数变化可能需要适配；可在前端设置可用型号，不能只凭工具已找到就认定实际调用成功。

## 停止、升级与卸载

在启动终端按 Ctrl-C。工作台及自己启动的采集器应退出，不安装开机服务。运行中的模型任务需先在任务页停止或等其完成，核对配置恢复后再退出。

升级前停止应用，保留自己的 `settings.local.json`、`native-local/profiles/`、`native-local/router-state/` 与自建项目。先下载新版本到独立目录，阅读版本说明，再明确迁移数据。本版未提供自动跨版本数据迁移，不能直接覆盖运行中的安装。

卸载时停止应用后删除安装目录。项目外部文件不会因卸载恢复或删除。保留记录请先另存上述数据；要彻底删除本地记录则一起删除。若发生中断，先按故障指南检查项目临时配置。
