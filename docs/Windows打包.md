# Windows 单文件程序

面向 Windows 10 / 11 x64。双击 `FlowDesk-版本-windows-x64.exe` 即可在默认浏览器使用，无需另装 Python。普通工作台可用当前用户权限运行。首次安装 **进程分流** 的驱动和防火墙权限时，Windows 会要求管理员授权。关闭网页保留后台，退出使用页面右上角的 **退出后台**。

程序未使用商业代码签名证书。Release 同时提供 `SHA256SUMS.txt`，可用 PowerShell 的 `Get-FileHash 文件名.exe -Algorithm SHA256` 核对下载文件。

## 保存与迁移

- 项目内 EXE 与源码版：有 `flowdesk-project.json` 标记时共用项目目录的 `.local`；项目启动脚本还会明确传入 `--data-root`。
- 单独放在项目外、没有标记的 EXE：`%LOCALAPPDATA%\FlowDesk\.local`。
- 不同数据位置迁移时，先备份原目录。GUI 的“导出方案/导入方案”只处理高级中继设计，不是完整应用配置备份；手动清单在 `.local/custom-apps.json`，应用连接在 `.local/app-routes.json`，画布草稿/部分布局在浏览器存储。不要复制进程锁、正在使用的系统代理恢复事务或运行入口。
- 换电脑后重新检测并选择当地的程序路径与代理入口，再创建快捷方式；当前没有跨机路径/端口自动重绑定向导。不要把原机 `.local` 或快捷方式原样复制后当作已完成适配。
- 更新 exe 前在旧界面退出后台，再替换文件。用户数据独立于 exe 和临时解压目录，不会因为替换程序而丢失。
- 当前没有 GUI 自动更新或版本回滚中心；下文构建备份与校验是开发/发布流程，不是客户端内的更新管理功能。需求缺口见 [需求核查与待办](需求核查与待办.md)。
- 高级参数 `--data-root 路径` 可为隔离测试指定数据根目录，状态写入其 `.local` 子目录。

进程分流的有序规则和代理另存在 `.local/process-routing.json`。新电脑需要单独安装驱动，核对目标程序路径和实际代理地址，再开启该用户的登录启动。可导入受支持的 Proxifier v4 `.ppx`，原配置文件保留供回退。见 [用户操作步骤](使用指南.md#process-routing)。

## 可选进程分流组件

成品随附 `native` 目录中的安装脚本、FlowDeskBridge 的 C# 源码、修改后的 ProxiFyre 用户态库及许可证。管理员安装程序从 [Windows Packet Filter 官方发布](https://github.com/wiresock/ndisapi/releases/tag/v3.6.2) 获取固定版本 x64 驱动安装包，校验 SHA-256 和 Windows 签名后安装至本机。辅助进程由 .NET Framework 编译成 `%ProgramFiles%\FlowDesk\PacketFilter-2.7\FlowDeskBridge.exe`。再次安装遇到其他程序占用过滤组件时，先核对占用情况。

驱动绑定网卡期间连接可能短暂断开。运行时仅处理合格的物理网卡，跳过虚拟网卡和 MTU 大于 1500 的网卡。辅助进程使用程序专用的入站 TCP 45200–45455 许可，安装后保留至组件移除。安装和规则运行是两个独立步骤。见 [原生组件的捕获条件](../native/vendor/README.md)。

用户态库采用 GNU AGPL v3。对外提供修改后的二进制时，同时提供该二进制的对应源码、依赖、补丁、许可和重建说明，可用 `python native/vendor/build-socksify.py --source-zip 目标路径.zip` 生成。内核驱动使用 NT Kernel 的独立许可，个人研究、教学及非营利评估可用免费版，商业再分发需向驱动供应方取得相应授权。见 [用户态库源码与构建说明](../native/vendor/README.md) 和 [驱动官方许可](https://www.ntkernel.com/windows-packet-filter/licensing/)。

## 从源码构建

构建机需要 Windows x64 和 Python 3.11 或更新版本；本次发布使用 Python 3.13.1 x64。用户运行成品不需要这些工具。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/build_windows.ps1
```

脚本默认在项目的 `.build-venv` 安装锁定版本的构建依赖，读取 `FlowDesk.spec`。构建始终先产出固定候选位置 `artifacts/release-staging/FlowDesk.exe`，中间文件位于 `artifacts/pyinstaller-work`，不会直接向正式 `dist` 写入半成品。

PyInstaller 正常退出后，脚本才串行调用 `tools/smoke_exe.py` 验证 staging EXE，报告写入 `artifacts/exe-smoke.json`。旧报告在构建前移除；原生命令的非零退出码、报告缺失、候选 SHA-256 不一致或烟雾测试失败都会停止，正式 `dist` 保持原样。

全部验证通过后，脚本检查 `dist/FlowDesk.exe` 是否正在运行或被占用。可安全发布时，先核对发布副本的 SHA-256，再原子替换正式 EXE；旧 EXE 备份到 `artifacts/release-previous`。如果正式 EXE 正在运行、被占用或不能安全检查，保留旧 `dist`，打印已验证候选及报告的完整路径，并以退出码 `2` 结束。脚本不会终止应用，也不会调整网络。需要更新时，先通过旧界面正常退出后台，再重新执行构建与验证；不要自动忽略退出码后继续复制 staging 文件。

已准备好 `.build-venv` 和构建依赖时，可以跳过依赖安装进行离线构建：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "tools/build_windows.ps1" -SkipDependencyInstall
```

这个选项不会创建缺失的构建环境，也不会执行 pip 安装；构建依赖缺失时会失败。默认调用仍保留原来的依赖安装行为。脚本根据自身路径定位项目，参数按独立参数传递，支持项目路径包含空格；成功或失败后都会恢复调用时的工作目录。运行 `-File` 时应给含空格的脚本路径加引号。

成品包含应用代码、Python 运行时、`web` 界面及上述 `native` 组件。用户的 `.local`、原始场景材料和诊断不打包。`artifacts/release-staging` 在构建过程中属于未完成候选，只有本次烟雾测试报告与候选散列对应且脚本输出已验证信息后，才能作为待发布候选。

验收命令：

```powershell
python -X utf8 -m unittest discover -s tests -v
python -X utf8 tools/smoke_exe.py dist/FlowDesk.exe
```

成品验收将 exe 复制到带中文和空格的临时目录，给子进程提供不含 Python 的 PATH，检查静态资源、重复启动、方案持久化、实际回环中继请求、独立守护入口与正常退出。还检查普通软件的预览票据保护、无目标地址诊断、已保存设置验证、独立用户反馈及保存后的旧证据失效；样例程序不会实际启动。只读取真实系统代理作前后对比，不接管真实系统代理。

驱动验收独立运行。先用 `python tools/test_process_capture_windows.py --fixture-only` 验证临时 TLS 证书、自建 .NET 客户端、CONNECT 及回显。组件安装好且没有其他 FlowDesk 分流引擎占用时，运行 `python tools/test_process_capture_windows.py`，检查真实驱动的域名命中、同一 IP 不同域名的阻止、未匹配程序的排除。两个命令只涉及合成测试程序，Dot 的迁移结果另用 [应用案例 C11](应用实例与验收案例.md#c11-dot) 验收。

## 打包实现

界面资源从程序内读取，用户状态独立保存；这是 PyInstaller [运行时路径说明](https://pyinstaller.org/en/stable/runtime-information.html)所区分的两类位置。

独立回退守护通过同一 exe 的内部入口启动，设置 `PYINSTALLER_RESET_ENVIRONMENT=1`，让它具有独立解压目录并可在主程序退出后继续工作。依据 [PyInstaller 子进程说明](https://pyinstaller.org/en/stable/common-issues-and-pitfalls.html#using-sys-executable-to-spawn-subprocesses-that-outlive-the-application-process-implementing-application-restart)。守护启动失败时，不应用系统代理变更。

真实系统代理写入与恢复通过替身适配器测试；打包验收不会为了验证 exe 而切换正在使用的代理、UU 或 Codex 连接。
