# Windows x64 进程路由库

FlowDesk 在 2026-11-30 修改了 ProxiFyre 2.7.0，并从这些源码编译可选捕获组件所用的用户态 `socksify.dll`。对应的修改以 [Git 补丁](proxifyre-2.7.0-flowdesk.patch) 提供。加载生产库时可检查托管常量 `Socksifier.Socksifier.FlowDeskRoutingAbi`，本版值为 `1`。原生导出 `FlowDeskCapturePolicyAbi` 同样返回 `1`。

## 来源和构建环境

| 输入 | 固定版本或校验值 |
| --- | --- |
| [ProxiFyre](https://github.com/wiresock/proxifyre/tree/c1757d8e60e8a85e526a638026a05e97d167e03a) | 标签 `v2.7.0`，提交 `c1757d8e60e8a85e526a638026a05e97d167e03a` |
| [Windows Packet Filter 的 ndisapi 用户态 SDK](https://github.com/wiresock/ndisapi/tree/fc03ee7b42775cf3b109edd71d291fde0577c8ae) | 上游子模块提交 `fc03ee7b42775cf3b109edd71d291fde0577c8ae` |
| [Microsoft GSL](https://github.com/microsoft/GSL/tree/2828399820ef4928cc89b65605dca5dc68efca6e) | `v4.2.0`，提交 `2828399820ef4928cc89b65605dca5dc68efca6e` |
| [Boost 1.87.0](https://www.nuget.org/packages/boost/1.87.0) | NuGet 头文件包，维护者 Sergey Shandar，SHA-256 `b1ac363eab8223e8331e6bacb0d6bfaa40fa81a3d4a77878fd69db9608112d78` |

已验证环境为 Windows x64、Visual Studio 2022 Build Tools 17.8、MSVC v143 14.38.33130、C++/CLI、.NET Framework 4.7.2 Targeting Pack、Windows SDK 10.0.22621.0、Python 3.11 或更新版本及 Git。上游模板中缺少的一个 `typename` 已在补丁内补全。构建无需管理员权限或已安装的捕获驱动。

在项目根目录构建、运行原生策略测试并导出对应源代码包：

```powershell
python native/vendor/build-socksify.py --source-zip artifacts/process-routing/vendor-build/FlowDesk-socksify-2.7.0-source.zip
```

脚本校验 Git 提交、工作区与发布补丁，并校验 NuGet 下载。构建结果位于 `artifacts/process-routing/vendor-build/proxifyre/bin/dll/x64/Release/socksify.dll`。有下载代理时可通过 `--proxy` 指定其 URL，已有源码和依赖时可用 `--offline`。这两个开关作用于本次构建。构建结束会输出 DLL 的 SHA-256；发布文件应使用发布记录中与该二进制对应的摘要。MSVC 混合模式程序集的不同构建可能具有不同的时间戳或调试标识。

将发布的对应源码 ZIP 解压到空目录后，在该目录可直接离线重建：

```powershell
python native/vendor/build-socksify.py --snapshot --stage .
```

## 捕获条件

- 仅匹配列入规则的完整文件名或绝对路径。路径支持 DOS、NT、扩展路径和 UNC 的常用表示，按 Windows 序数比较忽略大小写。完整文件名规则可能匹配同一用户、同一会话中来自不同目录的同名程序；可用完整路径限定某个安装目录。
- 进程 PID 必须有效。组件重新打开进程，读取同一进程句柄对应的映像、主令牌用户 SID 和会话编号。缺少访问权限、鉴别失败或进程已经退出时会跳过。
- 筛选 Windows 明确标识为硬件的外部接口，要求接口已启用、有单播地址且报告的 MTU 在 1 至 1500 之间。IPv4 与 IPv6 共用同一硬件资格检查。接口变更会重新评估，移除不再符合条件的旧接管。Windows 接口枚举失败时会释放旧接管，直到再次得到有效快照。
- 针对 TCP，本机回环入口可配置用户名 `FlowDeskOriginalPort` 和每次启动生成的密码。每个转发连接的 SOCKS5 用户名携带原应用的本地源端口，密码保持该入口的原值。IPv4、IPv6 和 IPv4 映射到 IPv6 的回环地址均支持此握手。其他入口及 UDP 沿用各自配置的用户名和密码。
- 使用这一入口时，透明 TCP 接收器在 `45200–45455` 中独占绑定可用端口。范围已满时启动失败。重注入的连接送到本机网卡地址，Windows 因而按入站 TCP 检查。接收器仅接受与已截获 SYN 对应的本机 IP、原目的 IP、原应用源端口和接收端口四项均匹配的连接。缺少记录或记录过期时直接关闭此次连接。此范围与回环 SOCKS5 入口使用的随机端口各自独立。
- 原生只读查询 `FlowDeskCheckFilterAvailability()` 在新建路由器前检查驱动全局静态表和网卡工作模式。返回 0 表示查询时为空闲，1 表示无法确认，2 表示已有静态规则，3 表示已有网卡处于捕获模式。该查询获取的是当前快照；其他驱动客户端仍可在稍后并发启动。网卡不在当前捕获范围、程序使用其他网络路径或系统过滤器发生变化时，仍需从程序的真实连接检验规则。

## 发布和许可

ProxiFyre 采用 GNU AGPL v3，本目录提供修改补丁、构建及检验脚本。发布此 DLL 时，将对应版本的源代码 ZIP 与上述重建说明一同提供。源代码 ZIP 包含修改后的上游源文件、对应依赖、补丁和许可证。Windows Packet Filter 内核驱动与 Visual C++ 运行库由各自发布者另行提供。[ProxiFyre 许可证](licenses/ProxiFyre-AGPL-3.0.txt) · [ndisapi 许可证](licenses/ndisapi-MIT.txt) · [GSL 许可证](licenses/GSL-MIT.txt) · [Boost 许可证](licenses/Boost-BSL-1.0.txt)
