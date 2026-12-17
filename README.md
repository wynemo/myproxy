# MyProxy

Windows x64 按进程转发 TCP 到 SOCKS5。实验版，未在真实 Windows 11 桌面做稳定性验证。

## 使用

在 GitHub Actions 的 Windows x64 成功记录中下载 myproxy-windows-x64，完整解压到可信目录，保留 _internal 和 bridge.exe。启动自己的 SOCKS5 服务，然后从解压目录打开 PowerShell。Windows 重定向组件使用 WinDivert，需要管理员权限，可能触发 UAC。无需另装 Python 或 Rust。

以 Magpie 为例，运行 `.\myproxy.exe -n magpie -p 127.0.0.1:7890 -s`。默认显示代理地址、选中和退出的 PID，追加 -l 查看每条 TCP 连接。按 Ctrl+C 停止，活动连接可能中断。避免选择代理服务自身以及会匹配它的规则，以免循环。

## PowerShell

~~~powershell
.\myproxy.exe -p 127.0.0.1:1080 -i 1234 -i 5678 -l
.\myproxy.exe -n 'py*' -s
.\myproxy.exe -P 'C:/Apps/*.exe'
.\myproxy.exe -r 'foo|bar' -R 'C:/Tools/.*\.exe'
.\myproxy.exe -s -w -e 'C:\Program Files\Example\app.exe' --flag
~~~

名称去掉 .exe，路径统一使用 /，匹配忽略大小写，规则按或合并。-e 放在最后，程序和参数分别传入。Ctrl+C 结束命令行监控。只按 PID 选择时目标全部退出会结束监控，名称及路径规则持续匹配新进程。

## 范围和限制

- Rust 实现命令行、进程匹配、SOCKS5 握手和异步 TCP 中继。bridge.py 调用 mitmproxy_rs 的 Windows 本地重定向接口，通过带随机令牌的回环连接交给 Rust。不向目标进程注入 DLL，不安装 HTTPS 证书。
- 仅支持免认证 SOCKS5。UDP 直接转发，DNS、QUIC 可能绕过代理。仅处理新连接，每 500 毫秒扫描进程，启动初期和快速退出的子进程可能漏过，PID 重用也存在竞争窗口。不能作为阻止直连的安全边界。
- 与其他使用 WinDivert 的程序或 VPN 可能冲突。首次使用建议先验证单个测试应用的出口 IP 和代理端日志，再测试断开代理、重复启停及子进程退出。
- 构建见 .github/workflows/windows.yml。依赖项目 [mitmproxy_rs](https://github.com/mitmproxy/mitmproxy_rs) 和 [WinDivert](https://reqrypt.org/windivert.html)。参考 [proxinject](https://github.com/PragmaTwice/proxinject) 的命令行功能。

