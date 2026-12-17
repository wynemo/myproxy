# MyProxy CLI

Windows x64 下把进程的 TCP 连接交给 SOCKS5 代理的注入器，命令行与 [Proxinject CLI](https://github.com/PragmaTwice/proxinject) 一致，但用 Rust 重写了注入器本体：自己监听回环端口、用 `CreateRemoteThread` 加载 injectee DLL，并通过 Proxinject 的 protobuf 回环协议下发代理、日志和子进程配置。

不再需要 Python、WinDivert 或额外的后端 exe。

## 使用

把 `myproxy.exe` 与上游发布的 `proxinjectee.dll`、`proxinjectee32.dll`、`wow64-address-dumper.exe` 放在同一目录，然后：

~~~powershell
.\myproxy.exe -n magpie -p 127.0.0.1:7890 -s
.\myproxy.exe -n 'py*' -p 127.0.0.1:7890 -l
.\myproxy.exe -P 'C:/Apps/*.exe' -s
.\myproxy.exe -e 'C:\Program Files\Example\app.exe --flag'
~~~

| 参数 | 说明 |
| --- | --- |
| `-i` / `--pid` | 进程 PID，可重复 |
| `-n` / `--name` | 进程短名通配，不含目录和扩展名，可重复 |
| `-P` / `--path` | 完整路径通配，含目录和扩展名，可重复 |
| `-r` / `--name-regexp` | 短名正则，可重复 |
| `-R` / `--path-regexp` | 完整路径正则，可重复 |
| `-e` / `--exec` | 启动新进程并注入，参数为一整个命令行 |
| `-p` / `--set-proxy` | SOCKS5 地址，默认 `127.0.0.1:1080` |
| `-s` / `--subprocess` | 同时注入这些进程创建的子进程 |
| `-l` / `--enable-log` | 打印每条被代理的连接 |
| `-w` / `--new-console-window` | `-e` 启动控制台程序时新建窗口 |
| `--dry-run` | 只打印匹配结果，不注入 |

至少需要 `-i`、`-n` 或 `-e` 之一。名称去掉 `.exe`，路径统一按 `/` 匹配，均忽略大小写，多条规则按或合并。

## 限制

- 注入更高完整性级别（管理员）的进程需要以管理员身份运行本程序。
- 仅注入启动时已存在的进程；配合 `-s` 可捕获后续子进程。
- 32 位目标需要一个能拿到 WOW64 `LoadLibraryW` 地址的 `wow64-address-dumper.exe`。
- 代理本身需支持免认证 SOCKS5；DNS 与 UDP 不受影响。

## 构建

~~~powershell
cargo test --release --target x86_64-pc-windows-msvc
cargo build --release --target x86_64-pc-windows-msvc
~~~

CI 在 `.github/workflows/windows.yml` 里跑单元测试、打包 injectee DLL，并用 notepad 做一次端到端注入验证。
