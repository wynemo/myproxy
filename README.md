# MyProxy CLI 兼容版

此分支是 Rust 进程选择器，需要现有 [Proxinject CLI](https://github.com/PragmaTwice/proxinject) 完成代理。没有重写原版的代理核心。无需 Python 或 WinDivert，启动器不请求提权。目标权限高于当前用户时可能失败。

保留原版完整目录。将 myproxy.exe 放在 proxinjector-cli.exe 旁边，或者指定原版程序的绝对路径。

~~~powershell
$env:MYPROXY_BACKEND = 'C:\Apps\proxinject\proxinjector-cli.exe'
.\myproxy.exe -n magpie -p 127.0.0.1:7890 -s
~~~

只匹配启动时正在运行的进程，-s 交给原版处理后续子进程。追加 --dry-run 只查看匹配结果。支持 -i、-n、-P、-r、-R、-l、-w、-e。-e 接收一整个命令行字符串。
