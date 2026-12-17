use anyhow::{ensure, Context, Result};
use clap::Parser;
use regex::{Regex, RegexBuilder};
use std::{collections::HashSet, net::SocketAddr, process::Stdio, time::Duration};
use sysinfo::{Pid, System};
use tokio::{io::{self, AsyncReadExt, AsyncWriteExt}, net::{TcpListener,TcpStream}, process::Command, time::timeout};
use tokio_socks::tcp::Socks5Stream;

#[derive(Parser,Debug)]
#[command(version,arg_required_else_help=true,about="Route selected Windows applications through SOCKS5")]
struct Args {
    #[arg(short='i',long)] pid: Vec<u32>,
    #[arg(short='n',long)] name: Vec<String>,
    #[arg(short='P',long)] path: Vec<String>,
    #[arg(short='r',long)] name_regexp: Vec<String>,
    #[arg(short='R',long)] path_regexp: Vec<String>,
    #[arg(short='s',long)] subprocess: bool,
    #[arg(short='l',long)] enable_log: bool,
    #[arg(short='w',long)] new_console_window: bool,
    #[arg(short='p',long="set-proxy",default_value="127.0.0.1:1080")] proxy: SocketAddr,
    #[arg(short='e',long,num_args=1..,trailing_var_arg=true)] exec: Vec<String>,
}
fn pattern(s:&str, glob:bool)->Result<Regex>{
    let expr=if glob {regex::escape(&s.replace('\\',"/")).replace(r"\*", ".*").replace(r"\?",".")} else {s.into()};
    Ok(RegexBuilder::new(&format!("^(?:{expr})$")).case_insensitive(true).build()?)
}
fn rules(globs:&[String],regex:&[String])->Result<Vec<Regex>>{
    globs.iter().map(|x|pattern(x,true)).chain(regex.iter().map(|x|pattern(x,false))).collect()
}
fn stem(name:&str)->&str {
    name.get(..name.len().saturating_sub(4)).filter(|_|name.to_ascii_lowercase().ends_with(".exe")).unwrap_or(name)
}
async fn relay(mut client:TcpStream, token:[u8;16], proxy:SocketAddr, log:bool)->Result<()> {
    let mut upstream=timeout(Duration::from_secs(12),async {
        let mut key=[0;16];
        client.read_exact(&mut key).await?;
        ensure!(key==token,"invalid bridge token");
        let pid=client.read_u32().await?;
        let ip=match client.read_u8().await? {
            4=>std::net::IpAddr::V4(client.read_u32().await?.into()),
            6=>std::net::IpAddr::V6(client.read_u128().await?.into()),
            _=>anyhow::bail!("invalid address family")
        };
        let dst=SocketAddr::new(ip,client.read_u16().await?);
        if log {eprintln!("{pid} TCP {dst} via {proxy}");}
        Ok::<_,anyhow::Error>(Socks5Stream::connect(proxy,dst).await?.into_inner())
    }).await??;
    io::copy_bidirectional(&mut client,&mut upstream).await?;
    Ok(())
}

async fn run(a:Args)->Result<()> {
    let names=rules(&a.name,&a.name_regexp)?;
    let paths=rules(&a.path,&a.path_regexp)?;
    ensure!(!names.is_empty()||!paths.is_empty()||!a.pid.is_empty()||!a.exec.is_empty(),"select a process");
    eprintln!("[info] proxy address set to {}", a.proxy);
    if a.subprocess { eprintln!("[info] subprocess tracking enabled"); }
    eprintln!("[info] starting Windows redirector (approve UAC if prompted)");
    let listener=TcpListener::bind("127.0.0.1:0").await?;
    let token=*uuid::Uuid::new_v4().as_bytes();
    let mut bridge=Command::new(std::env::current_exe()?.with_file_name("bridge.exe"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).kill_on_drop(true).spawn().context("start bridge.exe")?;
    let mut input=bridge.stdin.take().unwrap();
    input.write_all(format!("{} {}\n",listener.local_addr()?.port(),uuid::Uuid::from_bytes(token).simple()).as_bytes()).await?;
    let mut output=bridge.stdout.take().unwrap();
    ensure!(timeout(Duration::from_secs(60),output.read_u8()).await??==b'!',"bridge startup failed");
    eprintln!("[info] redirector ready, watching processes. Press Ctrl+C to stop.");
    let mut roots=a.pid.clone();
    let mut launched=None;
    if let Some(exe)=a.exec.first(){
        let mut cmd=Command::new(exe);
        cmd.args(&a.exec[1..]);
        if a.new_console_window {cmd.creation_flags(0x10);}
        let child=cmd.spawn()?;
        roots.push(child.id().unwrap());
        launched=Some(child);
    }
    let mut sys=System::new();
    let mut previous=HashSet::new();
    let mut tracked=HashSet::new();
    let mut tick=tokio::time::interval(Duration::from_millis(500));
    let permits=std::sync::Arc::new(tokio::sync::Semaphore::new(1024));
    let stop=tokio::signal::ctrl_c();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _=&mut stop=>break,
            status=bridge.wait()=>anyhow::bail!("bridge stopped: {}",status?),
            accepted=listener.accept()=>{
                let (socket,_)=accepted?;
                if let Ok(permit)=permits.clone().try_acquire_owned(){
                    tokio::spawn(async move {
                        let _permit=permit;
                        if let Err(e)=relay(socket,token,a.proxy,a.enable_log).await {eprintln!("{e:#}");}
                    });
                }
            }
            _=tick.tick()=>{
                sys=tokio::task::spawn_blocking(move || {sys.refresh_processes();sys}).await?;
                let allowed=|id:Pid| id.as_u32()>4 && id.as_u32()!=std::process::id() && Some(id.as_u32())!=bridge.id()
                    && !matches!(sys.process(id).unwrap().name().to_ascii_lowercase().as_str(),"myproxy.exe"|"bridge.exe"|"mitmproxy-windows.exe"|"windows-redirector.exe");
                tracked.retain(|&(id,start)|sys.process(id).is_some_and(|p|p.start_time()==start));
                for (&id,p) in sys.processes(){
                    if allowed(id) && (roots.contains(&id.as_u32()) || names.iter().any(|r|r.is_match(stem(p.name()))) ||
                        p.exe().is_some_and(|path|paths.iter().any(|r|r.is_match(&path.to_string_lossy().replace('\\',"/"))))){
                        tracked.insert((id,p.start_time()));
                    }
                }
                roots.clear();
                if a.subprocess {
                    loop {
                        let before=tracked.len();
                        for (&id,p) in sys.processes(){
                            if allowed(id) && p.parent().and_then(|parent|sys.process(parent).map(|q|(parent,q.start_time())))
                                .is_some_and(|key|tracked.contains(&key)&&key.1<=p.start_time()){
                                tracked.insert((id,p.start_time()));
                            }
                        }
                        if tracked.len()==before {break}
                    }
                }
                if tracked!=previous {
                    let mut ids:Vec<_>=tracked.iter().map(|x|x.0.as_u32()).collect();
                    ids.sort();
                    let spec=ids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
                    timeout(Duration::from_secs(3),input.write_all(format!("{spec}\n").as_bytes())).await??;
                    for &(pid,_) in previous.difference(&tracked) {
                        eprintln!("[info] {pid}: exited");
                    }
                    for &(pid,_) in tracked.difference(&previous) {
                        eprintln!("[info] {pid}: selected {}",sys.process(pid).unwrap().name());
                    }
                    previous.clone_from(&tracked);
                }
                if let Some(child)=&mut launched {let _=child.try_wait()?;}
                if tracked.is_empty() && names.is_empty() && paths.is_empty(){break}
            }
        }
    }
    drop(input);
    timeout(Duration::from_secs(5),bridge.wait()).await??;
    Ok(())
}
fn main()->Result<()>{
    tokio::runtime::Runtime::new()?.block_on(run(Args::parse()))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn selection(){
        assert!(pattern("py??on",true).unwrap().is_match(stem("Python.EXE")));
        assert!(pattern(r"C:\Apps\*.exe",true).unwrap().is_match("c:/apps/foo.exe"));
        assert!(!pattern("foo|bar",false).unwrap().is_match("foobar"));
        assert!(pattern("[",false).is_err());
    }
}



#[tokio::test]
async fn forwards_tcp_via_socks5() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let socks = TcpListener::bind("127.0.0.1:0").await?;
        let proxy = socks.local_addr()?;
        let local = TcpListener::bind("127.0.0.1:0").await?;
        let mut app = TcpStream::connect(local.local_addr()?).await?;
        let (socket, _) = local.accept().await?;
        let relay_task = tokio::spawn(relay(socket, [7;16], proxy, false));

        app.write_all(&[7;16]).await?;
        app.write_u32(1234).await?;
        app.write_all(&[4, 192, 0, 2, 1, 1, 187]).await?;
        app.write_all(b"ping").await?;

        let (mut peer, _) = socks.accept().await?;
        let mut greeting = [0;3];
        peer.read_exact(&mut greeting).await?;
        assert_eq!(greeting, [5,1,0]);
        peer.write_all(&[5,0]).await?;
        let mut request = [0;10];
        peer.read_exact(&mut request).await?;
        assert_eq!(request, [5,1,0,1,192,0,2,1,1,187]);
        peer.write_all(&[5,0,0,1,127,0,0,1,0,80]).await?;
        let mut payload = [0;4];
        peer.read_exact(&mut payload).await?;
        assert_eq!(&payload, b"ping");
        peer.write_all(b"pong").await?;
        app.read_exact(&mut payload).await?;
        assert_eq!(&payload, b"pong");
        app.shutdown().await?;
        peer.shutdown().await?;
        relay_task.await??;
        Ok::<_,anyhow::Error>(())
    }).await?
}
