use eframe::egui;
use std::{collections::BTreeSet,process::{Command,Child}};
#[derive(Default)]
struct App {
    rows:Vec<(u32,String)>,
    selected:BTreeSet<u32>,
    filter:String,
    proxy:String,
    children:bool,
    message:String,
    worker:Option<Child>,
}
impl App {
    fn refresh(&mut self){
        let mut sys=sysinfo::System::new();
        sys.refresh_processes();
        self.rows=sys.processes().iter().map(|(id,p)|(id.as_u32(),p.name().to_string())).collect();
        self.rows.sort_by_key(|r|r.1.to_lowercase());
        self.selected.retain(|id|self.rows.iter().any(|r|r.0==*id));
    }
    fn stop(&mut self){
        if let Some(mut worker)=self.worker.take(){
            if let Err(e)=worker.kill(){self.message=e.to_string();}
            let _=worker.wait();
        }
    }
}
impl Drop for App {fn drop(&mut self){self.stop();}}
impl eframe::App for App {
    fn update(&mut self,ctx:&egui::Context,_:&mut eframe::Frame){
        if let Some(worker)=&mut self.worker{
            ctx.request_repaint_after(std::time::Duration::from_secs(1));
            if let Ok(Some(status))=worker.try_wait(){
                self.message=format!("Worker exited ({status}). See console.");
                self.worker=None;
            }
        }
        egui::CentralPanel::default().show(ctx,|ui|{
            ui.heading("MyProxy");
            ui.horizontal(|ui|{
                if self.worker.is_some(){
                    if ui.button("Stop").clicked(){self.stop();}
                }else if ui.add_enabled(!self.selected.is_empty(),egui::Button::new("Start")).clicked(){
                    self.message.clear();
                    let mut cmd=Command::new(std::env::current_exe().unwrap());
                    cmd.args(["-l","-p",&self.proxy]);
                    for id in &self.selected {cmd.arg("-i").arg(id.to_string());}
                    if self.children {cmd.arg("-s");}
                    match cmd.spawn(){Ok(w)=>self.worker=Some(w),Err(e)=>self.message=e.to_string()}
                }
                ui.label(format!("{} selected",self.selected.len()));
            });
            ui.label(&self.message);
            ui.add_enabled_ui(self.worker.is_none(),|ui|{
                ui.horizontal(|ui|{ui.label("SOCKS5");ui.text_edit_singleline(&mut self.proxy);});
                ui.checkbox(&mut self.children,"Include child processes");
                ui.horizontal(|ui|{
                    ui.label("Filter");ui.text_edit_singleline(&mut self.filter);
                    if ui.button("Refresh").clicked(){self.refresh();}
                });
                let query=self.filter.to_lowercase();
                egui::ScrollArea::vertical().show(ui,|ui|{
                    for (id,name) in &self.rows{
                        let label=format!("{id:6}   {name}");
                        if label.to_lowercase().contains(&query){
                            let mut yes=self.selected.contains(id);
                            if ui.checkbox(&mut yes,label).changed(){
                                if yes {self.selected.insert(*id);}else{self.selected.remove(id);}
                            }
                        }
                    }
                });
            });
        });
    }
}
pub fn show()->anyhow::Result<()>{
    let mut app=App::default(); app.proxy="127.0.0.1:1080".into();
    app.refresh();
    eframe::run_native("MyProxy",Default::default(),Box::new(move |_|Ok(Box::new(app))))
        .map_err(|e|anyhow::anyhow!("{e}"))
}


