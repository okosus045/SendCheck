use eframe::egui;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};
enum Event {
    Progress(usize, u64),
    Done(Result<sendcheck::Report, String>),
}
struct App {
    path: String,
    file: String,
    total: String,
    metadata: bool,
    filter: String,
    out: String,
    status: String,
    result: Option<sendcheck::Report>,
    worker: Option<mpsc::Receiver<Event>>,
    cancel: Arc<AtomicBool>,
}
pub fn run(root: Option<PathBuf>) -> eframe::Result {
    eframe::run_native(
        "SendCheck",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default().with_inner_size([1040., 720.]),
            ..Default::default()
        },
        Box::new(move |_| {
            Ok(Box::new(App {
                path: root
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                file: "25".into(),
                total: "100".into(),
                metadata: false,
                filter: "all".into(),
                out: String::new(),
                status: "Ready".into(),
                result: None,
                worker: None,
                cancel: Arc::new(AtomicBool::new(false)),
            }))
        }),
    )
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        let mut done = None;
        if let Some(rx) = &self.worker {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    Event::Progress(n, b) => {
                        self.status = format!("{n} entries • {b} verified bytes")
                    }
                    Event::Done(r) => done = Some(r),
                }
            }
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if let Some(r) = done {
            self.worker = None;
            match r {
                Ok(r) => {
                    self.status = format!(
                        "{} files • {} verified • {} skipped • {} findings{}",
                        r.files,
                        r.verified,
                        r.skipped,
                        r.findings.len(),
                        if r.complete { "" } else { " • INCOMPLETE" }
                    );
                    self.result = Some(r)
                }
                Err(e) => self.status = e,
            }
        }
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("SendCheck");
            ui.label("LOCAL SHARE PREFLIGHT  /  FOLDER OR ZIP  /  NEVER EXTRACTS");
            ui.separator();
            ui.add_enabled_ui(self.worker.is_none(), |ui| {
                ui.horizontal(|ui| {
                    ui.label("Local folder or ZIP path");
                    ui.add(egui::TextEdit::singleline(&mut self.path).desired_width(580.))
                });
                ui.horizontal(|ui| {
                    ui.label("Per-file MiB");
                    ui.add(egui::TextEdit::singleline(&mut self.file).desired_width(80.));
                    ui.label("Total MiB");
                    ui.add(egui::TextEdit::singleline(&mut self.total).desired_width(80.));
                    ui.checkbox(&mut self.metadata, "Metadata only");
                });
                if ui.button("Audit").clicked() {
                    if let (Ok(f), Ok(t)) = (self.file.parse::<u64>(), self.total.parse::<u64>()) {
                        self.result = None;
                        self.status = "Scanning…".into();
                        let (tx, rx) = mpsc::channel();
                        self.worker = Some(rx);
                        self.cancel = Arc::new(AtomicBool::new(false));
                        let c = self.cancel.clone();
                        let path = PathBuf::from(&self.path);
                        let o = sendcheck::Options {
                            max_file: f.saturating_mul(1024 * 1024),
                            max_total: t.saturating_mul(1024 * 1024),
                            verify: !self.metadata,
                            ..Default::default()
                        };
                        thread::spawn(move || {
                            let mut last = Instant::now() - Duration::from_secs(1);
                            let r = sendcheck::audit(&path, o, &c, |n, b| {
                                if last.elapsed() >= Duration::from_millis(100) {
                                    last = Instant::now();
                                    let _ = tx.send(Event::Progress(n, b));
                                }
                            });
                            let _ = tx.send(Event::Done(r));
                        });
                    } else {
                        self.status = "Invalid size limits".into()
                    }
                }
            });
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(self.worker.is_some(), egui::Button::new("Cancel"))
                    .clicked()
                {
                    self.cancel.store(true, Ordering::Relaxed);
                    self.status = "Cancelling…".into();
                }
                ui.label(&self.status);
            });
            ui.horizontal(|ui| {
                egui::ComboBox::from_label("Severity")
                    .selected_text(&self.filter)
                    .show_ui(ui, |ui| {
                        for v in ["all", "risk", "warning", "info"] {
                            ui.selectable_value(&mut self.filter, v.into(), v);
                        }
                    });
                ui.label("New report JSON");
                ui.text_edit_singleline(&mut self.out);
                if ui
                    .add_enabled(
                        self.result.is_some() && !self.out.is_empty(),
                        egui::Button::new("Export"),
                    )
                    .clicked()
                {
                    self.status =
                        sendcheck::save(self.result.as_ref().unwrap(), &PathBuf::from(&self.out))
                            .map(|_| "Saved new report".into())
                            .unwrap_or_else(|e| e);
                }
            });
            ui.separator();
            if let Some(r) = &self.result {
                let rows = r
                    .findings
                    .iter()
                    .filter(|f| self.filter == "all" || self.filter == f.severity)
                    .collect::<Vec<_>>();
                egui::ScrollArea::both().show_rows(ui, 45., rows.len(), |ui, range| {
                    for i in range {
                        let f = rows[i];
                        ui.horizontal(|ui| {
                            let color = match f.severity.as_str() {
                                "risk" => egui::Color32::LIGHT_RED,
                                "warning" => egui::Color32::YELLOW,
                                _ => egui::Color32::LIGHT_BLUE,
                            };
                            ui.colored_label(color, &f.severity);
                            ui.strong(&f.code);
                            ui.monospace(&f.path);
                        });
                        ui.label(&f.message);
                    }
                });
                ui.label(&r.warning);
            }
        });
    }
}
