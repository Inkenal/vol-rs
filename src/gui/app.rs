//! Native analysis interface. Licensed under the Volatility Software License 1.0.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use eframe::egui::{self, Align, Color32, Layout, RichText, ScrollArea, TextEdit};
use egui_extras::{Column, TableBuilder};
use serde_json::Value;

use super::model::{self, FieldValues, PluginSpec, RunOptions};
use super::theme;
use super::worker::{RunStatus, ScanResult, ScanWorker};
use crate::framework::plugins::RequirementKind;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResultTab {
    Output,
    Table,
}

pub struct Workbench {
    plugins: Vec<PluginSpec>,
    selected: usize,
    fields: BTreeMap<String, FieldValues>,
    options: RunOptions,
    plugin_search: String,
    os_filter: String,
    show_options: bool,
    show_info: bool,
    worker: Option<ScanWorker>,
    result: Option<Arc<ScanResult>>,
    export_receiver: Option<mpsc::Receiver<Result<PathBuf, String>>>,
    close_after_export: bool,
    run_plugin: String,
    run_image: String,
    run_header: String,
    last_live_log: String,
    output_text: String,
    output_lines: Vec<String>,
    output_width: f32,
    output_reset_scroll: bool,
    result_tab: ResultTab,
    result_filter: String,
    visible_rows: Vec<usize>,
    sort: Option<(usize, bool)>,
    selected_row: Option<usize>,
    error: Option<String>,
    notice: Option<String>,
    cancel_requested: bool,
}

impl Workbench {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        Self::with_context(&cc.egui_ctx)
    }

    /// Construct without a native window, also used by headless layout checks.
    pub fn with_context(ctx: &egui::Context) -> Self {
        theme::apply(ctx);
        let plugins = model::catalog();
        let selected = plugins
            .iter()
            .position(|p| p.name == "windows.pslist.PsList")
            .unwrap_or(0);
        let fields = plugins
            .iter()
            .map(|p| (p.name.clone(), p.initial_values()))
            .collect();
        let mut app = Self {
            plugins,
            selected,
            fields,
            options: RunOptions {
                image_path: String::new(),
                output_dir: std::env::current_dir()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                symbol_dirs: String::new(),
                offline: false,
                verbose: false,
            },
            plugin_search: String::new(),
            os_filter: "Windows".into(),
            show_options: false,
            show_info: false,
            worker: None,
            result: None,
            export_receiver: None,
            close_after_export: false,
            run_plugin: String::new(),
            run_image: String::new(),
            run_header: String::new(),
            last_live_log: String::new(),
            output_text: String::new(),
            output_lines: Vec::new(),
            output_width: 0.0,
            output_reset_scroll: true,
            result_tab: ResultTab::Output,
            result_filter: String::new(),
            visible_rows: Vec::new(),
            sort: None,
            selected_row: None,
            error: None,
            notice: None,
            cancel_requested: false,
        };
        app.set_output("Select a memory image, choose a command, and click Run.\n".into());
        app
    }

    fn set_output(&mut self, text: String) {
        self.output_lines = text
            .replace("\r\n", "\n")
            .split(['\n', '\r'])
            .map(|line| {
                let line = line.replace('\t', "    ");
                if line.chars().count() > 8192 {
                    format!(
                        "{}  [Long line shortened on screen; Save or Copy retains its text.]",
                        line.chars().take(8192).collect::<String>()
                    )
                } else {
                    line
                }
            })
            .collect();
        self.output_width = self
            .output_lines
            .iter()
            .map(|line| line.chars().count())
            .max()
            .unwrap_or(0) as f32
            * 8.2;
        self.output_text = text;
        self.output_reset_scroll = self.worker.is_none();
    }

    fn record_error(&mut self, error: String) {
        let mut text = self.output_text.clone();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!("\nError: {error}\n"));
        self.set_output(text);
        self.error = Some(error);
        self.result_tab = ResultTab::Output;
    }

    fn pick_image(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Select a memory image")
            .add_filter(
                "Memory images",
                &["raw", "mem", "dmp", "vmem", "lime", "core", "bin", "dd"],
            )
            .add_filter("All files", &["*"])
            .pick_file()
        {
            self.options.image_path = path.to_string_lossy().into_owned();
            self.error = None;
        }
    }

    fn start_scan(&mut self) {
        if self.worker.is_some() || self.close_after_export {
            return;
        }
        let Some(plugin) = self.plugins.get(self.selected) else {
            return;
        };
        let values = self.fields.get(&plugin.name).cloned().unwrap_or_default();
        let args = match plugin.build_args(&self.options, &values) {
            Ok(args) => args,
            Err(error) => {
                self.record_error(error);
                return;
            }
        };
        let command = args
            .iter()
            .map(|arg| {
                if arg.chars().any(char::is_whitespace) || arg.contains('"') {
                    format!("{arg:?}")
                } else {
                    arg.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        match ScanWorker::start(args, plugin.columns.clone()) {
            Ok(worker) => {
                self.run_plugin = plugin.name.clone();
                self.run_image = self.options.image_path.clone();
                self.run_header = format!(
                    "Time: {}\nCommand: vol-rs {command}\n\n",
                    chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
                );
                self.last_live_log.clear();
                self.worker = Some(worker);
                self.result = None;
                self.visible_rows.clear();
                self.selected_row = None;
                self.result_filter.clear();
                self.sort = None;
                self.error = None;
                self.notice = None;
                self.cancel_requested = false;
                self.result_tab = ResultTab::Output;
                self.set_output(format!("{}Running...\n", self.run_header));
            }
            Err(error) => self.record_error(error),
        }
    }

    fn poll_scan(&mut self) {
        let finished = self.worker.as_mut().and_then(ScanWorker::poll);
        if let Some(result) = finished {
            let mut text = self.run_header.clone();
            if !result.stderr.is_empty() {
                text.push_str(&result.stderr);
                text.push('\n');
            }
            if let Some(error) = &result.error {
                text.push_str(&format!("Error: {error}\n"));
            }
            match result.status {
                RunStatus::Success => {
                    text.push_str(&format!("\nCompleted in {}.\n\n", elapsed(result.elapsed)));
                    if let Some(table) = &result.table {
                        text.push_str(&model::format_plugin_text_preview(
                            &self.run_plugin,
                            table,
                            2 * 1024 * 1024,
                        ));
                    }
                }
                RunStatus::Failed => text.push_str(&format!(
                    "\nCommand failed after {}.\n",
                    elapsed(result.elapsed)
                )),
                RunStatus::Cancelled => text.push_str(&format!(
                    "\nCommand stopped after {}.\n",
                    elapsed(result.elapsed)
                )),
            }
            if let Some(note) = &result.preview_note {
                text.push_str(&format!("\n{note}\n"));
            }
            self.error = result.error.clone();
            self.result = Some(Arc::new(result));
            self.worker = None;
            self.cancel_requested = false;
            self.set_output(text);
            self.rebuild_rows();
        } else if let Some(worker) = &self.worker {
            if worker.logs() != self.last_live_log {
                self.last_live_log = worker.logs().to_string();
                self.set_output(format!("{}{}", self.run_header, self.last_live_log));
            }
        }
    }

    fn poll_export(&mut self) {
        let outcome = self.export_receiver.as_ref().map(|r| r.try_recv());
        match outcome {
            Some(Ok(Ok(path))) => {
                self.notice = Some(format!("Saved {}", path.display()));
                self.export_receiver = None;
            }
            Some(Ok(Err(error))) => {
                self.export_receiver = None;
                self.record_error(error);
            }
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                self.export_receiver = None;
                self.record_error("The save worker stopped unexpectedly.".into());
            }
            _ => {}
        }
    }

    fn select_platform_default(&mut self) {
        self.plugin_search.clear();
        let name = match self.os_filter.as_str() {
            "Windows" => "windows.pslist.PsList",
            "Linux" => "linux.pslist.PsList",
            "macOS" => "mac.pslist.PsList",
            "General" => "frameworkinfo.FrameworkInfo",
            _ => "windows.pslist.PsList",
        };
        if let Some(index) = self.plugins.iter().position(|p| p.name == name) {
            self.selected = index;
        }
        self.error = None;
    }

    fn get_process_list(&mut self) {
        let os = if self.os_filter == "All platforms" {
            self.plugins
                .get(self.selected)
                .map(|p| platform_name(&p.os))
                .unwrap_or("Windows")
                .to_string()
        } else {
            self.os_filter.clone()
        };
        let name = match os.as_str() {
            "Linux" => "linux.pslist.PsList",
            "macOS" => "mac.pslist.PsList",
            _ => "windows.pslist.PsList",
        };
        if let Some(index) = self.plugins.iter().position(|p| p.name == name) {
            self.selected = index;
            self.fields
                .insert(name.into(), self.plugins[index].initial_values());
            self.start_scan();
        }
    }

    fn command_form(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("command_form")
            .frame(
                egui::Frame::new()
                    .fill(theme::BG)
                    .inner_margin(egui::Margin::symmetric(16, 15)),
            )
            .show(ctx, |ui| {
                let total_width = ui.available_width();
                let form_width = (total_width * 0.63)
                    .clamp(560.0, 850.0)
                    .min(total_width - 235.0);
                let input_width = (form_width - 230.0).max(240.0);
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(form_width, 135.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            egui::Grid::new("command_form_grid")
                                .num_columns(3)
                                .spacing([10.0, 9.0])
                                .show(ui, |ui| {
                                    ui.label("Image file:");
                                    ui.add_sized(
                                        [input_width, 28.0],
                                        TextEdit::singleline(&mut self.options.image_path)
                                            .hint_text("Memory image path"),
                                    );
                                    if ui
                                        .add_sized([130.0, 28.0], egui::Button::new("Browse Image"))
                                        .clicked()
                                    {
                                        self.pick_image();
                                    }
                                    ui.end_row();
                                    ui.label("Platform:");
                                    let old_platform = self.os_filter.clone();
                                    egui::ComboBox::from_id_salt("platform")
                                        .selected_text(&self.os_filter)
                                        .width(input_width)
                                        .truncate()
                                        .show_ui(ui, |ui| {
                                            for os in [
                                                "Windows",
                                                "Linux",
                                                "macOS",
                                                "General",
                                                "All platforms",
                                            ] {
                                                ui.selectable_value(
                                                    &mut self.os_filter,
                                                    os.into(),
                                                    os,
                                                );
                                            }
                                        });
                                    if old_platform != self.os_filter {
                                        self.select_platform_default();
                                    }
                                    if ui
                                        .add_enabled(
                                            self.worker.is_none() && self.os_filter != "General",
                                            egui::Button::new("Get Process List")
                                                .min_size(egui::vec2(130.0, 28.0)),
                                        )
                                        .clicked()
                                    {
                                        self.get_process_list();
                                    }
                                    ui.end_row();
                                    ui.label("Command:");
                                    let selected_name = self
                                        .plugins
                                        .get(self.selected)
                                        .map(|p| p.name.clone())
                                        .unwrap_or_default();
                                    egui::ComboBox::from_id_salt("command")
                                        .selected_text(selected_name)
                                        .width(input_width)
                                        .height(350.0)
                                        .truncate()
                                        .close_behavior(
                                            egui::PopupCloseBehavior::CloseOnClickOutside,
                                        )
                                        .show_ui(ui, |ui| {
                                            // Keep the popup's cached viewport from shrinking to a filtered row.
                                            ui.set_min_height(350.0);
                                            ui.add(
                                                TextEdit::singleline(&mut self.plugin_search)
                                                    .hint_text("Search commands...")
                                                    .desired_width(input_width - 18.0),
                                            );
                                            ui.separator();
                                            let needle = self.plugin_search.to_lowercase();
                                            let mut found = false;
                                            for (index, plugin) in self.plugins.iter().enumerate() {
                                                if self.os_filter != "All platforms"
                                                    && platform_name(&plugin.os) != self.os_filter
                                                {
                                                    continue;
                                                }
                                                if !needle.is_empty()
                                                    && !plugin.name.to_lowercase().contains(&needle)
                                                    && !plugin
                                                        .description
                                                        .to_lowercase()
                                                        .contains(&needle)
                                                {
                                                    continue;
                                                }
                                                found = true;
                                                if ui
                                                    .selectable_value(
                                                        &mut self.selected,
                                                        index,
                                                        &plugin.name,
                                                    )
                                                    .on_hover_text(&plugin.description)
                                                    .clicked()
                                                {
                                                    ui.close();
                                                }
                                            }
                                            if !found {
                                                ui.label("No matching commands.");
                                            }
                                        });
                                    if ui
                                        .add_sized([130.0, 28.0], egui::Button::new("Command Info"))
                                        .clicked()
                                    {
                                        self.show_info = true;
                                    }
                                    ui.end_row();
                                    ui.label("");
                                    if ui.button("Options...").clicked() {
                                        self.show_options = true;
                                    }
                                    if self.worker.is_some() {
                                        if ui
                                            .add_enabled(
                                                !self.cancel_requested,
                                                egui::Button::new(if self.cancel_requested {
                                                    "Stopping..."
                                                } else {
                                                    "Stop"
                                                })
                                                .min_size(egui::vec2(130.0, 28.0)),
                                            )
                                            .clicked()
                                        {
                                            if let Some(worker) = &mut self.worker {
                                                worker.cancel();
                                                self.cancel_requested = true;
                                            }
                                        }
                                    } else if ui
                                        .add_sized([130.0, 28.0], egui::Button::new("Run"))
                                        .clicked()
                                    {
                                        self.start_scan();
                                    }
                                    ui.end_row();
                                });
                        },
                    );
                    ui.add_space(8.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), 135.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.label("Command Description:");
                            egui::Frame::new()
                                .fill(theme::BG)
                                .stroke(egui::Stroke::new(1.0_f32, theme::LINE))
                                .inner_margin(9)
                                .show(ui, |ui| {
                                    ui.set_min_size(egui::vec2(
                                        (ui.available_width()).max(150.0),
                                        100.0,
                                    ));
                                    if let Some(plugin) = self.plugins.get(self.selected) {
                                        ScrollArea::vertical()
                                            .id_salt("description")
                                            .max_height(100.0)
                                            .show(ui, |ui| {
                                                ui.label(&plugin.description);
                                                if !plugin.needs_image {
                                                    ui.add_space(7.0);
                                                    ui.label(
                                                        RichText::new("No memory image required.")
                                                            .small()
                                                            .color(theme::MUTED),
                                                    );
                                                }
                                            });
                                    }
                                });
                        },
                    );
                });
            });
    }

    fn options_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_options {
            return;
        }
        let mut open = self.show_options;
        egui::Window::new("Options").open(&mut open).default_width(680.0).resizable(true).collapsible(false).show(ctx, |ui| {
            ui.label("Common settings");
            let input_width = (ui.available_width() - 200.0).max(260.0);
            egui::Grid::new("settings_grid").num_columns(3).spacing([12.0, 9.0]).show(ui, |ui| {
                ui.label("Output folder:");
                ui.add_sized([input_width, 28.0], TextEdit::singleline(&mut self.options.output_dir));
                if ui.button("Browse...").clicked() {
                    if let Some(path) = rfd::FileDialog::new().set_title("Choose output folder").pick_folder() { self.options.output_dir = path.to_string_lossy().into_owned(); }
                }
                ui.end_row();
                ui.label("Symbol folders:");
                ui.add_sized([input_width, 28.0], TextEdit::singleline(&mut self.options.symbol_dirs).hint_text("Optional; separate folders with ;"));
                if ui.button("Add...").clicked() {
                    if let Some(path) = rfd::FileDialog::new().set_title("Add symbol folder").pick_folder() {
                        if !self.options.symbol_dirs.is_empty() { self.options.symbol_dirs.push(';'); }
                        self.options.symbol_dirs.push_str(&path.to_string_lossy());
                    }
                }
                ui.end_row();
            });
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.options.offline, "Offline symbols").on_hover_text("Disable symbol downloads. Required symbols must already be available locally.");
                ui.checkbox(&mut self.options.verbose, "Verbose diagnostics");
            });
            ui.add_space(4.0);
            ui.separator();
            if let Some(plugin) = self.plugins.get(self.selected) { ui.label(RichText::new(&plugin.name).monospace().small()); }
            self.plugin_options(ui);
        });
        self.show_options = open;
    }

    fn info_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_info {
            return;
        }
        let mut open = self.show_info;
        egui::Window::new("Command information")
            .open(&mut open)
            .default_size([720.0, 470.0])
            .resizable(true)
            .collapsible(false)
            .show(ctx, |ui| {
                if let Some(plugin) = self.plugins.get(self.selected) {
                    ScrollArea::both().max_height(500.0).show(ui, |ui| {
                        ui.add(
                            egui::Label::new(RichText::new(&plugin.help).monospace())
                                .selectable(true),
                        );
                    });
                }
            });
        self.show_info = open;
    }

    fn validate_export_path(&mut self, path: &Path) -> bool {
        let mut protected = Vec::new();
        if !self.run_image.is_empty() {
            protected.push(Path::new(&self.run_image));
        }
        if !self.options.image_path.is_empty() {
            protected.push(Path::new(&self.options.image_path));
        }
        if let Some(result) = &self.result {
            protected.push(result.stdout_path.as_path());
        }
        match model::validate_export_destination(path, &protected) {
            Ok(()) => true,
            Err(error) => {
                self.record_error(error);
                false
            }
        }
    }

    fn save_output(&mut self) {
        if self.export_receiver.is_some() || self.output_text.is_empty() {
            return;
        }
        let filename = if self.run_plugin.is_empty() {
            "vol-rs-output.txt".into()
        } else {
            format!("{}.txt", self.run_plugin)
        };
        let Some(path) = rfd::FileDialog::new()
            .set_title("Save displayed output")
            .set_file_name(&filename)
            .add_filter("Text file", &["txt"])
            .save_file()
        else {
            return;
        };
        if !self.validate_export_path(&path) {
            return;
        }
        let text = self.output_text.clone();
        let (sender, receiver) = mpsc::channel();
        self.export_receiver = Some(receiver);
        self.notice = None;
        std::thread::spawn(move || {
            let result = std::fs::write(&path, text)
                .map(|_| path)
                .map_err(|error| format!("Could not save output: {error}"));
            let _ = sender.send(result);
        });
    }

    fn export(&mut self, json: bool) {
        if self.export_receiver.is_some() {
            return;
        }
        let Some(result) = self.result.as_ref().map(Arc::clone) else {
            return;
        };
        let extension = if json { "json" } else { "csv" };
        let filename = format!("{}.{extension}", self.run_plugin);
        let Some(path) = rfd::FileDialog::new()
            .set_title("Export analysis results")
            .set_file_name(&filename)
            .add_filter(extension.to_uppercase(), &[extension])
            .save_file()
        else {
            return;
        };
        if !self.validate_export_path(&path) {
            return;
        }
        let (sender, receiver) = mpsc::channel();
        self.export_receiver = Some(receiver);
        self.notice = None;
        std::thread::spawn(move || {
            let exported = if json {
                model::copy_json(&result.stdout_path, &path)
            } else {
                result
                    .table
                    .as_ref()
                    .ok_or_else(|| "No table is available to export.".into())
                    .and_then(|table| table.write_csv(&path))
            };
            drop(result);
            let _ = sender.send(exported.map(|_| path));
        });
    }

    fn defer_or_close(&mut self, ctx: &egui::Context) {
        if self.export_receiver.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.close_after_export = true;
            self.notice = Some("Finishing save before closing...".into());
            if let Some(worker) = &mut self.worker {
                worker.cancel();
                self.cancel_requested = true;
            }
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn status(&self) -> (String, Color32) {
        if self.close_after_export {
            return ("Finishing save before closing...".into(), theme::TEXT);
        }
        if self.export_receiver.is_some() {
            return ("Saving file...".into(), theme::TEXT);
        }
        if let Some(worker) = &self.worker {
            return (
                format!(
                    "{} {} — {}",
                    if self.cancel_requested {
                        "Stopping"
                    } else {
                        "Running"
                    },
                    self.run_plugin,
                    elapsed(worker.elapsed())
                ),
                theme::TEXT,
            );
        }
        if let Some(error) = &self.error {
            return (
                error
                    .lines()
                    .find(|line| !line.trim().is_empty())
                    .unwrap_or("Command failed")
                    .to_string(),
                theme::ERROR,
            );
        }
        if let Some(notice) = &self.notice {
            return (notice.clone(), theme::TEXT);
        }
        if let Some(result) = &self.result {
            let text = match result.status {
                RunStatus::Success => "Completed",
                RunStatus::Failed => "Failed",
                RunStatus::Cancelled => "Stopped",
            };
            return (
                format!("{text} — {}", elapsed(result.elapsed)),
                if result.status == RunStatus::Failed {
                    theme::ERROR
                } else {
                    theme::TEXT
                },
            );
        }
        ("Ready".into(), theme::TEXT)
    }

    fn footer(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::bottom("status_controls").exact_height(72.0)
            .frame(egui::Frame::new().fill(theme::BG).inner_margin(egui::Margin::symmetric(16, 7)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Status:");
                    if self.worker.is_some() || self.export_receiver.is_some() { ui.spinner(); }
                    let (status, color) = self.status();
                    ui.add(egui::Label::new(RichText::new(&status).color(color)).truncate()).on_hover_text(status);
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add_sized([88.0, 28.0], egui::Button::new("Exit")).clicked() { self.defer_or_close(ctx); }
                    if ui.add_enabled(!self.output_text.is_empty(), egui::Button::new("Copy to clipboard").min_size(egui::vec2(145.0, 28.0))).on_hover_text("Copy the displayed output text.").clicked() { ctx.copy_text(self.output_text.clone()); }
                    if ui.add_enabled(!self.output_text.is_empty() && self.export_receiver.is_none(), egui::Button::new("Save to file").min_size(egui::vec2(110.0, 28.0))).on_hover_text("Save the displayed output as a text file. Use Results to export full JSON or CSV.").clicked() { self.save_output(); }
                    if ui.add_enabled(self.worker.is_none() && !self.output_text.is_empty(), egui::Button::new("Clear Log").min_size(egui::vec2(100.0, 28.0))).clicked() {
                        self.set_output(String::new()); self.error = None; self.notice = None; self.result_tab = ResultTab::Output;
                    }
                });
            });
    }

    fn output_pane(&mut self, ui: &mut egui::Ui) {
        let row_height = ui.text_style_height(&egui::TextStyle::Monospace).max(17.0);
        let spacing = ui.spacing().item_spacing.y;
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut scroll = ScrollArea::both()
            .id_salt("output_text")
            .auto_shrink([false, false])
            .stick_to_bottom(self.worker.is_some());
        if self.output_reset_scroll {
            scroll = scroll.vertical_scroll_offset(0.0);
            self.output_reset_scroll = false;
        }
        scroll.show_rows(ui, row_height, self.output_lines.len(), |ui, range| {
            ui.set_min_width(self.output_width);
            for index in range {
                ui.allocate_ui_with_layout(
                    egui::vec2(self.output_width.max(ui.available_width()), row_height),
                    Layout::left_to_right(Align::Min),
                    |ui| {
                        ui.add(
                            egui::Label::new(RichText::new(&self.output_lines[index]).monospace())
                                .extend()
                                .halign(Align::Min)
                                .selectable(true),
                        );
                    },
                );
            }
        });
        ui.spacing_mut().item_spacing.y = spacing;
    }

    fn output_area(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.result_tab, ResultTab::Output, "Output");
            ui.selectable_value(&mut self.result_tab, ResultTab::Table, "Results");
            if let Some(table) = self.result.as_ref().and_then(|r| r.table.as_ref()) {
                ui.label(
                    RichText::new(format!("{} rows", table.total_rows))
                        .small()
                        .color(theme::MUTED),
                );
            }
            if self.result_tab == ResultTab::Table {
                let success = self.export_receiver.is_none()
                    && self
                        .result
                        .as_ref()
                        .is_some_and(|r| r.status == RunStatus::Success);
                let csv = self.export_receiver.is_none()
                    && self
                        .result
                        .as_ref()
                        .and_then(|r| r.table.as_ref())
                        .is_some_and(|t| !t.truncated);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(success, egui::Button::new("Export JSON"))
                        .clicked()
                    {
                        self.export(true);
                    }
                    if ui
                        .add_enabled(csv, egui::Button::new("Export CSV"))
                        .clicked()
                    {
                        self.export(false);
                    }
                });
            }
        });
        egui::Frame::new()
            .fill(theme::CARD)
            .stroke(egui::Stroke::new(1.0_f32, theme::LINE))
            .inner_margin(10)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                if self.result_tab == ResultTab::Output {
                    self.output_pane(ui);
                } else {
                    self.results_table(ui);
                }
            });
    }

    fn results_table(&mut self, ui: &mut egui::Ui) {
        if let Some(note) = self.result.as_ref().and_then(|r| r.preview_note.as_ref()) {
            ui.label(RichText::new(note).small().color(theme::WARN));
        }
        let Some(table) = self.result.as_ref().and_then(|r| r.table.as_ref()) else {
            ui.label(if self.worker.is_some() {
                "Results will appear when the command finishes."
            } else {
                "No result table is available. See Output for details."
            });
            return;
        };
        if table.rows.is_empty() {
            ui.label("The command completed without returning any rows.");
            return;
        }
        ui.horizontal(|ui| {
            if ui
                .add(
                    TextEdit::singleline(&mut self.result_filter)
                        .hint_text("Search result columns...")
                        .desired_width((ui.available_width() - 200.0).max(200.0)),
                )
                .changed()
            {
                self.rebuild_rows();
            }
            ui.label(
                RichText::new(format!("{} visible", self.visible_rows.len()))
                    .small()
                    .color(theme::MUTED),
            );
            if self.sort.is_some() && ui.small_button("Tree order").clicked() {
                self.sort = None;
                self.rebuild_rows();
            }
        });
        if self.visible_rows.is_empty() {
            ui.label("No rows match your search.");
            return;
        }
        let Some(table) = self.result.as_ref().and_then(|r| r.table.as_ref()) else {
            return;
        };
        let details_height = if self.selected_row.is_some() {
            (ui.available_height() * 0.32).clamp(75.0, 180.0)
        } else {
            0.0
        };
        let table_height = (ui.available_height() - details_height - 10.0).max(90.0);
        let mut chosen_row = None;
        let mut chosen_sort = None;
        ScrollArea::horizontal()
            .id_salt("table_horizontal")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                TableBuilder::new(ui)
                    .id_salt(("results_table", &self.run_plugin))
                    .striped(true)
                    .resizable(true)
                    .cell_layout(Layout::left_to_right(Align::Center))
                    .column(Column::initial(55.0).at_least(42.0))
                    .columns(
                        Column::initial(155.0).at_least(70.0).clip(true),
                        table.columns.len(),
                    )
                    .min_scrolled_height(table_height)
                    .max_scroll_height(table_height)
                    .header(28.0, |mut header| {
                        header.col(|ui| {
                            ui.label("Row");
                        });
                        for (column, name) in table.columns.iter().enumerate() {
                            header.col(|ui| {
                                let arrow = match self.sort {
                                    Some((i, true)) if i == column => " ↑",
                                    Some((i, false)) if i == column => " ↓",
                                    _ => "",
                                };
                                if ui.button(format!("{name}{arrow}")).clicked() {
                                    chosen_sort = Some(column);
                                }
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(25.0, self.visible_rows.len(), |mut row| {
                            let row_index = self.visible_rows[row.index()];
                            let data = &table.rows[row_index];
                            row.set_selected(self.selected_row == Some(row_index));
                            row.col(|ui| {
                                if ui
                                    .selectable_label(
                                        self.selected_row == Some(row_index),
                                        (row_index + 1).to_string(),
                                    )
                                    .clicked()
                                {
                                    chosen_row = Some(row_index);
                                }
                            });
                            for (column, value) in data.values.iter().enumerate() {
                                row.col(|ui| {
                                    if column == 0 && data.depth > 0 {
                                        ui.add_space((data.depth.min(8) * 12) as f32);
                                    }
                                    let full = model::display_value(value);
                                    let single_line = full.replace(['\r', '\n', '\t'], " ");
                                    let text = if single_line.chars().count() > 180 {
                                        format!(
                                            "{}…",
                                            single_line.chars().take(180).collect::<String>()
                                        )
                                    } else {
                                        single_line
                                    };
                                    let response = ui.add(
                                        egui::Label::new(
                                            RichText::new(text).monospace().size(12.0),
                                        )
                                        .truncate()
                                        .sense(egui::Sense::click()),
                                    );
                                    if response.clicked() {
                                        chosen_row = Some(row_index);
                                    }
                                    response.on_hover_text(full);
                                });
                            }
                        });
                    });
            });
        if let Some(index) = chosen_row {
            self.selected_row = Some(index);
        }
        if let Some(column) = chosen_sort {
            self.sort = Some((
                column,
                !matches!(self.sort, Some((previous, true)) if previous == column),
            ));
            self.rebuild_rows();
        }
        self.row_details(ui, details_height);
    }

    fn rebuild_rows(&mut self) {
        self.visible_rows.clear();
        let Some(table) = self.result.as_ref().and_then(|r| r.table.as_ref()) else {
            return;
        };
        let needle = self.result_filter.to_lowercase();
        self.visible_rows
            .extend(table.rows.iter().enumerate().filter_map(|(index, row)| {
                (needle.is_empty()
                    || row
                        .values
                        .iter()
                        .any(|v| model::display_value(v).to_lowercase().contains(&needle)))
                .then_some(index)
            }));
        if let Some((column, ascending)) = self.sort {
            self.visible_rows.sort_by(|&a, &b| {
                let a_value = table.rows[a].values.get(column).unwrap_or(&Value::Null);
                let b_value = table.rows[b].values.get(column).unwrap_or(&Value::Null);
                let ordering = compare_values(a_value, b_value).then_with(|| a.cmp(&b));
                if ascending {
                    ordering
                } else {
                    ordering.reverse()
                }
            });
        }
    }

    fn plugin_options(&mut self, ui: &mut egui::Ui) {
        let Some(plugin) = self.plugins.get(self.selected).cloned() else {
            return;
        };
        if !plugin.fields.is_empty() {
            let values = self
                .fields
                .entry(plugin.name.clone())
                .or_insert_with(|| plugin.initial_values());
            egui::CollapsingHeader::new(format!("Plugin options  ·  {}", plugin.fields.len()))
                .id_salt(("plugin_options", &plugin.name))
                .default_open(true)
                .show(ui, |ui| {
                    ScrollArea::vertical()
                        .id_salt(("options_scroll", &plugin.name))
                        .max_height((ui.available_height() * 0.30).clamp(75.0, 155.0))
                        .show(ui, |ui| {
                            egui::Grid::new(("plugin_fields", &plugin.name))
                                .num_columns(2)
                                .spacing([18.0, 7.0])
                                .show(ui, |ui| {
                                    for field in &plugin.fields {
                                        let label = if field.required {
                                            format!("{} *", field.name)
                                        } else {
                                            field.name.clone()
                                        };
                                        ui.label(
                                            RichText::new(label)
                                                .monospace()
                                                .size(12.0)
                                                .color(theme::MUTED),
                                        )
                                        .on_hover_text(&field.description);
                                        let value = values.entry(field.name.clone()).or_default();
                                        match &field.kind {
                                            RequirementKind::Bool => {
                                                let mut checked = value == "true";
                                                ui.horizontal(|ui| {
                                                    if ui
                                                        .checkbox(&mut checked, "")
                                                        .on_hover_text(&field.description)
                                                        .changed()
                                                    {
                                                        *value = checked.to_string();
                                                    }
                                                    ui.add(
                                                        egui::Label::new(&field.description)
                                                            .truncate(),
                                                    )
                                                    .on_hover_text(&field.description);
                                                });
                                            }
                                            RequirementKind::Choice(choices) => {
                                                egui::ComboBox::from_id_salt((
                                                    &plugin.name,
                                                    &field.name,
                                                ))
                                                .selected_text(if value.is_empty() {
                                                    "Default / not set"
                                                } else {
                                                    value.as_str()
                                                })
                                                .width(220.0)
                                                .show_ui(ui, |ui| {
                                                    if !field.required {
                                                        ui.selectable_value(
                                                            value,
                                                            String::new(),
                                                            "Default / not set",
                                                        );
                                                    }
                                                    for choice in choices {
                                                        ui.selectable_value(
                                                            value,
                                                            choice.clone(),
                                                            choice,
                                                        );
                                                    }
                                                })
                                                .response
                                                .on_hover_text(&field.description);
                                            }
                                            _ => {
                                                let hint = match &field.kind {
                                                    RequirementKind::Int => {
                                                        "Integer or hexadecimal value"
                                                    }
                                                    RequirementKind::List(_) => {
                                                        "Comma-separated values"
                                                    }
                                                    RequirementKind::Bytes => "Value",
                                                    _ => {
                                                        if field.required {
                                                            "Required"
                                                        } else {
                                                            "Optional"
                                                        }
                                                    }
                                                };
                                                ui.horizontal(|ui| {
                                                    let input_width = (ui.available_width()
                                                        - if looks_like_file(&field.name) {
                                                            86.0
                                                        } else {
                                                            6.0
                                                        })
                                                    .clamp(160.0, 620.0);
                                                    ui.add(
                                                        TextEdit::singleline(value)
                                                            .hint_text(hint)
                                                            .desired_width(input_width),
                                                    )
                                                    .on_hover_text(&field.description);
                                                    if looks_like_file(&field.name)
                                                        && ui.button("Browse...").clicked()
                                                    {
                                                        if let Some(path) = rfd::FileDialog::new()
                                                            .set_title(&field.description)
                                                            .pick_file()
                                                        {
                                                            *value =
                                                                path.to_string_lossy().into_owned();
                                                        }
                                                    }
                                                });
                                            }
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                    ui.horizontal(|ui| {
                        if ui.small_button("Reset options").clicked() {
                            *values = plugin.initial_values();
                        }
                        if !plugin.help.is_empty() {
                            ui.label(RichText::new("Plugin help").small().color(theme::MUTED))
                                .on_hover_text(&plugin.help);
                        }
                    });
                });
        }
    }

    fn row_details(&mut self, ui: &mut egui::Ui, height: f32) {
        let Some(index) = self.selected_row else {
            return;
        };
        let Some(table) = self.result.as_ref().and_then(|r| r.table.as_ref()) else {
            return;
        };
        let Some(row) = table.rows.get(index) else {
            return;
        };
        ui.add_space(5.0);
        ui.separator();
        ui.horizontal(|ui| {
            theme::eyebrow(
                ui,
                &format!("ROW {} DETAILS  ·  TREE DEPTH {}", index + 1, row.depth),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Close").clicked() {
                    self.selected_row = None;
                }
                if ui.small_button("Copy row").clicked() {
                    let object: serde_json::Map<String, Value> = table
                        .columns
                        .iter()
                        .cloned()
                        .zip(row.values.iter().cloned())
                        .collect();
                    ui.ctx()
                        .copy_text(serde_json::to_string_pretty(&object).unwrap_or_default());
                }
            });
        });
        ScrollArea::vertical()
            .id_salt("row_details")
            .max_height((height - 49.0).max(25.0))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("row_details_grid")
                    .num_columns(2)
                    .spacing([20.0, 6.0])
                    .show(ui, |ui| {
                        for (name, value) in table.columns.iter().zip(&row.values) {
                            ui.label(
                                RichText::new(name)
                                    .monospace()
                                    .size(11.5)
                                    .color(theme::MUTED),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(model::display_value(value))
                                        .monospace()
                                        .size(12.0),
                                )
                                .wrap()
                                .selectable(true),
                            );
                            ui.end_row();
                        }
                    });
            });
    }
}

impl Workbench {
    /// Render one frame without requiring a display server.
    pub fn ui(&mut self, ctx: &egui::Context) {
        if ctx.input(|input| input.viewport().close_requested()) {
            self.defer_or_close(ctx);
        }
        self.poll_scan();
        self.poll_export();
        if self.close_after_export && self.export_receiver.is_none() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if self.worker.is_some() || self.export_receiver.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::O)) {
            self.pick_image();
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F5)) {
            self.start_scan();
        }
        if let Some(path) = ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()))
        {
            if path.is_file() {
                self.options.image_path = path.to_string_lossy().into_owned();
                self.error = None;
            } else {
                self.record_error("Drop a memory image file, not a directory.".into());
            }
        }
        self.command_form(ctx);
        self.footer(ctx);
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme::BG)
                    .inner_margin(egui::Margin::symmetric(16, 3)),
            )
            .show(ctx, |ui| self.output_area(ui));
        self.options_dialog(ctx);
        self.info_dialog(ctx);
        if ctx.input(|i| !i.raw.hovered_files.is_empty()) {
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop_overlay"),
            ));
            let rect = ctx.content_rect();
            painter.rect_filled(rect, 0.0, theme::BG);
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                "Drop a memory image to open it",
                egui::FontId::proportional(23.0),
                theme::TEXT,
            );
        }
    }
}

impl eframe::App for Workbench {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.ui(ctx);
    }
}
fn platform_name(os: &str) -> &str {
    match os.to_ascii_lowercase().as_str() {
        "windows" => "Windows",
        "linux" => "Linux",
        "mac" | "macos" | "darwin" => "macOS",
        _ => "General",
    }
}

fn looks_like_file(name: &str) -> bool {
    matches!(name, "yara-file" | "yara_file" | "kernel-symbols")
        || name.ends_with("_file")
        || name.ends_with("-file")
}

fn elapsed(duration: Duration) -> String {
    if duration.as_secs() >= 60 {
        format!(
            "{}m {:02}s",
            duration.as_secs() / 60,
            duration.as_secs() % 60
        )
    } else {
        format!("{:.1}s", duration.as_secs_f64())
    }
}

/// Preserve integers exactly: memory addresses routinely exceed f64 precision.
fn compare_values(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
        (Value::Number(a), Value::Number(b)) => {
            let a_int = a
                .as_i64()
                .map(i128::from)
                .or_else(|| a.as_u64().map(i128::from));
            let b_int = b
                .as_i64()
                .map(i128::from)
                .or_else(|| b.as_u64().map(i128::from));
            match (a_int, b_int) {
                (Some(a), Some(b)) => a.cmp(&b),
                _ => a
                    .as_f64()
                    .and_then(|a| b.as_f64().and_then(|b| a.partial_cmp(&b)))
                    .unwrap_or(Ordering::Equal),
            }
        }
        _ => model::display_value(a)
            .to_lowercase()
            .cmp(&model::display_value(b).to_lowercase()),
    }
}
