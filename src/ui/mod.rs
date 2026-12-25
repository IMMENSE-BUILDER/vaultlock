use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Frame, Layout, Margin, RichText, ScrollArea,
    Sense, Stroke, StrokeKind, Vec2,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use vaultlock::{
    LockOptions, OperationPhase, OperationReport, PathStats, PayloadKind, ProgressUpdate,
    SecurityProfile, UnlockOptions, VaultHeader, VaultInspection, default_lock_output,
    default_unlock_dir, human_bytes, inspect_header, inspect_vault, is_vault_extension, lock_path,
    measure_path, password_strength, unlock_path,
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppTab {
    Lock,
    Unlock,
    Inspect,
}

#[derive(Debug, Clone)]
enum TargetInfo {
    Scanning,
    FileOrFolder(PathStats),
    Vault {
        header: VaultHeader,
        file_size: u64,
    },
    Error(String),
}

enum ScanMsg {
    Done {
        seq: u64,
        info: TargetInfo,
    },
}

enum WorkerMsg {
    Progress(ProgressUpdate),
    LockDone(Result<OperationReport, String>),
    UnlockDone(Result<OperationReport, String>),
    InspectDone(Result<VaultInspection, String>),
}

struct ActiveJob {
    label: String,
    started_at: Instant,
    phase: OperationPhase,
    bytes_done: u64,
    bytes_total: u64,
    cancel: Arc<AtomicBool>,
    rx: Receiver<WorkerMsg>,
}

enum ResultBanner {
    Success {
        title: String,
        details: String,
        reveal_path: Option<PathBuf>,
        can_verify_vault: Option<PathBuf>,
    },
    Error(String),
}

#[derive(Clone, Copy)]
struct Palette {
    bg: Color32,
    card: Color32,
    card_hover: Color32,
    input_bg: Color32,
    border: Color32,
    text: Color32,
    muted: Color32,
    accent: Color32,
    accent_hover: Color32,
    accent_text: Color32,
    accent_soft: Color32,
    warning: Color32,
    warning_soft: Color32,
    danger: Color32,
    danger_soft: Color32,
    success: Color32,
    success_soft: Color32,
}

impl Palette {
    fn dark() -> Self {
        Self {
            bg: Color32::from_rgb(15, 20, 26),
            card: Color32::from_rgb(23, 30, 39),
            card_hover: Color32::from_rgb(29, 38, 49),
            input_bg: Color32::from_rgb(11, 15, 20),
            border: Color32::from_rgb(41, 52, 66),
            text: Color32::from_rgb(232, 238, 245),
            muted: Color32::from_rgb(138, 152, 168),
            accent: Color32::from_rgb(16, 185, 129),
            accent_hover: Color32::from_rgb(52, 211, 153),
            accent_text: Color32::from_rgb(6, 26, 19),
            accent_soft: Color32::from_rgba_unmultiplied(16, 185, 129, 30),
            warning: Color32::from_rgb(245, 158, 11),
            warning_soft: Color32::from_rgba_unmultiplied(245, 158, 11, 28),
            danger: Color32::from_rgb(239, 68, 68),
            danger_soft: Color32::from_rgba_unmultiplied(239, 68, 68, 30),
            success: Color32::from_rgb(34, 197, 94),
            success_soft: Color32::from_rgba_unmultiplied(34, 197, 94, 28),
        }
    }

    fn light() -> Self {
        Self {
            bg: Color32::from_rgb(243, 246, 249),
            card: Color32::from_rgb(255, 255, 255),
            card_hover: Color32::from_rgb(247, 250, 252),
            input_bg: Color32::from_rgb(240, 243, 247),
            border: Color32::from_rgb(214, 222, 231),
            text: Color32::from_rgb(19, 27, 36),
            muted: Color32::from_rgb(91, 105, 120),
            accent: Color32::from_rgb(5, 150, 105),
            accent_hover: Color32::from_rgb(4, 120, 87),
            accent_text: Color32::from_rgb(255, 255, 255),
            accent_soft: Color32::from_rgba_unmultiplied(5, 150, 105, 24),
            warning: Color32::from_rgb(217, 119, 6),
            warning_soft: Color32::from_rgba_unmultiplied(217, 119, 6, 22),
            danger: Color32::from_rgb(220, 38, 38),
            danger_soft: Color32::from_rgba_unmultiplied(220, 38, 38, 22),
            success: Color32::from_rgb(22, 163, 74),
            success_soft: Color32::from_rgba_unmultiplied(22, 163, 74, 22),
        }
    }
}

/// Main desktop application state for VaultLock.
pub struct VaultLockApp {
    dark_mode: bool,
    tab: AppTab,
    target_path: Option<PathBuf>,
    target_info: Option<TargetInfo>,
    scan_seq: u64,
    scan_rx: Option<Receiver<ScanMsg>>,

    // Lock options
    lock_password: String,
    lock_confirm: String,
    lock_output: Option<PathBuf>,
    profile: SecurityProfile,
    delete_original_on_lock: bool,
    overwrite_on_lock: bool,
    show_lock_options: bool,

    // Unlock options
    unlock_password: String,
    unlock_output_dir: Option<PathBuf>,
    delete_vault_on_unlock: bool,
    overwrite_on_unlock: bool,
    show_unlock_options: bool,

    // Inspect options & result
    inspect_password: String,
    inspection: Option<VaultInspection>,
    inspect_filter: String,

    // Shared UI state
    show_passwords: bool,
    confirm_destructive_modal: Option<AppTab>,
    active_job: Option<ActiveJob>,
    banner: Option<ResultBanner>,
    styled_dark: Option<bool>,
}

impl VaultLockApp {
    pub fn new(initial_path: Option<PathBuf>) -> Self {
        let mut app = Self {
            dark_mode: true,
            tab: AppTab::Lock,
            target_path: None,
            target_info: None,
            scan_seq: 0,
            scan_rx: None,
            lock_password: String::new(),
            lock_confirm: String::new(),
            lock_output: None,
            profile: SecurityProfile::Standard,
            delete_original_on_lock: false,
            overwrite_on_lock: false,
            show_lock_options: false,
            unlock_password: String::new(),
            unlock_output_dir: None,
            delete_vault_on_unlock: false,
            overwrite_on_unlock: false,
            show_unlock_options: false,
            inspect_password: String::new(),
            inspection: None,
            inspect_filter: String::new(),
            show_passwords: false,
            confirm_destructive_modal: None,
            active_job: None,
            banner: None,
            styled_dark: None,
        };
        if let Some(path) = initial_path {
            app.set_target(path, true);
        }
        app
    }

    fn clear_secrets(&mut self) {
        self.lock_password.zeroize();
        self.lock_confirm.zeroize();
        self.unlock_password.zeroize();
        self.inspect_password.zeroize();
        self.show_passwords = false;
    }

    fn set_target(&mut self, path: PathBuf, auto_switch_tab: bool) {
        self.banner = None;
        self.inspection = None;
        self.inspect_filter.clear();
        let is_vault = is_vault_extension(&path);

        if auto_switch_tab {
            if is_vault {
                if self.tab == AppTab::Lock {
                    self.tab = AppTab::Unlock;
                }
            } else {
                self.tab = AppTab::Lock;
            }
        }

        if is_vault {
            self.unlock_output_dir = Some(default_unlock_dir(&path));
            self.lock_output = None;
        } else {
            self.lock_output = Some(default_lock_output(&path));
            self.unlock_output_dir = None;
        }

        self.target_path = Some(path.clone());
        self.target_info = Some(TargetInfo::Scanning);
        self.scan_seq += 1;
        let seq = self.scan_seq;
        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);

        thread::spawn(move || {
            let info = if is_vault {
                match inspect_header(&path) {
                    Ok((header, file_size)) => TargetInfo::Vault { header, file_size },
                    Err(e) => TargetInfo::Error(e.to_string()),
                }
            } else {
                match measure_path(&path, None) {
                    Ok(stats) => TargetInfo::FileOrFolder(stats),
                    Err(e) => TargetInfo::Error(e.to_string()),
                }
            };
            let _ = tx.send(ScanMsg::Done { seq, info });
        });
    }

    fn clear_target(&mut self) {
        self.target_path = None;
        self.target_info = None;
        self.scan_rx = None;
        self.lock_output = None;
        self.unlock_output_dir = None;
        self.inspection = None;
        self.inspect_filter.clear();
        self.banner = None;
        self.clear_secrets();
    }

    fn apply_theme(&mut self, ctx: &egui::Context) {
        if self.styled_dark == Some(self.dark_mode) {
            return;
        }
        let p = self.palette();
        let mut visuals = if self.dark_mode {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.panel_fill = p.bg;
        visuals.window_fill = p.card;
        visuals.extreme_bg_color = p.input_bg;
        visuals.faint_bg_color = p.card_hover;
        visuals.widgets.noninteractive.bg_fill = p.card;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
        visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

        visuals.widgets.inactive.bg_fill = p.card_hover;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

        visuals.widgets.hovered.bg_fill = p.card_hover;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

        visuals.widgets.active.bg_fill = p.accent_soft;
        visuals.widgets.active.bg_stroke = Stroke::new(1.2, p.accent);
        visuals.widgets.active.fg_stroke = Stroke::new(1.0, p.text);
        visuals.widgets.active.corner_radius = CornerRadius::same(8);

        visuals.selection.bg_fill = p.accent_soft;
        visuals.selection.stroke = Stroke::new(1.0, p.accent);

        let theme = if self.dark_mode {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        };
        ctx.set_theme(theme);
        ctx.style_mut_of(theme, |style| {
            style.visuals = visuals;
            style.spacing.item_spacing = Vec2::new(8.0, 8.0);
            style.spacing.button_padding = Vec2::new(12.0, 7.0);
            style.spacing.text_edit_width = 280.0;
        });
        self.styled_dark = Some(self.dark_mode);
    }

    fn palette(&self) -> Palette {
        if self.dark_mode {
            Palette::dark()
        } else {
            Palette::light()
        }
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.scan_rx {
            let mut got = None;
            while let Ok(msg) = rx.try_recv() {
                got = Some(msg);
            }
            if let Some(ScanMsg::Done { seq, info }) = got
                && seq == self.scan_seq
            {
                self.target_info = Some(info);
                self.scan_rx = None;
            }
        }

        let mut finished = false;
        if let Some(job) = &mut self.active_job {
            while let Ok(msg) = job.rx.try_recv() {
                match msg {
                    WorkerMsg::Progress(u) => {
                        job.phase = u.phase;
                        job.bytes_done = u.bytes_done;
                        job.bytes_total = u.bytes_total;
                    }
                    WorkerMsg::LockDone(res) => {
                        finished = true;
                        match res {
                            Ok(report) => {
                                let out = report.output_path.clone();
                                let kind_label = report.payload_kind.label();
                                let deleted_note = if report.original_deleted {
                                    " · Original removed"
                                } else {
                                    " · Original kept"
                                };
                                let details = format!(
                                    "{kind_label} · {} -> {} in {:.2}s{deleted_note}",
                                    human_bytes(report.input_bytes),
                                    human_bytes(report.output_bytes),
                                    report.elapsed.as_secs_f32()
                                );
                                self.banner = Some(ResultBanner::Success {
                                    title: format!("Locked \"{}\"", report.original_name),
                                    details,
                                    reveal_path: out.clone(),
                                    can_verify_vault: out,
                                });
                            }
                            Err(e) => {
                                self.banner = Some(ResultBanner::Error(e));
                            }
                        }
                    }
                    WorkerMsg::UnlockDone(res) => {
                        finished = true;
                        match res {
                            Ok(report) => {
                                let deleted_note = if report.original_deleted {
                                    " · Vault deleted"
                                } else {
                                    " · Vault kept"
                                };
                                let count_note = match report.payload_kind {
                                    PayloadKind::SingleFile => "1 file".to_string(),
                                    PayloadKind::FolderArchive => format!(
                                        "{} files, {} folders",
                                        report.file_count, report.dir_count
                                    ),
                                };
                                let details = format!(
                                    "{count_note} · {} in {:.2}s{deleted_note}",
                                    human_bytes(report.output_bytes),
                                    report.elapsed.as_secs_f32()
                                );
                                self.banner = Some(ResultBanner::Success {
                                    title: format!("Unlocked \"{}\"", report.original_name),
                                    details,
                                    reveal_path: report.output_path,
                                    can_verify_vault: None,
                                });
                            }
                            Err(e) => {
                                self.banner = Some(ResultBanner::Error(e));
                            }
                        }
                    }
                    WorkerMsg::InspectDone(res) => {
                        finished = true;
                        match res {
                            Ok(insp) => {
                                let count = insp.entries.len();
                                let details = format!(
                                    "{} · {} entr{} · {} plaintext · {:.2}s",
                                    insp.header.payload_kind.label(),
                                    count,
                                    if count == 1 { "y" } else { "ies" },
                                    human_bytes(insp.total_plaintext_bytes),
                                    insp.elapsed.as_secs_f32()
                                );
                                self.banner = Some(ResultBanner::Success {
                                    title: "Authentic — integrity verified".to_string(),
                                    details,
                                    reveal_path: None,
                                    can_verify_vault: None,
                                });
                                self.inspection = Some(insp);
                            }
                            Err(e) => {
                                self.inspection = None;
                                self.banner = Some(ResultBanner::Error(e));
                            }
                        }
                    }
                }
            }
            if !finished {
                ctx.request_repaint_after(Duration::from_millis(50));
            }
        }

        if finished {
            self.active_job = None;
            self.clear_secrets();
        }
    }

    fn handle_drops(&mut self, ctx: &egui::Context) -> bool {
        if self.active_job.is_some() {
            return false;
        }
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(file) = dropped.first() {
            let path = file.path().to_path_buf();
            self.set_target(path, true);
        }
        hovering
    }

    fn start_lock(&mut self, ctx: &egui::Context) {
        let Some(input) = self.target_path.clone() else {
            return;
        };
        let mut opts = LockOptions::new(input, self.profile.params());
        opts.output = self.lock_output.clone();
        opts.overwrite = self.overwrite_on_lock;
        opts.delete_original = self.delete_original_on_lock;

        let password = Zeroizing::new(std::mem::take(&mut self.lock_password));
        self.lock_confirm.zeroize();
        self.banner = None;

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();

        self.active_job = Some(ActiveJob {
            label: "Locking vault…".to_string(),
            started_at: Instant::now(),
            phase: OperationPhase::Scanning,
            bytes_done: 0,
            bytes_total: 0,
            cancel,
            rx,
        });

        thread::spawn(move || {
            let tx_prog = tx.clone();
            let prog_ctx = repaint_ctx.clone();
            let res = lock_path(&opts, &password, Some(&cancel_worker), |u| {
                let _ = tx_prog.send(WorkerMsg::Progress(u));
                prog_ctx.request_repaint();
            })
            .map_err(|e| e.to_string());
            let _ = tx.send(WorkerMsg::LockDone(res));
            repaint_ctx.request_repaint();
        });
    }

    fn start_unlock(&mut self, ctx: &egui::Context) {
        let Some(vault) = self.target_path.clone() else {
            return;
        };
        let mut opts = UnlockOptions::new(vault);
        opts.output_dir = self.unlock_output_dir.clone();
        opts.overwrite = self.overwrite_on_unlock;
        opts.delete_vault = self.delete_vault_on_unlock;

        let password = Zeroizing::new(std::mem::take(&mut self.unlock_password));
        self.banner = None;

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();

        self.active_job = Some(ActiveJob {
            label: "Unlocking vault…".to_string(),
            started_at: Instant::now(),
            phase: OperationPhase::DerivingKey,
            bytes_done: 0,
            bytes_total: 0,
            cancel,
            rx,
        });

        thread::spawn(move || {
            let tx_prog = tx.clone();
            let prog_ctx = repaint_ctx.clone();
            let res = unlock_path(&opts, &password, Some(&cancel_worker), |u| {
                let _ = tx_prog.send(WorkerMsg::Progress(u));
                prog_ctx.request_repaint();
            })
            .map_err(|e| e.to_string());
            let _ = tx.send(WorkerMsg::UnlockDone(res));
            repaint_ctx.request_repaint();
        });
    }

    fn start_inspect(&mut self, ctx: &egui::Context) {
        let Some(vault) = self.target_path.clone() else {
            return;
        };
        let password = Zeroizing::new(std::mem::take(&mut self.inspect_password));
        self.banner = None;
        self.inspection = None;

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();

        self.active_job = Some(ActiveJob {
            label: "Verifying & listing vault…".to_string(),
            started_at: Instant::now(),
            phase: OperationPhase::DerivingKey,
            bytes_done: 0,
            bytes_total: 0,
            cancel,
            rx,
        });

        thread::spawn(move || {
            let tx_prog = tx.clone();
            let prog_ctx = repaint_ctx.clone();
            let res = inspect_vault(&vault, &password, Some(&cancel_worker), |u| {
                let _ = tx_prog.send(WorkerMsg::Progress(u));
                prog_ctx.request_repaint();
            })
            .map_err(|e| e.to_string());
            let _ = tx.send(WorkerMsg::InspectDone(res));
            repaint_ctx.request_repaint();
        });
    }

    fn render_header(&mut self, ui: &mut egui::Ui, p: Palette) {
        ui.horizontal(|ui| {
            draw_shield_badge(ui, p.accent, p.accent_text, 32.0);
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(
                    RichText::new("VaultLock")
                        .size(19.0)
                        .strong()
                        .color(p.text),
                );
                ui.label(
                    RichText::new("Argon2id  ·  XChaCha20-Poly1305  ·  Local-only")
                        .size(11.0)
                        .color(p.muted),
                );
            });

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let theme_label = if self.dark_mode { "Light" } else { "Dark" };
                let btn = egui::Button::new(RichText::new(theme_label).size(12.0).color(p.muted))
                    .fill(p.card)
                    .stroke(Stroke::new(1.0, p.border))
                    .corner_radius(CornerRadius::same(16));
                if ui.add(btn).clicked() {
                    self.dark_mode = !self.dark_mode;
                }
            });
        });
    }

    fn render_tabs(&mut self, ui: &mut egui::Ui, p: Palette) {
        let busy = self.active_job.is_some();
        Frame::new()
            .fill(p.card)
            .stroke(Stroke::new(1.0, p.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(4))
            .show(ui, |ui| {
                ui.columns(3, |cols| {
                    let tabs = [
                        (AppTab::Lock, "Lock"),
                        (AppTab::Unlock, "Unlock"),
                        (AppTab::Inspect, "Verify & List"),
                    ];
                    for (idx, (tab, label)) in tabs.into_iter().enumerate() {
                        let col_ui = &mut cols[idx];
                        let selected = self.tab == tab;
                        let desired = Vec2::new(col_ui.available_width(), 30.0);
                        let (rect, response) = col_ui.allocate_exact_size(
                            desired,
                            if !busy { Sense::click() } else { Sense::hover() },
                        );
                        let fill = if selected {
                            p.accent
                        } else if !busy && response.hovered() {
                            p.card_hover
                        } else {
                            Color32::TRANSPARENT
                        };
                        let text_color = if selected {
                            p.accent_text
                        } else if !busy && response.hovered() {
                            p.text
                        } else {
                            p.muted
                        };
                        col_ui
                            .painter()
                            .rect_filled(rect, CornerRadius::same(8), fill);
                        let galley = egui::WidgetText::from(
                            RichText::new(label)
                                .size(13.5)
                                .strong()
                                .color(text_color),
                        )
                        .into_galley(
                            col_ui,
                            Some(egui::TextWrapMode::Extend),
                            rect.width(),
                            egui::TextStyle::Button,
                        );
                        let text_pos = rect.center() - galley.size() * 0.5;
                        col_ui.painter().galley(text_pos, galley, text_color);
                        if !busy && response.hovered() {
                            col_ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        if !busy && response.clicked() && !selected {
                            self.tab = tab;
                            self.banner = None;
                            self.inspection = None;
                        }
                    }
                });
            });
    }

    fn render_target_card(&mut self, ui: &mut egui::Ui, p: Palette, hovering_file: bool) {
        let busy = self.active_job.is_some();
        let border_color = if hovering_file { p.accent } else { p.border };
        let fill_color = if hovering_file {
            p.accent_soft
        } else {
            p.card
        };
        let stroke_w = if hovering_file { 2.0 } else { 1.0 };

        Frame::new()
            .fill(fill_color)
            .stroke(Stroke::new(stroke_w, border_color))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(16, 12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());

                if hovering_file {
                    ui.vertical_centered(|ui| {
                        ui.add_space(16.0);
                        ui.label(
                            RichText::new("Release to load into VaultLock")
                                .size(15.0)
                                .strong()
                                .color(p.accent),
                        );
                        ui.add_space(16.0);
                    });
                    return;
                }

                let Some(path) = self.target_path.clone() else {
                    ui.vertical_centered(|ui| {
                        let empty_icon = match self.tab {
                            AppTab::Lock => TargetIcon::Folder,
                            AppTab::Unlock | AppTab::Inspect => TargetIcon::Vault,
                        };
                        draw_target_icon(ui, empty_icon, p, 32.0);
                        ui.add_space(4.0);
                        let headline = match self.tab {
                            AppTab::Lock => "Drop a file or folder here to lock",
                            AppTab::Unlock => "Drop a .vlock vault here to unlock",
                            AppTab::Inspect => "Drop a .vlock vault here to verify & list",
                        };
                        ui.label(RichText::new(headline).size(14.5).strong().color(p.text));
                        ui.label(
                            RichText::new("Or choose an item from disk")
                                .size(11.5)
                                .color(p.muted),
                        );
                        ui.add_space(6.0);
                        if self.tab == AppTab::Lock {
                            let row_w = 132.0 * 2.0 + ui.spacing().item_spacing.x;
                            ui.allocate_ui_with_layout(
                                Vec2::new(row_w, 30.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    if ui
                                        .add_enabled(
                                            !busy,
                                            egui::Button::new("Choose File…")
                                                .min_size(Vec2::new(132.0, 30.0)),
                                        )
                                        .clicked()
                                        && let Some(picked) = rfd::FileDialog::new().pick_file()
                                    {
                                        self.set_target(picked, false);
                                    }
                                    if ui
                                        .add_enabled(
                                            !busy,
                                            egui::Button::new("Choose Folder…")
                                                .min_size(Vec2::new(132.0, 30.0)),
                                        )
                                        .clicked()
                                        && let Some(picked) = rfd::FileDialog::new().pick_folder()
                                    {
                                        self.set_target(picked, false);
                                    }
                                },
                            );
                        } else if ui
                            .add_enabled(
                                !busy,
                                egui::Button::new("Choose Vault…")
                                    .min_size(Vec2::new(146.0, 30.0)),
                            )
                            .clicked()
                            && let Some(picked) = rfd::FileDialog::new()
                                .add_filter("VaultLock Vault", &["vlock"])
                                .pick_file()
                        {
                            self.set_target(picked, false);
                        }
                    });
                    return;
                };

                let file_name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.to_string_lossy().to_string());
                let is_vault = is_vault_extension(&path);

                ui.horizontal(|ui| {
                    let badge_kind = if is_vault {
                        TargetIcon::Vault
                    } else if matches!(self.target_info, Some(TargetInfo::FileOrFolder(s)) if s.is_dir)
                    {
                        TargetIcon::Folder
                    } else {
                        TargetIcon::File
                    };
                    draw_target_icon(ui, badge_kind, p, 36.0);
                    ui.add_space(6.0);

                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(RichText::new(file_name).size(14.5).strong().color(p.text));
                        let path_text = shorten_middle(&path.to_string_lossy(), 54);
                        ui.label(RichText::new(path_text).size(11.5).color(p.muted))
                            .on_hover_text(path.to_string_lossy().to_string());

                        match &self.target_info {
                            Some(TargetInfo::Scanning) | None => {
                                ui.label(
                                    RichText::new("Scanning…").size(11.5).color(p.muted),
                                );
                            }
                            Some(TargetInfo::FileOrFolder(s)) => {
                                let meta_line = if s.is_dir {
                                    format!(
                                        "Folder  ·  {} files, {} folders  ·  {}",
                                        s.file_count,
                                        s.dir_count,
                                        human_bytes(s.total_bytes)
                                    )
                                } else {
                                    format!("File  ·  {}", human_bytes(s.total_bytes))
                                };
                                ui.label(RichText::new(meta_line).size(11.5).color(p.accent));
                            }
                            Some(TargetInfo::Vault { header, file_size }) => {
                                let meta_line = format!(
                                    "{}  ·  {}  ·  {}",
                                    header.payload_kind.label(),
                                    header.profile_label(),
                                    human_bytes(*file_size)
                                );
                                ui.label(RichText::new(meta_line).size(11.5).color(p.accent));
                            }
                            Some(TargetInfo::Error(err)) => {
                                ui.label(RichText::new(err).size(11.5).color(p.danger));
                            }
                        }
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(RichText::new("Clear").size(11.5)),
                            )
                            .clicked()
                        {
                            self.clear_target();
                        }
                    });
                });
            });
    }

    fn render_lock_panel(&mut self, ui: &mut egui::Ui, p: Palette, ctx: &egui::Context) {
        let busy = self.active_job.is_some();
        let target_valid = matches!(self.target_info, Some(TargetInfo::FileOrFolder(_)));
        let is_dir = matches!(
            self.target_info,
            Some(TargetInfo::FileOrFolder(s)) if s.is_dir
        );
        let mut submit_by_enter = false;

        card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Encryption Password").size(13.0).strong().color(p.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let eye = if self.show_passwords { "Hide" } else { "Show" };
                    if ui
                        .add(
                            egui::Button::new(RichText::new(eye).size(11.5).color(p.muted))
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::NONE),
                        )
                        .clicked()
                    {
                        self.show_passwords = !self.show_passwords;
                    }
                });
            });

            let _pw_resp = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut self.lock_password)
                    .id_salt("lock_pw_primary")
                    .password(!self.show_passwords)
                    .hint_text("Choose a strong password or passphrase")
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 8)),
            );

            let (score, hint) = password_strength(&self.lock_password);
            render_strength_meter(ui, p, score, hint);

            ui.add_space(2.0);
            ui.label(RichText::new("Confirm Password").size(12.5).color(p.muted));
            let confirm_resp = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut self.lock_confirm)
                    .id_salt("lock_pw_confirm")
                    .password(!self.show_passwords)
                    .hint_text("Re-enter password")
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 8)),
            );
            if confirm_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit_by_enter = true;
            }

            let passwords_match =
                !self.lock_password.is_empty() && self.lock_password == self.lock_confirm;
            if !self.lock_confirm.is_empty() {
                if passwords_match {
                    ui.label(RichText::new("Passwords match").size(11.5).color(p.success));
                } else {
                    ui.label(
                        RichText::new("Passwords do not match")
                            .size(11.5)
                            .color(p.danger),
                    );
                }
            }

            if self.target_path.is_some() {
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Save as:").size(12.0).color(p.muted));
                    let out_display = self
                        .lock_output
                        .as_ref()
                        .map(|o| shorten_middle(&o.to_string_lossy(), 44))
                        .unwrap_or_else(|| "—".to_string());
                    ui.label(RichText::new(out_display).size(12.0).color(p.text));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(RichText::new("Change…").size(11.5)),
                            )
                            .clicked()
                        {
                            let mut dlg = rfd::FileDialog::new()
                                .add_filter("VaultLock Vault", &["vlock"]);
                            if let Some(cur) = &self.lock_output {
                                if let Some(parent) = cur.parent() {
                                    dlg = dlg.set_directory(parent);
                                }
                                if let Some(name) = cur.file_name() {
                                    dlg = dlg.set_file_name(name.to_string_lossy());
                                }
                            }
                            if let Some(picked) = dlg.save_file() {
                                let final_out = if is_vault_extension(&picked) {
                                    picked
                                } else {
                                    picked.with_extension("vlock")
                                };
                                self.lock_output = Some(final_out);
                            }
                        }
                    });
                });
            }
        });

        ui.add_space(8.0);
        card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let header_label = if self.show_lock_options {
                "Security & Options  ▾".to_string()
            } else {
                format!("Security & Options  ·  {}  ▸", self.profile.label())
            };
            if ui
                .add(
                    egui::Button::new(RichText::new(header_label).size(12.5).strong().color(p.text))
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::NONE),
                )
                .clicked()
            {
                self.show_lock_options = !self.show_lock_options;
            }

            if self.show_lock_options {
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Argon2id Strength Preset")
                        .size(12.0)
                        .color(p.muted),
                );
                ui.horizontal(|ui| {
                    for preset in [
                        SecurityProfile::Standard,
                        SecurityProfile::High,
                        SecurityProfile::Paranoid,
                    ] {
                        let active = self.profile == preset;
                        let btn = egui::Button::new(
                            RichText::new(preset.label())
                                .size(12.0)
                                .color(if active { p.accent_text } else { p.text }),
                        )
                        .fill(if active { p.accent } else { p.input_bg })
                        .stroke(Stroke::new(
                            1.0,
                            if active { p.accent } else { p.border },
                        ));
                        if ui.add_enabled(!busy, btn).clicked() {
                            self.profile = preset;
                        }
                    }
                });
                ui.label(
                    RichText::new(self.profile.description())
                        .size(11.5)
                        .color(p.muted),
                );
                ui.add_space(4.0);
                ui.checkbox(
                    &mut self.delete_original_on_lock,
                    "Delete original after verified lock (skips Recycle Bin)",
                );
                if self.delete_original_on_lock {
                    warning_box(
                        ui,
                        p,
                        "Original files are permanently deleted after the vault is written & synced. Note: SSD wear-leveling prevents guaranteed hardware erasure.",
                    );
                }
                ui.checkbox(
                    &mut self.overwrite_on_lock,
                    "Allow overwriting an existing .vlock file",
                );
            }
        });

        ui.add_space(6.0);
        let ready = !busy
            && target_valid
            && !self.lock_password.is_empty()
            && self.lock_password == self.lock_confirm;
        let btn_text = if is_dir {
            "Lock Folder"
        } else {
            "Lock File"
        };
        let clicked = primary_button(ui, p, btn_text, ready);
        if (clicked || submit_by_enter) && ready {
            if self.delete_original_on_lock {
                self.confirm_destructive_modal = Some(AppTab::Lock);
            } else {
                self.start_lock(ctx);
            }
        }
    }

    fn render_unlock_panel(&mut self, ui: &mut egui::Ui, p: Palette, ctx: &egui::Context) {
        let busy = self.active_job.is_some();
        let target_valid = matches!(self.target_info, Some(TargetInfo::Vault { .. }));
        let mut submit_by_enter = false;

        card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Vault Password").size(13.0).strong().color(p.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let eye = if self.show_passwords { "Hide" } else { "Show" };
                    if ui
                        .add(
                            egui::Button::new(RichText::new(eye).size(11.5).color(p.muted))
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::NONE),
                        )
                        .clicked()
                    {
                        self.show_passwords = !self.show_passwords;
                    }
                });
            });

            let resp = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut self.unlock_password)
                    .password(!self.show_passwords)
                    .hint_text("Enter password to decrypt and extract")
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 8)),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit_by_enter = true;
            }

            if self.target_path.is_some() {
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Extract to:").size(12.0).color(p.muted));
                    let dir_display = self
                        .unlock_output_dir
                        .as_ref()
                        .map(|d| shorten_middle(&d.to_string_lossy(), 42))
                        .unwrap_or_else(|| "—".to_string());
                    ui.label(RichText::new(dir_display).size(12.0).color(p.text));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(RichText::new("Choose…").size(11.5)),
                            )
                            .clicked()
                            && let Some(picked) = rfd::FileDialog::new().pick_folder()
                        {
                            self.unlock_output_dir = Some(picked);
                        }
                    });
                });
            }
        });

        ui.add_space(8.0);
        card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let label = if self.show_unlock_options {
                "Options  ▾"
            } else {
                "Options  ▸"
            };
            if ui
                .add(
                    egui::Button::new(RichText::new(label).size(12.5).strong().color(p.text))
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::NONE),
                )
                .clicked()
            {
                self.show_unlock_options = !self.show_unlock_options;
            }

            if self.show_unlock_options {
                ui.add_space(4.0);
                ui.checkbox(
                    &mut self.delete_vault_on_unlock,
                    "Delete .vlock file after verified extraction",
                );
                if self.delete_vault_on_unlock {
                    warning_box(
                        ui,
                        p,
                        "The encrypted .vlock copy will be permanently deleted once all files are verified and extracted.",
                    );
                }
                ui.checkbox(
                    &mut self.overwrite_on_unlock,
                    "Allow overwriting existing files at destination",
                );
            }
        });

        ui.add_space(10.0);
        let ready = !busy && target_valid && !self.unlock_password.is_empty();
        let clicked = primary_button(ui, p, "Unlock Vault", ready);
        if (clicked || submit_by_enter) && ready {
            if self.delete_vault_on_unlock {
                self.confirm_destructive_modal = Some(AppTab::Unlock);
            } else {
                self.start_unlock(ctx);
            }
        }
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new("Full stream is authenticated before anything is moved into place.")
                    .size(11.5)
                    .color(p.muted),
            );
        });
    }

    fn render_inspect_panel(&mut self, ui: &mut egui::Ui, p: Palette, ctx: &egui::Context) {
        let busy = self.active_job.is_some();
        let target_valid = matches!(self.target_info, Some(TargetInfo::Vault { .. }));
        let mut submit_by_enter = false;

        card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("Vault Password").size(13.0).strong().color(p.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let eye = if self.show_passwords { "Hide" } else { "Show" };
                    if ui
                        .add(
                            egui::Button::new(RichText::new(eye).size(11.5).color(p.muted))
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::NONE),
                        )
                        .clicked()
                    {
                        self.show_passwords = !self.show_passwords;
                    }
                });
            });

            let resp = ui.add_enabled(
                !busy,
                egui::TextEdit::singleline(&mut self.inspect_password)
                    .password(!self.show_passwords)
                    .hint_text("Checks full integrity and lists contents (no files extracted)")
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(10, 8)),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit_by_enter = true;
            }
        });

        ui.add_space(8.0);
        let ready = !busy && target_valid && !self.inspect_password.is_empty();
        let clicked = primary_button(ui, p, "Verify & List Contents", ready);
        if (clicked || submit_by_enter) && ready {
            self.start_inspect(ctx);
        }

        if let Some(insp) = &self.inspection {
            ui.add_space(8.0);
            card_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Contents of \"{}\"", insp.original_name))
                            .size(13.0)
                            .strong()
                            .color(p.text),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.inspect_filter)
                                .hint_text("Filter…")
                                .desired_width(140.0),
                        );
                    });
                });
                ui.add_space(4.0);
                let needle = self.inspect_filter.trim().to_ascii_lowercase();
                ScrollArea::vertical()
                    .max_height(190.0)
                    .show(ui, |ui| {
                        let mut shown = 0usize;
                        for entry in &insp.entries {
                            if !needle.is_empty()
                                && !entry.path.to_ascii_lowercase().contains(&needle)
                            {
                                continue;
                            }
                            shown += 1;
                            ui.horizontal(|ui| {
                                let kind_tag = if entry.is_dir { "DIR" } else { "FILE" };
                                let tag_color = if entry.is_dir { p.accent } else { p.muted };
                                ui.label(
                                    RichText::new(kind_tag)
                                        .font(FontId::monospace(10.5))
                                        .color(tag_color),
                                );
                                ui.label(
                                    RichText::new(&entry.path)
                                        .font(FontId::monospace(11.5))
                                        .color(p.text),
                                );
                                if !entry.is_dir {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(
                                            RichText::new(human_bytes(entry.size))
                                                .size(11.0)
                                                .color(p.muted),
                                        );
                                    });
                                }
                            });
                        }
                        if shown == 0 {
                            ui.label(
                                RichText::new("No entries match filter.")
                                    .size(12.0)
                                    .color(p.muted),
                            );
                        }
                    });
            });
        }
    }

    fn render_active_job(&mut self, ui: &mut egui::Ui, p: Palette) {
        let Some(job) = &self.active_job else {
            return;
        };
        ui.add_space(8.0);
        Frame::new()
            .fill(p.card)
            .stroke(Stroke::new(1.2, p.accent))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                let elapsed = job.started_at.elapsed().as_secs_f32();
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(job.phase.label())
                            .size(13.0)
                            .strong()
                            .color(p.text),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let cancel_btn =
                            egui::Button::new(RichText::new("Cancel").size(12.0).color(p.danger))
                                .fill(p.danger_soft)
                                .stroke(Stroke::new(1.0, p.danger));
                        if ui.add(cancel_btn).clicked() {
                            job.cancel.store(true, Ordering::Relaxed);
                        }
                    });
                });
                ui.add_space(6.0);

                let fraction = if job.phase == OperationPhase::DerivingKey
                    || job.phase == OperationPhase::Scanning
                    || job.bytes_total == 0
                {
                    None
                } else {
                    Some((job.bytes_done as f32 / job.bytes_total as f32).clamp(0.0, 1.0))
                };

                if let Some(frac) = fraction {
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .fill(p.accent)
                            .desired_height(10.0)
                            .show_percentage(),
                    );
                } else {
                    ui.add(
                        egui::ProgressBar::new(0.0)
                            .animate(true)
                            .fill(p.accent)
                            .desired_height(10.0),
                    );
                }

                ui.horizontal(|ui| {
                    let bytes_txt = if job.bytes_total > 0 {
                        format!(
                            "{} / {}",
                            human_bytes(job.bytes_done.min(job.bytes_total)),
                            human_bytes(job.bytes_total)
                        )
                    } else {
                        job.label.clone()
                    };
                    ui.label(RichText::new(bytes_txt).size(11.5).color(p.muted));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let speed = if elapsed > 0.25 && job.bytes_done > 0 {
                            format!(
                                "{:.1} MiB/s  ·  {:.1}s",
                                (job.bytes_done as f64 / 1_048_576.0) / elapsed as f64,
                                elapsed
                            )
                        } else {
                            format!("{elapsed:.1}s")
                        };
                        ui.label(RichText::new(speed).size(11.5).color(p.muted));
                    });
                });
            });
    }

    fn render_banner(&mut self, ui: &mut egui::Ui, p: Palette) {
        let Some(banner) = self.banner.as_ref() else {
            return;
        };
        ui.add_space(8.0);
        let mut dismiss = false;
        let mut verify_vault: Option<PathBuf> = None;

        match banner {
            ResultBanner::Success {
                title,
                details,
                reveal_path,
                can_verify_vault,
            } => {
                Frame::new()
                    .fill(p.success_soft)
                    .stroke(Stroke::new(1.0, p.success))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(title).size(13.5).strong().color(p.success),
                                );
                                ui.label(RichText::new(details).size(11.5).color(p.text));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new("Dismiss").size(11.5))
                                            .fill(Color32::TRANSPARENT)
                                            .stroke(Stroke::NONE),
                                    )
                                    .clicked()
                                {
                                    dismiss = true;
                                }
                            });
                        });
                        if reveal_path.is_some() || can_verify_vault.is_some() {
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                if let Some(path) = reveal_path
                                    && ui.button("Show in Explorer").clicked()
                                {
                                    reveal_in_explorer(path);
                                }
                                if let Some(vpath) = can_verify_vault
                                    && ui.button("Verify Vault").clicked()
                                {
                                    verify_vault = Some(vpath.clone());
                                }
                            });
                        }
                    });
            }
            ResultBanner::Error(msg) => {
                Frame::new()
                    .fill(p.danger_soft)
                    .stroke(Stroke::new(1.0, p.danger))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Operation Failed")
                                        .size(13.0)
                                        .strong()
                                        .color(p.danger),
                                );
                                ui.label(RichText::new(msg).size(12.0).color(p.text));
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new("Dismiss").size(11.5))
                                            .fill(Color32::TRANSPARENT)
                                            .stroke(Stroke::NONE),
                                    )
                                    .clicked()
                                {
                                    dismiss = true;
                                }
                            });
                        });
                    });
            }
        }

        if let Some(vpath) = verify_vault {
            self.tab = AppTab::Inspect;
            self.set_target(vpath, false);
        } else if dismiss {
            self.banner = None;
        }
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context, p: Palette) {
        let Some(action) = self.confirm_destructive_modal else {
            return;
        };
        let mut cancel = false;
        let mut proceed = false;

        let (title, body, confirm_label) = match action {
            AppTab::Lock => (
                "Delete original after locking?",
                "After the .vlock file is written and flushed to disk, your original unencrypted file or folder will be permanently deleted (skipping the Recycle Bin).\n\nMake sure you remember your password — there is no recovery.",
                "Lock & Delete Original",
            ),
            _ => (
                "Delete vault after unlocking?",
                "After every chunk is verified and extracted safely, the .vlock vault file will be permanently deleted (skipping the Recycle Bin).",
                "Unlock & Delete Vault",
            ),
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .fixed_size(Vec2::new(380.0, 150.0))
            .show(ctx, |ui| {
                ui.label(RichText::new(body).size(12.5).color(p.text));
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let danger_btn = egui::Button::new(
                            RichText::new(confirm_label)
                                .size(12.5)
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(p.danger)
                        .stroke(Stroke::NONE);
                        if ui.add(danger_btn).clicked() {
                            proceed = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });
            });

        if cancel {
            self.confirm_destructive_modal = None;
        } else if proceed {
            self.confirm_destructive_modal = None;
            match action {
                AppTab::Lock => self.start_lock(ctx),
                AppTab::Unlock => self.start_unlock(ctx),
                AppTab::Inspect => {}
            }
        }
    }
}

impl Drop for VaultLockApp {
    fn drop(&mut self) {
        self.clear_secrets();
    }
}

impl eframe::App for VaultLockApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.apply_theme(&ctx);
        self.poll_background(&ctx);
        let hovering = self.handle_drops(&ctx);
        let p = self.palette();

        egui::Panel::bottom("vaultlock_footer")
            .frame(
                Frame::new()
                    .fill(p.bg)
                    .inner_margin(Margin::symmetric(20, 6)),
            )
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("No passwords stored  ·  Open .vlock v1 format  ·  Drag & drop anywhere")
                            .size(11.0)
                            .color(p.muted),
                    );
                });
            });

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(p.bg)
                    .inner_margin(Margin::symmetric(20, 12)),
            )
            .show(ui, |ui| {
                self.render_header(ui, p);
                ui.add_space(8.0);
                self.render_tabs(ui, p);
                ui.add_space(8.0);

                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.render_target_card(ui, p, hovering);
                        ui.add_space(8.0);

                        match self.tab {
                            AppTab::Lock => self.render_lock_panel(ui, p, &ctx),
                            AppTab::Unlock => self.render_unlock_panel(ui, p, &ctx),
                            AppTab::Inspect => self.render_inspect_panel(ui, p, &ctx),
                        }

                        self.render_active_job(ui, p);
                        self.render_banner(ui, p);
                    });
            });

        self.render_confirm_modal(&ctx, p);
    }
}

fn card_frame(p: Palette) -> Frame {
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(14, 10))
}

fn primary_button(ui: &mut egui::Ui, p: Palette, label: &str, enabled: bool) -> bool {
    let desired = Vec2::new(ui.available_width(), 38.0);
    let (rect, response) = ui.allocate_exact_size(desired, if enabled { Sense::click() } else { Sense::hover() });
    let fill = if !enabled {
        p.card_hover
    } else if response.is_pointer_button_down_on() {
        p.accent
    } else if response.hovered() {
        p.accent_hover
    } else {
        p.accent
    };
    let text_color = if enabled { p.accent_text } else { p.muted };
    ui.painter().rect_filled(rect, CornerRadius::same(10), fill);
    let galley = egui::WidgetText::from(RichText::new(label).size(14.0).strong().color(text_color))
        .into_galley(ui, Some(egui::TextWrapMode::Extend), rect.width(), egui::TextStyle::Button);
    let text_pos = rect.center() - galley.size() * 0.5;
    ui.painter().galley(text_pos, galley, text_color);
    if enabled && response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    enabled && response.clicked()
}

fn warning_box(ui: &mut egui::Ui, p: Palette, text: &str) {
    Frame::new()
        .fill(p.warning_soft)
        .stroke(Stroke::new(1.0, p.warning))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(text).size(11.5).color(p.warning));
        });
}

fn render_strength_meter(ui: &mut egui::Ui, p: Palette, score: u8, hint: &str) {
    let color = match score {
        0 => p.border,
        1 => p.danger,
        2 => p.warning,
        3 => p.accent,
        _ => p.success,
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let seg_w = ((ui.available_width() - 12.0) / 4.0).max(20.0);
        for i in 0..4u8 {
            let (rect, _) = ui.allocate_exact_size(Vec2::new(seg_w, 4.0), Sense::hover());
            let fill = if i < score { color } else { p.border };
            ui.painter().rect_filled(rect, CornerRadius::same(2), fill);
        }
    });
    ui.label(
        RichText::new(hint)
            .size(11.0)
            .color(if score == 0 { p.muted } else { color }),
    );
}

#[derive(Clone, Copy)]
enum TargetIcon {
    File,
    Folder,
    Vault,
}

fn draw_target_icon(ui: &mut egui::Ui, kind: TargetIcon, p: Palette, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(10), p.accent_soft);
    let c = rect.center();
    match kind {
        TargetIcon::Vault => {
            // Crisp padlock silhouette
            let body = egui::Rect::from_center_size(c + Vec2::new(0.0, 3.0), Vec2::new(14.0, 11.0));
            painter.rect_filled(body, CornerRadius::same(2), p.accent);
            painter.rect_stroke(
                egui::Rect::from_center_size(c + Vec2::new(0.0, -4.0), Vec2::new(8.5, 9.0)),
                CornerRadius::same(4),
                Stroke::new(2.0, p.accent),
                StrokeKind::Middle,
            );
            painter.circle_filled(body.center(), 1.8, p.card);
        }
        TargetIcon::Folder => {
            let body = egui::Rect::from_center_size(c + Vec2::new(0.0, 2.0), Vec2::new(18.0, 12.0));
            let tab = egui::Rect::from_min_size(body.min + Vec2::new(0.0, -3.5), Vec2::new(8.0, 5.0));
            painter.rect_filled(tab, CornerRadius::same(2), p.accent);
            painter.rect_filled(body, CornerRadius::same(2), p.accent);
        }
        TargetIcon::File => {
            let body = egui::Rect::from_center_size(c, Vec2::new(13.0, 17.0));
            painter.rect_stroke(
                body,
                CornerRadius::same(2),
                Stroke::new(1.8, p.accent),
                StrokeKind::Middle,
            );
            for dy in [-3.0, 1.0, 5.0] {
                painter.line_segment(
                    [
                        egui::pos2(body.left() + 3.0, c.y + dy),
                        egui::pos2(body.right() - 3.0, c.y + dy),
                    ],
                    Stroke::new(1.4, p.accent),
                );
            }
        }
    }
}

fn draw_shield_badge(ui: &mut egui::Ui, bg: Color32, fg: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(10), bg);
    let c = rect.center();
    let body = egui::Rect::from_center_size(c + Vec2::new(0.0, 3.0), Vec2::new(14.0, 10.5));
    painter.rect_stroke(
        egui::Rect::from_center_size(c + Vec2::new(0.0, -4.0), Vec2::new(8.5, 9.0)),
        CornerRadius::same(4),
        Stroke::new(2.1, fg),
        StrokeKind::Middle,
    );
    painter.rect_filled(body, CornerRadius::same(2), fg);
    painter.circle_filled(body.center(), 1.8, bg);
}

fn shorten_middle(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars || max_chars < 10 {
        return text.to_string();
    }
    let keep = (max_chars - 1) / 2;
    let head: String = chars[..keep].iter().collect();
    let tail: String = chars[chars.len() - keep..].iter().collect();
    format!("{head}…{tail}")
}

fn reveal_in_explorer(path: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("explorer")
            .raw_arg(format!("/select,\"{}\"", path.display()))
            .spawn();
    }
    #[cfg(not(windows))]
    {
        if let Some(parent) = path.parent() {
            let _ = Command::new("xdg-open").arg(parent).spawn();
        }
    }
}

/// Generates a crisp 32x32 procedural VaultLock app icon (no external image crate required).
pub fn build_app_icon() -> egui::IconData {
    let w = 32usize;
    let h = 32usize;
    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        for x in 0..w {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            // Rounded emerald square badge
            let dx = (fx - 16.0).abs() - 8.5;
            let dy = (fy - 16.0).abs() - 8.5;
            let dist = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt() + dx.max(dy).min(0.0) - 6.0;
            let mut alpha = (0.5 - dist).clamp(0.0, 1.0);
            if alpha <= 0.0 {
                continue;
            }
            let grad = (fy / 32.0).clamp(0.0, 1.0);
            let mut r = 16.0 * (1.0 - grad) + 5.0 * grad;
            let mut g = 198.0 * (1.0 - grad) + 142.0 * grad;
            let mut b = 138.0 * (1.0 - grad) + 98.0 * grad;

            // Padlock body
            let in_body = (9.5..=22.5).contains(&fx) && (14.5..=24.5).contains(&fy);
            // Padlock shackle arc
            let sdx = fx - 16.0;
            let sdy = fy - 12.0;
            let sdist = (sdx * sdx + sdy * sdy).sqrt();
            let in_shackle = fy <= 15.0 && (3.6..=5.8).contains(&sdist);
            // Keyhole cutout
            let kdx = fx - 16.0;
            let kdy = fy - 18.8;
            let in_keyhole = (kdx * kdx + kdy * kdy).sqrt() <= 1.7
                || ((15.0..=17.0).contains(&fx) && (18.8..=22.0).contains(&fy));

            if (in_body || in_shackle) && !in_keyhole {
                r = 248.0;
                g = 252.0;
                b = 250.0;
            }
            alpha = alpha.clamp(0.0, 1.0);
            let idx = (y * w + x) * 4;
            rgba[idx] = r as u8;
            rgba[idx + 1] = g as u8;
            rgba[idx + 2] = b as u8;
            rgba[idx + 3] = (alpha * 255.0) as u8;
        }
    }
    egui::IconData {
        rgba,
        width: w as u32,
        height: h as u32,
    }
}
