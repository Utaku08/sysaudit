#![allow(dead_code)]

use crate::themes::{CARD_ROUNDING, PILL_ROUNDING, ThemeSpec};
use eframe::egui::{
    self, Align, Align2, Color32, CursorIcon, Direction, FontId, Frame, Id, Layout, Margin, Mesh,
    Order, PointerButton, Pos2, Rect, ResizeDirection, RichText, Rounding, Sense, Shape, Stroke,
    Vec2, ViewportCommand,
};
use std::f32::consts::{FRAC_PI_2, PI, TAU};

#[derive(Debug, Clone, Copy)]
pub struct DonutSlice {
    pub value: f32,
    pub color: Color32,
}

impl DonutSlice {
    pub fn hatched(value: f32, color: Color32) -> Self {
        Self {
            value,
            color: Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 185),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiIcon {
    DashboardGrid,
    AuditShield,
    CleanerBroom,
    StorageDisk,
    GuardLock,
    PerfBolt,
    AiSparkles,
    SettingsGear,
    ModeSliders,
    SearchGlass,
    SudoKey,
    ExportArrow,
    PowerExit,
    ExpandArrow,
    LiveDot,
}

impl UiIcon {
    #[allow(non_upper_case_globals)]
    pub const CleanerSpark: Self = Self::CleanerBroom;
    #[allow(non_upper_case_globals)]
    pub const AiStars: Self = Self::AiSparkles;
}

#[derive(Debug, Clone, Copy)]
struct RingArcSpec {
    center: Pos2,
    inner_radius: f32,
    outer_radius: f32,
    start_angle: f32,
    end_angle: f32,
    color: Color32,
    segments: usize,
}

fn sanitize_ratio(ratio: f32) -> f32 {
    if ratio.is_finite() {
        ratio.clamp(0.0_f32, 1.0_f32)
    } else {
        0.0_f32
    }
}

fn sanitize_nonneg(v: f32) -> f32 {
    if v.is_finite() {
        v.max(0.0_f32)
    } else {
        0.0_f32
    }
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let clamped = t.clamp(0.0_f32, 1.0_f32);
    let inv = 1.0_f32 - clamped;
    Color32::from_rgba_unmultiplied(
        (f32::from(a.r()) * inv + f32::from(b.r()) * clamped) as u8,
        (f32::from(a.g()) * inv + f32::from(b.g()) * clamped) as u8,
        (f32::from(a.b()) * inv + f32::from(b.b()) * clamped) as u8,
        (f32::from(a.a()) * inv + f32::from(b.a()) * clamped) as u8,
    )
}

pub fn window_resize_handles(ctx: &egui::Context) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    if is_maximized {
        return;
    }
    let screen = ctx.screen_rect();
    if screen.width() < 32.0_f32 || screen.height() < 32.0_f32 {
        return;
    }

    let edge = 6.0_f32;
    let corner = 10.0_f32;
    let zones: [(&str, Rect, ResizeDirection, CursorIcon); 8] = [
        (
            "sysaudit_resize_nw",
            Rect::from_min_max(screen.min, Pos2::new(screen.left() + corner, screen.top() + corner)),
            ResizeDirection::NorthWest,
            CursorIcon::ResizeNwSe,
        ),
        (
            "sysaudit_resize_ne",
            Rect::from_min_max(
                Pos2::new(screen.right() - corner, screen.top()),
                Pos2::new(screen.right(), screen.top() + corner),
            ),
            ResizeDirection::NorthEast,
            CursorIcon::ResizeNeSw,
        ),
        (
            "sysaudit_resize_sw",
            Rect::from_min_max(
                Pos2::new(screen.left(), screen.bottom() - corner),
                Pos2::new(screen.left() + corner, screen.bottom()),
            ),
            ResizeDirection::SouthWest,
            CursorIcon::ResizeNeSw,
        ),
        (
            "sysaudit_resize_se",
            Rect::from_min_max(
                Pos2::new(screen.right() - corner, screen.bottom() - corner),
                screen.max,
            ),
            ResizeDirection::SouthEast,
            CursorIcon::ResizeNwSe,
        ),
        (
            "sysaudit_resize_n",
            Rect::from_min_max(
                Pos2::new(screen.left() + corner, screen.top()),
                Pos2::new(screen.right() - corner, screen.top() + edge),
            ),
            ResizeDirection::North,
            CursorIcon::ResizeVertical,
        ),
        (
            "sysaudit_resize_s",
            Rect::from_min_max(
                Pos2::new(screen.left() + corner, screen.bottom() - edge),
                Pos2::new(screen.right() - corner, screen.bottom()),
            ),
            ResizeDirection::South,
            CursorIcon::ResizeVertical,
        ),
        (
            "sysaudit_resize_w",
            Rect::from_min_max(
                Pos2::new(screen.left(), screen.top() + corner),
                Pos2::new(screen.left() + edge, screen.bottom() - corner),
            ),
            ResizeDirection::West,
            CursorIcon::ResizeHorizontal,
        ),
        (
            "sysaudit_resize_e",
            Rect::from_min_max(
                Pos2::new(screen.right() - edge, screen.top() + corner),
                Pos2::new(screen.right(), screen.bottom() - corner),
            ),
            ResizeDirection::East,
            CursorIcon::ResizeHorizontal,
        ),
    ];

    for (zone_id, rect, dir, cursor) in zones {
        egui::Area::new(Id::new(zone_id))
            .order(Order::Foreground)
            .fixed_pos(rect.min)
            .movable(false)
            .show(ctx, |ui| {
                let (alloc, resp) = ui.allocate_exact_size(rect.size(), Sense::click_and_drag());
                if resp.hovered() || resp.dragged() {
                    ctx.set_cursor_icon(cursor);
                }
                if resp.hovered() && ui.input(|i| i.pointer.primary_pressed()) {
                    ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
                }
                let _ = alloc;
            });
    }
}

pub fn window_drag_region(ui: &mut egui::Ui, ctx: &egui::Context, rect: Rect) -> egui::Response {
    let resp = ui.interact(
        rect,
        ui.id().with("sysaudit_window_drag_region"),
        Sense::click_and_drag(),
    );
    if resp.double_clicked() {
        let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
        ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
    } else if resp.drag_started_by(PointerButton::Primary) {
        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
    }
    resp
}

#[derive(Debug, Clone, Copy)]
enum WinControlKind {
    Minimize,
    MaximizeRestore(bool),
    Close,
}

fn paint_window_control_btn(
    ui: &mut egui::Ui,
    theme: &ThemeSpec,
    kind: WinControlKind,
) -> egui::Response {
    let size = 24.0_f32;
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let hovered = resp.hovered();
    let is_close = matches!(kind, WinControlKind::Close);
    let fill = if hovered && is_close {
        theme.err_pill_bg
    } else if hovered {
        theme.card_elevated_bg
    } else {
        Color32::TRANSPARENT
    };
    let border = if hovered && is_close {
        theme.err
    } else if hovered {
        theme.border_subtle
    } else {
        Color32::TRANSPARENT
    };
    let fg = if hovered && is_close {
        theme.err
    } else if hovered {
        theme.text_primary
    } else {
        theme.text_muted
    };

    let painter = ui.painter();
    let center = rect.center();
    let radius = size * 0.5_f32;
    if fill != Color32::TRANSPARENT {
        painter.circle_filled(center, radius, fill);
    }
    if border != Color32::TRANSPARENT {
        painter.circle_stroke(center, radius - 0.5_f32, Stroke::new(1.0_f32, border));
    }

    let stroke = Stroke::new(1.5_f32, fg);
    match kind {
        WinControlKind::Minimize => {
            painter.line_segment(
                [
                    Pos2::new(center.x - 4.5_f32, center.y + 2.0_f32),
                    Pos2::new(center.x + 4.5_f32, center.y + 2.0_f32),
                ],
                stroke,
            );
        }
        WinControlKind::MaximizeRestore(false) => {
            let box_rect = Rect::from_center_size(center, Vec2::splat(8.5_f32));
            painter.rect_stroke(box_rect, Rounding::same(1.5_f32), stroke);
        }
        WinControlKind::MaximizeRestore(true) => {
            let back = Rect::from_center_size(
                Pos2::new(center.x + 1.5_f32, center.y - 1.5_f32),
                Vec2::splat(6.5_f32),
            );
            let front = Rect::from_center_size(
                Pos2::new(center.x - 1.5_f32, center.y + 1.5_f32),
                Vec2::splat(6.5_f32),
            );
            painter.rect_stroke(back, Rounding::same(1.0_f32), stroke);
            painter.rect_filled(front, Rounding::same(1.0_f32), if hovered { fill } else { theme.rail_bg });
            painter.rect_stroke(front, Rounding::same(1.0_f32), stroke);
        }
        WinControlKind::Close => {
            let d = 4.0_f32;
            painter.line_segment(
                [
                    Pos2::new(center.x - d, center.y - d),
                    Pos2::new(center.x + d, center.y + d),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x + d, center.y - d),
                    Pos2::new(center.x - d, center.y + d),
                ],
                stroke,
            );
        }
    }
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp
}

pub fn custom_window_controls(ui: &mut egui::Ui, ctx: &egui::Context, theme: &ThemeSpec) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    if ui.layout().main_dir() == Direction::RightToLeft {
        if paint_window_control_btn(ui, theme, WinControlKind::Close).clicked() {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        if paint_window_control_btn(ui, theme, WinControlKind::MaximizeRestore(is_maximized)).clicked()
        {
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
        }
        if paint_window_control_btn(ui, theme, WinControlKind::Minimize).clicked() {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }
        let rem_w = ui.available_width().max(0.0_f32);
        if rem_w > 4.0_f32 {
            let (drag_rect, _) =
                ui.allocate_exact_size(Vec2::new(rem_w, 24.0_f32), Sense::hover());
            let _ = window_drag_region(ui, ctx, drag_rect);
        }
    } else {
        let drag_w = (ui.available_width() - 92.0_f32).max(0.0_f32);
        if drag_w > 4.0_f32 {
            let (drag_rect, _) =
                ui.allocate_exact_size(Vec2::new(drag_w, 24.0_f32), Sense::hover());
            let _ = window_drag_region(ui, ctx, drag_rect);
        }
        if paint_window_control_btn(ui, theme, WinControlKind::Minimize).clicked() {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }
        if paint_window_control_btn(ui, theme, WinControlKind::MaximizeRestore(is_maximized)).clicked()
        {
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
        }
        if paint_window_control_btn(ui, theme, WinControlKind::Close).clicked() {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }
}

pub fn paint_icon_in_rect(
    painter: &egui::Painter,
    rect: Rect,
    kind: UiIcon,
    color: Color32,
) {
    let s = rect.width().min(rect.height()).max(8.0_f32);
    let r = Rect::from_center_size(rect.center(), Vec2::splat(s));
    let pt = |nx: f32, ny: f32| Pos2::new(r.left() + r.width() * nx, r.top() + r.height() * ny);
    let stroke_w = (s * 0.105_f32).clamp(1.2_f32, 2.2_f32);
    let stroke = Stroke::new(stroke_w, color);

    match kind {
        UiIcon::DashboardGrid => {
            let cell = s * 0.36_f32;
            let rad = Rounding::same(2.0_f32);
            for (cx, cy) in [(0.27, 0.27), (0.73, 0.27), (0.27, 0.73), (0.73, 0.73)] {
                painter.rect_stroke(
                    Rect::from_center_size(pt(cx, cy), Vec2::splat(cell)),
                    rad,
                    stroke,
                );
            }
        }
        UiIcon::AuditShield => {
            let pts = vec![
                pt(0.50, 0.10),
                pt(0.86, 0.24),
                pt(0.82, 0.56),
                pt(0.50, 0.90),
                pt(0.18, 0.56),
                pt(0.14, 0.24),
            ];
            painter.add(Shape::closed_line(pts, stroke));
            painter.add(Shape::line(
                vec![pt(0.35, 0.52), pt(0.46, 0.64), pt(0.68, 0.38)],
                stroke,
            ));
        }
        UiIcon::CleanerBroom => {
            painter.line_segment([pt(0.78, 0.14), pt(0.46, 0.46)], stroke);
            painter.line_segment([pt(0.36, 0.36), pt(0.56, 0.56)], stroke);
            painter.add(Shape::closed_line(
                vec![
                    pt(0.36, 0.36),
                    pt(0.56, 0.56),
                    pt(0.44, 0.86),
                    pt(0.14, 0.72),
                ],
                stroke,
            ));
            painter.line_segment([pt(0.41, 0.51), pt(0.28, 0.78)], stroke);
        }
        UiIcon::StorageDisk => {
            let body = Rect::from_min_max(pt(0.14, 0.18), pt(0.86, 0.82));
            painter.rect_stroke(body, Rounding::same(2.5_f32), stroke);
            painter.line_segment([pt(0.14, 0.60), pt(0.86, 0.60)], stroke);
            painter.circle_filled(pt(0.72, 0.71), (s * 0.065_f32).max(1.2_f32), color);
        }
        UiIcon::GuardLock => {
            let body = Rect::from_min_max(pt(0.20, 0.46), pt(0.80, 0.88));
            painter.rect_stroke(body, Rounding::same(2.2_f32), stroke);
            painter.add(Shape::line(
                vec![
                    pt(0.32, 0.46),
                    pt(0.32, 0.28),
                    pt(0.40, 0.16),
                    pt(0.60, 0.16),
                    pt(0.68, 0.28),
                    pt(0.68, 0.46),
                ],
                stroke,
            ));
            painter.circle_filled(pt(0.50, 0.66), (s * 0.065_f32).max(1.2_f32), color);
        }
        UiIcon::PerfBolt => {
            painter.add(Shape::closed_line(
                vec![
                    pt(0.58, 0.10),
                    pt(0.24, 0.54),
                    pt(0.48, 0.54),
                    pt(0.40, 0.90),
                    pt(0.76, 0.44),
                    pt(0.52, 0.44),
                ],
                stroke,
            ));
        }
        UiIcon::AiSparkles => {
            painter.add(Shape::closed_line(
                vec![
                    pt(0.40, 0.12),
                    pt(0.48, 0.36),
                    pt(0.72, 0.44),
                    pt(0.48, 0.52),
                    pt(0.40, 0.76),
                    pt(0.32, 0.52),
                    pt(0.08, 0.44),
                    pt(0.32, 0.36),
                ],
                stroke,
            ));
            painter.line_segment([pt(0.78, 0.14), pt(0.78, 0.32)], stroke);
            painter.line_segment([pt(0.69, 0.23), pt(0.87, 0.23)], stroke);
            painter.line_segment([pt(0.78, 0.66), pt(0.78, 0.88)], stroke);
            painter.line_segment([pt(0.67, 0.77), pt(0.89, 0.77)], stroke);
        }
        UiIcon::SearchGlass => {
            painter.circle_stroke(pt(0.43, 0.43), s * 0.26_f32, stroke);
            painter.line_segment([pt(0.62, 0.62), pt(0.86, 0.86)], stroke);
        }
        UiIcon::SettingsGear => {
            painter.circle_stroke(pt(0.50, 0.50), s * 0.22_f32, stroke);
            painter.circle_filled(pt(0.50, 0.50), (s * 0.07_f32).max(1.2_f32), color);
            for i in 0..8 {
                let angle = (i as f32) * (TAU / 8.0_f32);
                let (sin_a, cos_a) = angle.sin_cos();
                let p1 = Pos2::new(
                    r.center().x + s * 0.26_f32 * cos_a,
                    r.center().y + s * 0.26_f32 * sin_a,
                );
                let p2 = Pos2::new(
                    r.center().x + s * 0.39_f32 * cos_a,
                    r.center().y + s * 0.39_f32 * sin_a,
                );
                painter.line_segment([p1, p2], stroke);
            }
        }
        UiIcon::ExpandArrow => {
            painter.line_segment([pt(0.24, 0.76), pt(0.76, 0.24)], stroke);
            painter.add(Shape::line(
                vec![pt(0.36, 0.24), pt(0.76, 0.24), pt(0.76, 0.64)],
                stroke,
            ));
        }
        UiIcon::LiveDot => {
            painter.circle_filled(r.center(), s * 0.28_f32, color);
            let ring_color = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 110);
            painter.circle_stroke(r.center(), s * 0.42_f32, Stroke::new(1.1_f32, ring_color));
        }
        UiIcon::SudoKey => {
            painter.circle_stroke(pt(0.32, 0.50), s * 0.17_f32, stroke);
            painter.line_segment([pt(0.49, 0.50), pt(0.88, 0.50)], stroke);
            painter.line_segment([pt(0.72, 0.50), pt(0.72, 0.68)], stroke);
            painter.line_segment([pt(0.86, 0.50), pt(0.86, 0.66)], stroke);
        }
        UiIcon::ModeSliders => {
            painter.line_segment([pt(0.14, 0.31), pt(0.24, 0.31)], stroke);
            painter.circle_stroke(pt(0.36, 0.31), s * 0.12_f32, stroke);
            painter.line_segment([pt(0.48, 0.31), pt(0.86, 0.31)], stroke);
            painter.line_segment([pt(0.14, 0.69), pt(0.52, 0.69)], stroke);
            painter.circle_stroke(pt(0.64, 0.69), s * 0.12_f32, stroke);
            painter.line_segment([pt(0.76, 0.69), pt(0.86, 0.69)], stroke);
        }
        UiIcon::ExportArrow => {
            painter.add(Shape::line(
                vec![
                    pt(0.16, 0.56),
                    pt(0.16, 0.84),
                    pt(0.84, 0.84),
                    pt(0.84, 0.56),
                ],
                stroke,
            ));
            painter.line_segment([pt(0.50, 0.64), pt(0.50, 0.16)], stroke);
            painter.add(Shape::line(
                vec![pt(0.32, 0.34), pt(0.50, 0.16), pt(0.68, 0.34)],
                stroke,
            ));
        }
        UiIcon::PowerExit => {
            painter.line_segment([pt(0.50, 0.12), pt(0.50, 0.48)], stroke);
            let arc_center = pt(0.50, 0.54);
            let arc_r = s * 0.33_f32;
            let start = -FRAC_PI_2 + 0.55_f32;
            let end = -FRAC_PI_2 + TAU - 0.55_f32;
            let steps: usize = 18;
            let mut pts = Vec::with_capacity(steps + 1);
            for i in 0..=steps {
                let t = (i as f32) / (steps as f32);
                let angle = start + (end - start) * t;
                let (sin_a, cos_a) = angle.sin_cos();
                pts.push(Pos2::new(
                    arc_center.x + arc_r * cos_a,
                    arc_center.y + arc_r * sin_a,
                ));
            }
            painter.add(Shape::line(pts, stroke));
        }
    }
}

pub fn paint_icon(
    ui: &mut egui::Ui,
    kind: UiIcon,
    size: f32,
    color: Color32,
) -> egui::Response {
    let clamped = size.max(8.0_f32);
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(clamped), Sense::hover());
    paint_icon_in_rect(ui.painter(), rect, kind, color);
    resp
}

pub fn card_expand_button(ui: &mut egui::Ui, theme: &ThemeSpec, tooltip: &str) -> egui::Response {
    let size = 26.0_f32;
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let hovered = resp.hovered();
    let fill = if hovered {
        lerp_color(theme.card_elevated_bg, theme.accent_primary, 0.18_f32)
    } else {
        theme.card_elevated_bg
    };
    let border = if hovered {
        theme.border_active
    } else {
        theme.border_subtle
    };
    let fg = if hovered {
        theme.text_primary
    } else {
        theme.text_muted
    };
    let painter = ui.painter();
    painter.circle_filled(rect.center(), size * 0.5_f32, fill);
    painter.circle_stroke(rect.center(), size * 0.5_f32 - 0.5_f32, Stroke::new(1.0_f32, border));
    paint_icon_in_rect(painter, rect.shrink(6.0_f32), UiIcon::ExpandArrow, fg);
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    if !tooltip.is_empty() {
        resp.on_hover_text(tooltip)
    } else {
        resp
    }
}

pub fn studio_card<H, R>(
    ui: &mut egui::Ui,
    theme: &ThemeSpec,
    title: &str,
    header_right_fn: impl FnOnce(&mut egui::Ui) -> H,
    body_fn: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<(H, R)> {
    studio_card_sized(ui, theme, title, None, header_right_fn, body_fn)
}

pub fn studio_card_sized<H, R>(
    ui: &mut egui::Ui,
    theme: &ThemeSpec,
    title: &str,
    min_height: Option<f32>,
    header_right_fn: impl FnOnce(&mut egui::Ui) -> H,
    body_fn: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<(H, R)> {
    let avail_w = ui.available_width().max(152.0_f32);
    ui.set_min_width(avail_w);
    let inner_w = (avail_w - 32.0_f32).max(120.0_f32);
    Frame::none()
        .fill(theme.card_bg)
        .stroke(Stroke::new(1.0_f32, theme.border_subtle))
        .rounding(Rounding::same(CARD_ROUNDING))
        .inner_margin(Margin::same(16.0_f32))
        .show(ui, |ui| {
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            if let Some(mh) = min_height {
                ui.set_min_height((mh - 32.0_f32).max(0.0_f32));
            }
            ui.vertical(|ui| {
                let header_out = ui
                    .allocate_ui_with_layout(
                        Vec2::new(inner_w, 24.0_f32),
                        Layout::right_to_left(Align::Center),
                        |ui| {
                            let right_out = header_right_fn(ui);
                            if !title.is_empty() {
                                let rem_w = ui.available_width().max(24.0_f32);
                                ui.allocate_ui_with_layout(
                                    Vec2::new(rem_w, 24.0_f32),
                                    Layout::left_to_right(Align::Center),
                                    |ui| {
                                        ui.set_max_width(rem_w);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(title)
                                                    .size(14.5_f32)
                                                    .strong()
                                                    .color(theme.text_primary),
                                            )
                                            .truncate(),
                                        );
                                    },
                                );
                            }
                            right_out
                        },
                    )
                    .inner;
                ui.add_space(10.0_f32);
                let body_out = body_fn(ui);
                (header_out, body_out)
            })
            .inner
        })
}

pub const SPLIT_WORKSPACE_BREAKPOINT_PX: f32 = 980.0_f32;
const SPLIT_WORKSPACE_GAP_PX: f32 = 12.0_f32;

pub fn split_workspace<L, R>(
    ui: &mut egui::Ui,
    left_ratio: f32,
    breakpoint_px: f32,
    left_fn: impl FnOnce(&mut egui::Ui) -> L,
    right_fn: impl FnOnce(&mut egui::Ui) -> R,
) -> (L, R) {
    let ratio = if left_ratio.is_finite() {
        left_ratio.clamp(0.20_f32, 0.80_f32)
    } else {
        0.38_f32
    };
    let breakpoint = if breakpoint_px.is_finite() && breakpoint_px > 0.0_f32 {
        breakpoint_px
    } else {
        SPLIT_WORKSPACE_BREAKPOINT_PX
    };
    let avail_w = ui.available_width().max(180.0_f32);
    let raw_avail_h = ui.available_height();
    let avail_h = if raw_avail_h.is_finite() && raw_avail_h > 120.0_f32 {
        raw_avail_h
    } else {
        480.0_f32
    };
    let gap = SPLIT_WORKSPACE_GAP_PX;
    let base_id = ui.id().with("split_workspace");

    if avail_w >= breakpoint {
        let usable_w = (avail_w - gap).max(240.0_f32);
        let left_w = (usable_w * ratio)
            .floor()
            .clamp(120.0_f32, (usable_w - 120.0_f32).max(120.0_f32));
        let right_w = (usable_w - left_w).max(120.0_f32);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            let left_out = ui
                .allocate_ui_with_layout(
                    Vec2::new(left_w, avail_h),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_min_width(left_w);
                        ui.set_max_width(left_w);
                        ui.set_min_height(avail_h);
                        ui.set_max_height(avail_h);
                        egui::ScrollArea::vertical()
                            .id_salt(base_id.with("left_scroll"))
                            .auto_shrink([false, false])
                            .max_height(avail_h)
                            .show(ui, |ui| {
                                let pane_w = ui.available_width().max(120.0_f32);
                                ui.set_min_width(pane_w);
                                ui.set_max_width(pane_w);
                                left_fn(ui)
                            })
                            .inner
                    },
                )
                .inner;
            let right_out = ui
                .allocate_ui_with_layout(
                    Vec2::new(right_w, avail_h),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_min_width(right_w);
                        ui.set_max_width(right_w);
                        ui.set_min_height(avail_h);
                        ui.set_max_height(avail_h);
                        egui::ScrollArea::vertical()
                            .id_salt(base_id.with("right_scroll"))
                            .auto_shrink([false, false])
                            .max_height(avail_h)
                            .show(ui, |ui| {
                                let pane_w = ui.available_width().max(120.0_f32);
                                ui.set_min_width(pane_w);
                                ui.set_max_width(pane_w);
                                right_fn(ui)
                            })
                            .inner
                    },
                )
                .inner;
            (left_out, right_out)
        })
        .inner
    } else {
        egui::ScrollArea::vertical()
            .id_salt(base_id.with("stacked_scroll"))
            .auto_shrink([false, false])
            .max_height(avail_h)
            .show(ui, |ui| {
                let full_w = ui.available_width().max(152.0_f32);
                ui.set_min_width(full_w);
                ui.set_max_width(full_w);
                let left_out = ui
                    .vertical(|ui| {
                        ui.set_min_width(full_w);
                        ui.set_max_width(full_w);
                        left_fn(ui)
                    })
                    .inner;
                ui.add_space(gap);
                let right_out = ui
                    .vertical(|ui| {
                        ui.set_min_width(full_w);
                        ui.set_max_width(full_w);
                        right_fn(ui)
                    })
                    .inner;
                (left_out, right_out)
            })
            .inner
    }
}

pub fn pill_tab(
    ui: &mut egui::Ui,
    theme: &ThemeSpec,
    label: &str,
    active: bool,
) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(
        label.to_string(),
        FontId::proportional(12.5_f32),
        if active {
            theme.on_accent
        } else {
            theme.text_primary
        },
    );
    let desired = Vec2::new(
        (galley.size().x + 24.0_f32).max(52.0_f32),
        (galley.size().y + 12.0_f32).max(28.0_f32),
    );
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let hovered = resp.hovered();

    let (fill, border, text_color) = if active {
        (theme.accent_primary, theme.accent_primary, theme.on_accent)
    } else if hovered {
        (
            lerp_color(theme.card_elevated_bg, theme.accent_primary, 0.16_f32),
            theme.border_active,
            theme.text_primary,
        )
    } else {
        (theme.card_elevated_bg, theme.border_subtle, theme.text_muted)
    };

    let painter = ui.painter();
    let rounding = Rounding::same(PILL_ROUNDING);
    painter.rect_filled(rect, rounding, fill);
    painter.rect_stroke(rect, rounding, Stroke::new(1.0_f32, border));
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(12.5_f32),
        text_color,
    );
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp
}

pub fn trend_badge(ui: &mut egui::Ui, label: &str, fg: Color32, bg: Color32) -> egui::Response {
    let border = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 56);
    Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(PILL_ROUNDING))
        .inner_margin(Margin::symmetric(8.0_f32, 2.5_f32))
        .show(ui, |ui| {
            ui.label(RichText::new(label).size(11.0_f32).strong().color(fg));
        })
        .response
}

fn paint_ring_arc(painter: &egui::Painter, arc: RingArcSpec) {
    let sweep = arc.end_angle - arc.start_angle;
    if sweep.abs() <= 0.0005_f32 || arc.segments == 0 {
        return;
    }

    let mut mesh = Mesh::default();
    let steps = arc.segments.max(2);
    for i in 0..=steps {
        let t = (i as f32) / (steps as f32);
        let angle = arc.start_angle + sweep * t;
        let (sin_a, cos_a) = angle.sin_cos();
        let outer = Pos2::new(
            arc.center.x + arc.outer_radius * cos_a,
            arc.center.y + arc.outer_radius * sin_a,
        );
        let inner = Pos2::new(
            arc.center.x + arc.inner_radius * cos_a,
            arc.center.y + arc.inner_radius * sin_a,
        );
        mesh.colored_vertex(outer, arc.color);
        mesh.colored_vertex(inner, arc.color);
        if i > 0 {
            let base = ((i - 1) * 2) as u32;
            mesh.add_triangle(base, base + 1, base + 2);
            mesh.add_triangle(base + 1, base + 3, base + 2);
        }
    }
    painter.add(egui::Shape::mesh(mesh));
}

pub fn bento_card<R>(
    ui: &mut egui::Ui,
    theme: &ThemeSpec,
    title: &str,
    subtitle: Option<&str>,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    let inner_w = (ui.available_width() - 28.0_f32).max(150.0_f32);
    Frame::none()
        .fill(theme.card_bg)
        .stroke(Stroke::new(1.0_f32, theme.border_subtle))
        .rounding(Rounding::same(CARD_ROUNDING))
        .inner_margin(Margin::same(14.0_f32))
        .show(ui, |ui| {
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            ui.vertical(|ui| {
                if !title.is_empty() || subtitle.is_some() {
                    if !title.is_empty() {
                        ui.label(
                            RichText::new(title)
                                .size(14.0_f32)
                                .strong()
                                .color(theme.text_primary),
                        );
                    }
                    if let Some(sub) = subtitle.filter(|s| !s.is_empty()) {
                        ui.label(RichText::new(sub).size(11.5_f32).color(theme.text_muted));
                    }
                    ui.add_space(8.0_f32);
                }
                add_contents(ui)
            })
            .inner
        })
}

pub fn status_pill(ui: &mut egui::Ui, label: &str, fg: Color32, bg: Color32) -> egui::Response {
    let border = Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 64);
    Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(PILL_ROUNDING))
        .inner_margin(Margin::symmetric(9.0_f32, 3.0_f32))
        .show(ui, |ui| {
            ui.label(RichText::new(label).size(11.5_f32).strong().color(fg));
        })
        .response
}

pub fn kpi_hero_card(
    ui: &mut egui::Ui,
    theme: &ThemeSpec,
    label_upper: &str,
    value: &str,
    pill: Option<(&str, Color32, Color32)>,
    subtext: Option<&str>,
) -> egui::Response {
    let inner_w = (ui.available_width() - 28.0_f32).max(140.0_f32);
    Frame::none()
        .fill(theme.card_bg)
        .stroke(Stroke::new(1.0_f32, theme.border_subtle))
        .rounding(Rounding::same(CARD_ROUNDING))
        .inner_margin(Margin::same(14.0_f32))
        .show(ui, |ui| {
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            ui.vertical(|ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(label_upper)
                            .size(11.0_f32)
                            .strong()
                            .color(theme.text_muted),
                    );
                    if let Some((pill_label, fg, bg)) = pill {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            status_pill(ui, pill_label, fg, bg);
                        });
                    }
                });
                ui.add_space(6.0_f32);
                ui.label(
                    RichText::new(value)
                        .size(26.0_f32)
                        .monospace()
                        .strong()
                        .color(theme.text_primary),
                );
                if let Some(sub) = subtext.filter(|s| !s.is_empty()) {
                    ui.add_space(4.0_f32);
                    ui.label(RichText::new(sub).size(11.5_f32).color(theme.text_muted));
                }
            });
        })
        .response
}

pub fn horizontal_metric_bar(
    ui: &mut egui::Ui,
    label: &str,
    ratio: f32,
    value_text: &str,
    color: Color32,
) -> egui::Response {
    let clamped = sanitize_ratio(ratio);
    let visuals = ui.visuals();
    let text_primary = visuals.widgets.noninteractive.fg_stroke.color;
    let track_bg = visuals.extreme_bg_color;
    let track_border = visuals.widgets.noninteractive.bg_stroke.color;

    ui.vertical(|ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(label).size(12.5_f32).color(text_primary));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(value_text)
                        .size(12.5_f32)
                        .monospace()
                        .strong()
                        .color(text_primary),
                );
            });
        });
        ui.add_space(4.0_f32);
        let width = ui.available_width().max(80.0_f32);
        let (track, resp) = ui.allocate_exact_size(Vec2::new(width, 8.0_f32), Sense::hover());
        let painter = ui.painter();
        let rounding = Rounding::same(4.0_f32);
        painter.rect_filled(track, rounding, track_bg);

        if clamped > 0.0_f32 {
            let fill_w = (track.width() * clamped).max(6.0_f32).min(track.width());
            let fill_rect = Rect::from_min_size(track.min, Vec2::new(fill_w, track.height()));
            painter.rect_filled(fill_rect, rounding, color);
        }

        for frac in [0.25_f32, 0.50_f32, 0.75_f32] {
            let x = track.left() + track.width() * frac;
            painter.line_segment(
                [Pos2::new(x, track.top() + 1.0_f32), Pos2::new(x, track.bottom() - 1.0_f32)],
                Stroke::new(1.0_f32, track_border),
            );
        }

        painter.rect_stroke(track, rounding, Stroke::new(1.0_f32, track_border));
        resp
    })
    .response
}

pub fn donut_ring_chart(
    ui: &mut egui::Ui,
    slices: &[DonutSlice],
    center_big: &str,
    center_sub: &str,
) -> egui::Response {
    let size = 148.0_f32;
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter();
    let visuals = ui.visuals();
    let track_bg = visuals.extreme_bg_color;
    let text_primary = visuals.widgets.noninteractive.fg_stroke.color;
    let text_muted = visuals.text_color();

    let center = rect.center();
    let outer_r = (size * 0.5_f32) - 6.0_f32;
    let inner_r = outer_r - 16.0_f32;

    paint_ring_arc(
        painter,
        RingArcSpec {
            center,
            inner_radius: inner_r,
            outer_radius: outer_r,
            start_angle: -FRAC_PI_2,
            end_angle: -FRAC_PI_2 + TAU,
            color: track_bg,
            segments: 64,
        },
    );

    let positive_count = slices
        .iter()
        .filter(|s| s.value.is_finite() && s.value > 0.0_f32)
        .count();
    let total: f32 = slices
        .iter()
        .filter(|s| s.value.is_finite() && s.value > 0.0_f32)
        .map(|s| s.value)
        .sum();

    if total > 0.0_f32 {
        let gap = if positive_count >= 2 { 0.035_f32 } else { 0.0_f32 };
        let mut cursor = -FRAC_PI_2;
        for slice in slices {
            if !slice.value.is_finite() || slice.value <= 0.0_f32 {
                continue;
            }
            let raw_sweep = (slice.value / total) * TAU;
            let sweep = (raw_sweep - gap).max(0.02_f32);
            let segs = ((sweep / TAU) * 64.0_f32).ceil().clamp(6.0_f32, 64.0_f32) as usize;
            paint_ring_arc(
                painter,
                RingArcSpec {
                    center,
                    inner_radius: inner_r,
                    outer_radius: outer_r,
                    start_angle: cursor,
                    end_angle: cursor + sweep,
                    color: slice.color,
                    segments: segs,
                },
            );
            cursor += raw_sweep;
        }
    }

    let big_pos = if center_sub.is_empty() {
        center
    } else {
        Pos2::new(center.x, center.y - 7.0_f32)
    };
    painter.text(
        big_pos,
        Align2::CENTER_CENTER,
        center_big,
        FontId::monospace(20.0_f32),
        text_primary,
    );
    if !center_sub.is_empty() {
        painter.text(
            Pos2::new(center.x, center.y + 13.0_f32),
            Align2::CENTER_CENTER,
            center_sub,
            FontId::proportional(11.0_f32),
            text_muted,
        );
    }

    resp
}

pub fn semi_radial_gauge(
    ui: &mut egui::Ui,
    ratio: f32,
    center_big: &str,
    center_sub: &str,
    color: Color32,
) -> egui::Response {
    let clamped = sanitize_ratio(ratio);
    let width = 180.0_f32;
    let height = 104.0_f32;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    let visuals = ui.visuals();
    let track_bg = visuals.extreme_bg_color;
    let text_primary = visuals.widgets.noninteractive.fg_stroke.color;
    let text_muted = visuals.text_color();

    let center = Pos2::new(rect.center().x, rect.bottom() - 12.0_f32);
    let outer_r = (width * 0.5_f32 - 12.0_f32).min(height - 18.0_f32);
    let thickness = 14.0_f32;
    let inner_r = outer_r - thickness;
    let mid_r = (outer_r + inner_r) * 0.5_f32;
    let cap_r = thickness * 0.5_f32;

    paint_ring_arc(
        painter,
        RingArcSpec {
            center,
            inner_radius: inner_r,
            outer_radius: outer_r,
            start_angle: PI,
            end_angle: TAU,
            color: track_bg,
            segments: 48,
        },
    );
    painter.circle_filled(Pos2::new(center.x - mid_r, center.y), cap_r, track_bg);
    painter.circle_filled(Pos2::new(center.x + mid_r, center.y), cap_r, track_bg);

    if clamped > 0.0_f32 {
        let end_angle = PI + PI * clamped;
        let segs = ((clamped * 48.0_f32).ceil().max(4.0_f32)) as usize;
        paint_ring_arc(
            painter,
            RingArcSpec {
                center,
                inner_radius: inner_r,
                outer_radius: outer_r,
                start_angle: PI,
                end_angle,
                color,
                segments: segs,
            },
        );
        painter.circle_filled(Pos2::new(center.x - mid_r, center.y), cap_r, color);
        let (sin_e, cos_e) = end_angle.sin_cos();
        painter.circle_filled(
            Pos2::new(center.x + mid_r * cos_e, center.y + mid_r * sin_e),
            cap_r,
            color,
        );
    }

    painter.text(
        Pos2::new(center.x, center.y - 24.0_f32),
        Align2::CENTER_CENTER,
        center_big,
        FontId::monospace(21.0_f32),
        text_primary,
    );
    if !center_sub.is_empty() {
        painter.text(
            Pos2::new(center.x, center.y - 5.0_f32),
            Align2::CENTER_CENTER,
            center_sub,
            FontId::proportional(11.0_f32),
            text_muted,
        );
    }

    resp
}

pub fn segmented_donut_chart(
    ui: &mut egui::Ui,
    theme: &ThemeSpec,
    slices: &[DonutSlice],
    center_big: &str,
    center_sub: &str,
    active_idx: Option<usize>,
) -> Option<usize> {
    let avail_w = ui.available_width().max(120.0_f32);
    let avail_h = ui.available_height();
    let size_w = avail_w.min(260.0_f32);
    let max_h = if avail_h.is_finite() {
        avail_h.clamp(130.0_f32, 210.0_f32)
    } else {
        196.0_f32
    };
    let size_h = (size_w * 0.85_f32).min(max_h).clamp(130.0_f32, 210.0_f32);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(size_w, size_h), Sense::click());
    let painter = ui.painter();

    let center = rect.center();
    let outer_r = (rect.width().min(rect.height()) * 0.5_f32 - 22.0_f32).clamp(34.0_f32, 72.0_f32);
    let inner_r = (outer_r * 0.69_f32).max(20.0_f32);

    paint_ring_arc(
        painter,
        RingArcSpec {
            center,
            inner_radius: inner_r,
            outer_radius: outer_r,
            start_angle: -FRAC_PI_2,
            end_angle: -FRAC_PI_2 + TAU,
            color: theme.card_elevated_bg,
            segments: 64,
        },
    );

    let positive: Vec<(usize, &DonutSlice)> = slices
        .iter()
        .enumerate()
        .filter(|(_, s)| s.value.is_finite() && s.value > 0.0_f32)
        .collect();
    let total: f32 = positive.iter().map(|(_, s)| s.value).sum();

    let mut hovered_idx = None;
    let mut clicked_idx = None;

    if total > 0.0_f32 {
        let gap = if positive.len() >= 2 { 0.06_f32 } else { 0.0_f32 };
        let pointer_pos = resp.hover_pos();
        let mut cursor = -FRAC_PI_2;
        let mut segments = Vec::with_capacity(positive.len());

        for (orig_idx, slice) in &positive {
            let raw_sweep = (slice.value / total) * TAU;
            let sweep = (raw_sweep - gap).max(0.03_f32);
            let start_a = cursor;
            let end_a = cursor + sweep;
            cursor += raw_sweep;

            if let Some(pos) = pointer_pos {
                let dx = pos.x - center.x;
                let dy = pos.y - center.y;
                let dist = (dx * dx + dy * dy).sqrt();
                if dist >= inner_r - 4.0_f32 && dist <= outer_r + 8.0_f32 {
                    let mut angle = dy.atan2(dx);
                    while angle < start_a {
                        angle += TAU;
                    }
                    while angle >= start_a + TAU {
                        angle -= TAU;
                    }
                    if angle >= start_a && angle <= end_a {
                        hovered_idx = Some(*orig_idx);
                    }
                }
            }

            segments.push((*orig_idx, *slice, start_a, end_a));
        }

        if hovered_idx.is_some() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            if resp.clicked() {
                clicked_idx = hovered_idx;
            }
        }

        let mut callouts: Vec<(Pos2, String, Color32)> = Vec::new();
        for (orig_idx, slice, start_a, end_a) in segments {
            let is_active = active_idx == Some(orig_idx);
            let is_hovered = hovered_idx == Some(orig_idx);
            let dimmed = active_idx.is_some() && !is_active && !is_hovered;
            let r_boost = if is_active || is_hovered { 4.0_f32 } else { 0.0_f32 };
            let segs = (((end_a - start_a) / TAU) * 64.0_f32)
                .ceil()
                .clamp(6.0_f32, 64.0_f32) as usize;
            let base_color = if dimmed {
                Color32::from_rgba_unmultiplied(
                    slice.color.r(),
                    slice.color.g(),
                    slice.color.b(),
                    95,
                )
            } else {
                slice.color
            };

            paint_ring_arc(
                painter,
                RingArcSpec {
                    center,
                    inner_radius: inner_r,
                    outer_radius: outer_r + r_boost,
                    start_angle: start_a,
                    end_angle: end_a,
                    color: base_color,
                    segments: segs,
                },
            );

            let is_hatched = slice.color.a() < 250
                || slice.color == theme.card_elevated_bg
                || slice.color == theme.border_subtle;
            if is_hatched {
                let hatch_color = Color32::from_rgba_unmultiplied(
                    theme.text_primary.r(),
                    theme.text_primary.g(),
                    theme.text_primary.b(),
                    if dimmed { 35 } else { 85 },
                );
                let step = 0.09_f32;
                let mut a = start_a + 0.03_f32;
                while a < end_a - 0.03_f32 {
                    let a2 = (a + 0.06_f32).min(end_a - 0.02_f32);
                    let (s1, c1) = a.sin_cos();
                    let (s2, c2) = a2.sin_cos();
                    let p1 = Pos2::new(
                        center.x + (inner_r + 2.0_f32) * c1,
                        center.y + (inner_r + 2.0_f32) * s1,
                    );
                    let p2 = Pos2::new(
                        center.x + (outer_r + r_boost - 2.0_f32) * c2,
                        center.y + (outer_r + r_boost - 2.0_f32) * s2,
                    );
                    painter.line_segment([p1, p2], Stroke::new(1.1_f32, hatch_color));
                    a += step;
                }
            }

            let pct = (slice.value / total) * 100.0_f32;
            if pct >= 5.0_f32 {
                let mid_a = (start_a + end_a) * 0.5_f32;
                let (sin_m, cos_m) = mid_a.sin_cos();
                let callout_r = outer_r + r_boost + 14.0_f32;
                let pos = Pos2::new(
                    (center.x + callout_r * cos_m).clamp(rect.left() + 20.0_f32, rect.right() - 20.0_f32),
                    (center.y + callout_r * sin_m).clamp(rect.top() + 12.0_f32, rect.bottom() - 12.0_f32),
                );
                let border_c = if is_active || is_hovered {
                    slice.color
                } else {
                    theme.border_subtle
                };
                callouts.push((pos, format!("{:.0}%", pct), border_c));
            }
        }

        for (pos, text, border_c) in callouts {
            let pill_rect = Rect::from_center_size(pos, Vec2::new(34.0_f32, 18.0_f32));
            painter.rect_filled(pill_rect, Rounding::same(PILL_ROUNDING), theme.card_elevated_bg);
            painter.rect_stroke(
                pill_rect,
                Rounding::same(PILL_ROUNDING),
                Stroke::new(1.0_f32, border_c),
            );
            painter.text(
                pos,
                Align2::CENTER_CENTER,
                text,
                FontId::monospace(10.5_f32),
                theme.text_primary,
            );
        }
    }

    let big_pos = if center_sub.is_empty() {
        center
    } else {
        Pos2::new(center.x, center.y - 8.0_f32)
    };
    painter.text(
        big_pos,
        Align2::CENTER_CENTER,
        center_big,
        FontId::monospace(24.0_f32),
        theme.text_primary,
    );
    if !center_sub.is_empty() {
        painter.text(
            Pos2::new(center.x, center.y + 14.0_f32),
            Align2::CENTER_CENTER,
            center_sub,
            FontId::proportional(11.0_f32),
            theme.text_muted,
        );
    }

    clicked_idx
}

pub fn tick_radial_gauge(
    ui: &mut egui::Ui,
    theme: &ThemeSpec,
    ratio: f32,
    center_big: &str,
    center_sub: &str,
) -> egui::Response {
    let clamped = sanitize_ratio(ratio);
    let avail_w = ui.available_width().max(120.0_f32);
    let avail_h = ui.available_height();
    let width = avail_w.min(220.0_f32);
    let max_h = if avail_h.is_finite() {
        avail_h.clamp(84.0_f32, 124.0_f32)
    } else {
        116.0_f32
    };
    let height = (width * 0.55_f32).min(max_h).clamp(84.0_f32, 124.0_f32);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();

    let center = Pos2::new(rect.center().x, rect.bottom() - 12.0_f32);
    let outer_r = (width * 0.5_f32 - 12.0_f32)
        .min(height - 16.0_f32)
        .max(32.0_f32);
    let inner_r = (outer_r - 16.0_f32).max(16.0_f32);
    let total_ticks: usize = 36;
    let active_ticks = ((clamped * total_ticks as f32).round() as usize).min(total_ticks);

    for i in 0..total_ticks {
        let t = (i as f32) / ((total_ticks - 1) as f32);
        let angle = PI + PI * t;
        let (sin_a, cos_a) = angle.sin_cos();
        let is_active = i < active_ticks;
        let is_frontier = active_ticks > 0 && i + 1 == active_ticks;

        let tick_color = if is_active {
            if t < 0.5_f32 {
                lerp_color(theme.accent_secondary, theme.accent_primary, t * 2.0_f32)
            } else {
                lerp_color(theme.accent_primary, theme.accent_tertiary, (t - 0.5_f32) * 2.0_f32)
            }
        } else {
            theme.border_subtle
        };

        let r_start = if is_frontier { inner_r - 3.0_f32 } else { inner_r };
        let r_end = if is_frontier { outer_r + 3.0_f32 } else { outer_r };
        let stroke_w = if is_frontier { 3.0_f32 } else { 2.2_f32 };

        let p1 = Pos2::new(center.x + r_start * cos_a, center.y + r_start * sin_a);
        let p2 = Pos2::new(center.x + r_end * cos_a, center.y + r_end * sin_a);
        painter.line_segment([p1, p2], Stroke::new(stroke_w, tick_color));
    }

    paint_ring_arc(
        painter,
        RingArcSpec {
            center,
            inner_radius: inner_r - 6.0_f32,
            outer_radius: inner_r - 4.8_f32,
            start_angle: PI,
            end_angle: TAU,
            color: theme.border_subtle,
            segments: 36,
        },
    );

    painter.text(
        Pos2::new(center.x, center.y - 26.0_f32),
        Align2::CENTER_CENTER,
        center_big,
        FontId::monospace(24.0_f32),
        theme.text_primary,
    );
    if !center_sub.is_empty() {
        painter.text(
            Pos2::new(center.x, center.y - 6.0_f32),
            Align2::CENTER_CENTER,
            center_sub,
            FontId::proportional(11.0_f32),
            theme.text_muted,
        );
    }

    resp
}

pub fn hatched_bar_chart(
    ui: &mut egui::Ui,
    theme: &ThemeSpec,
    series_a: &[f32],
    series_b: &[f32],
    labels: &[&str],
    selected_idx: Option<usize>,
) -> Option<usize> {
    let count = series_a.len().min(series_b.len()).min(labels.len());
    let width = ui.available_width().max(120.0_f32);
    let avail_h = ui.available_height();
    let height = if avail_h.is_finite() && avail_h > 96.0_f32 {
        (avail_h - 4.0_f32).clamp(104.0_f32, 200.0_f32)
    } else {
        156.0_f32
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let painter = ui.painter();

    if count == 0 {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "--",
            FontId::proportional(12.0_f32),
            theme.text_muted,
        );
        return None;
    }

    let plot_rect = Rect::from_min_max(
        Pos2::new(rect.left() + 6.0_f32, rect.top() + 8.0_f32),
        Pos2::new(rect.right() - 6.0_f32, rect.bottom() - 24.0_f32),
    );
    let label_y = rect.bottom() - 10.0_f32;

    let mut max_val = 1.0_f32;
    for i in 0..count {
        max_val = max_val
            .max(sanitize_nonneg(series_a[i]))
            .max(sanitize_nonneg(series_b[i]));
    }

    for frac in [0.25_f32, 0.50_f32, 0.75_f32, 1.0_f32] {
        let y = plot_rect.bottom() - plot_rect.height() * frac;
        let line_color = Color32::from_rgba_unmultiplied(
            theme.border_subtle.r(),
            theme.border_subtle.g(),
            theme.border_subtle.b(),
            130,
        );
        painter.line_segment(
            [Pos2::new(plot_rect.left(), y), Pos2::new(plot_rect.right(), y)],
            Stroke::new(1.0_f32, line_color),
        );
    }

    let col_w = plot_rect.width() / (count as f32);
    let bar_w = (col_w * 0.28_f32).clamp(6.0_f32, 18.0_f32);
    let inner_gap = (bar_w * 0.35_f32).clamp(3.0_f32, 7.0_f32);
    let hover_pos = resp.hover_pos();
    let mut hovered_idx = None;
    let mut clicked_idx = None;

    for (idx, label) in labels.iter().take(count).enumerate() {
        let col_left = plot_rect.left() + (idx as f32) * col_w;
        let col_rect = Rect::from_min_max(
            Pos2::new(col_left, plot_rect.top()),
            Pos2::new(col_left + col_w, rect.bottom()),
        );
        let is_hovered = hover_pos.is_some_and(|p| col_rect.contains(p));
        if is_hovered {
            hovered_idx = Some(idx);
        }
        let is_selected = selected_idx == Some(idx);
        let dimmed = selected_idx.is_some() && !is_selected && !is_hovered;

        let cx = col_left + col_w * 0.5_f32;
        let val_a = sanitize_nonneg(series_a[idx]);
        let val_b = sanitize_nonneg(series_b[idx]);
        let h_a = (val_a / max_val) * plot_rect.height();
        let h_b = (val_b / max_val) * plot_rect.height();

        let bar_a_rect = Rect::from_min_max(
            Pos2::new(cx - inner_gap * 0.5_f32 - bar_w, plot_rect.bottom() - h_a.max(3.0_f32)),
            Pos2::new(cx - inner_gap * 0.5_f32, plot_rect.bottom()),
        );
        let bar_b_rect = Rect::from_min_max(
            Pos2::new(cx + inner_gap * 0.5_f32, plot_rect.bottom() - h_b.max(3.0_f32)),
            Pos2::new(cx + inner_gap * 0.5_f32 + bar_w, plot_rect.bottom()),
        );

        let bar_rounding = Rounding {
            nw: 4.0_f32,
            ne: 4.0_f32,
            sw: 1.5_f32,
            se: 1.5_f32,
        };

        // Series B: hatched capacity / baseline bar
        let b_fill = if dimmed {
            Color32::from_rgba_unmultiplied(
                theme.card_elevated_bg.r(),
                theme.card_elevated_bg.g(),
                theme.card_elevated_bg.b(),
                120,
            )
        } else {
            theme.card_elevated_bg
        };
        painter.rect_filled(bar_b_rect, bar_rounding, b_fill);
        let hatch_c = Color32::from_rgba_unmultiplied(
            theme.accent_secondary.r(),
            theme.accent_secondary.g(),
            theme.accent_secondary.b(),
            if dimmed { 70 } else { 150 },
        );
        let clipped = painter.with_clip_rect(bar_b_rect);
        let span = bar_b_rect.height() + bar_b_rect.width();
        let mut offset = -bar_b_rect.width();
        while offset <= span {
            let p1 = Pos2::new(bar_b_rect.left(), bar_b_rect.bottom() - offset);
            let p2 = Pos2::new(
                bar_b_rect.right(),
                bar_b_rect.bottom() - offset - bar_b_rect.width(),
            );
            clipped.line_segment([p1, p2], Stroke::new(1.2_f32, hatch_c));
            offset += 5.5_f32;
        }
        painter.rect_stroke(bar_b_rect, bar_rounding, Stroke::new(1.0_f32, theme.border_subtle));

        // Series A: solid accent bar
        let a_color = if is_selected || is_hovered {
            theme.accent_primary
        } else if dimmed {
            Color32::from_rgba_unmultiplied(
                theme.accent_primary.r(),
                theme.accent_primary.g(),
                theme.accent_primary.b(),
                100,
            )
        } else {
            theme.accent_primary
        };
        painter.rect_filled(bar_a_rect, bar_rounding, a_color);
        if is_selected {
            painter.rect_stroke(
                bar_a_rect,
                bar_rounding,
                Stroke::new(1.5_f32, theme.text_primary),
            );
        }

        let lbl_color = if is_selected || is_hovered {
            theme.text_primary
        } else {
            theme.text_muted
        };
        painter.text(
            Pos2::new(cx, label_y),
            Align2::CENTER_CENTER,
            *label,
            FontId::proportional(10.5_f32),
            lbl_color,
        );
    }

    if hovered_idx.is_some() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        if resp.clicked() {
            clicked_idx = hovered_idx;
        }
    }

    clicked_idx
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::themes::{apply_theme_and_visibility, ThemeId};

    #[test]
    fn sanitize_ratio_clamps_and_handles_non_finite() {
        assert!((sanitize_ratio(0.42) - 0.42).abs() < 1e-6);
        assert!((sanitize_ratio(-0.5) - 0.0).abs() < 1e-6);
        assert!((sanitize_ratio(1.8) - 1.0).abs() < 1e-6);
        assert!((sanitize_ratio(f32::NAN) - 0.0).abs() < 1e-6);
        assert!((sanitize_ratio(f32::INFINITY) - 0.0).abs() < 1e-6);
    }

    #[test]
    fn ui_kit_primitives_render_without_panic() {
        let ctx = egui::Context::default();
        let theme = ThemeId::PulseObsidian.spec();
        apply_theme_and_visibility(&ctx, &theme, 1.0, false);

        let out = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                bento_card(ui, &theme, "System Health", Some("23/23 modules"), |ui| {
                    kpi_hero_card(
                        ui,
                        &theme,
                        "HEALTH SCORE",
                        "96",
                        Some(("Grade A+", theme.ok, theme.ok_pill_bg)),
                        Some("0 Crit / 1 Warn"),
                    );
                    horizontal_metric_bar(ui, "RAM", 0.64, "10.2 / 16.0 GiB", theme.accent_coral);
                    horizontal_metric_bar(ui, "Invalid", f32::NAN, "0%", theme.info);
                    donut_ring_chart(
                        ui,
                        &[
                            DonutSlice {
                                value: 70.0,
                                color: theme.ok,
                            },
                            DonutSlice {
                                value: 30.0,
                                color: theme.accent_amber,
                            },
                        ],
                        "96",
                        "SCORE",
                    );
                    donut_ring_chart(
                        ui,
                        &[DonutSlice {
                            value: f32::NAN,
                            color: theme.err,
                        }],
                        "0",
                        "EMPTY",
                    );
                    semi_radial_gauge(ui, 0.0, "0%", "IDLE", theme.info);
                    semi_radial_gauge(ui, 0.5, "50%", "LOAD", theme.accent_amber);
                    semi_radial_gauge(ui, 1.0, "100%", "PEAK", theme.err);
                    semi_radial_gauge(ui, f32::NAN, "0%", "NAN", theme.ok);
                });
            });
        });
        assert!(!out.shapes.is_empty());
    }

    #[test]
    fn studio_ui_kit_primitives_render_without_panic() {
        let ctx = egui::Context::default();
        let theme = ThemeId::ObsidianViolet.spec();
        apply_theme_and_visibility(&ctx, &theme, 1.0, false);

        let out = ctx.run(egui::RawInput::default(), |ctx| {
            window_resize_handles(ctx);
            egui::TopBottomPanel::top("test_chrome").show(ctx, |ui| {
                ui.horizontal(|ui| {
                    custom_window_controls(ui, ctx, &theme);
                });
            });
            egui::CentralPanel::default().show(ctx, |ui| {
                studio_card(
                    ui,
                    &theme,
                    "Workspace Health",
                    |ui| {
                        let _ = card_expand_button(ui, &theme, "Expand");
                        trend_badge(ui, "+14%", theme.ok, theme.ok_pill_bg);
                    },
                    |ui| {
                        ui.horizontal(|ui| {
                            let _ = pill_tab(ui, &theme, "7D", true);
                            let _ = pill_tab(ui, &theme, "30D", false);
                            for icon in [
                                UiIcon::DashboardGrid,
                                UiIcon::AuditShield,
                                UiIcon::CleanerBroom,
                                UiIcon::StorageDisk,
                                UiIcon::GuardLock,
                                UiIcon::PerfBolt,
                                UiIcon::AiSparkles,
                                UiIcon::SettingsGear,
                                UiIcon::ModeSliders,
                                UiIcon::SearchGlass,
                                UiIcon::SudoKey,
                                UiIcon::ExportArrow,
                                UiIcon::PowerExit,
                                UiIcon::ExpandArrow,
                                UiIcon::LiveDot,
                            ] {
                                paint_icon(ui, icon, 14.0_f32, theme.text_primary);
                            }
                        });
                        let _ = segmented_donut_chart(
                            ui,
                            &theme,
                            &[
                                DonutSlice {
                                    value: 62.0,
                                    color: theme.accent_primary,
                                },
                                DonutSlice::hatched(38.0, theme.accent_secondary),
                            ],
                            "96%",
                            "SCORE",
                            Some(0),
                        );
                        tick_radial_gauge(ui, &theme, 0.72, "72%", "LOAD");
                        let _ = hatched_bar_chart(
                            ui,
                            &theme,
                            &[42.0, 68.0, 54.0, f32::NAN],
                            &[80.0, 80.0, 80.0, 80.0],
                            &["M", "T", "W", "T"],
                            Some(1),
                        );
                        let _ = hatched_bar_chart(ui, &theme, &[], &[], &[], None);
                    },
                );
            });
        });
        assert!(!out.shapes.is_empty());
    }

    #[test]
    fn split_workspace_renders_side_by_side_and_stacked() {
        let ctx = egui::Context::default();
        let theme = ThemeId::ObsidianViolet.spec();
        apply_theme_and_visibility(&ctx, &theme, 1.0_f32, false);

        for width in [1200.0_f32, 720.0_f32] {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 720.0_f32))),
                ..Default::default()
            };
            let mut outputs = (0_usize, 0_usize);
            let out = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    outputs = split_workspace(
                        ui,
                        0.38_f32,
                        SPLIT_WORKSPACE_BREAKPOINT_PX,
                        |ui| {
                            ui.label("Controls");
                            1_usize
                        },
                        |ui| {
                            ui.label("Results");
                            2_usize
                        },
                    );
                });
            });
            assert_eq!(outputs, (1_usize, 2_usize));
            assert!(!out.shapes.is_empty());
        }
    }
}
