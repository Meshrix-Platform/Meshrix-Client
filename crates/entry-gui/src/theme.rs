//! GPUI visual tokens, typography, and atomic UI primitives.
//!
//! Enforces one unified corner-radius scale, one 14px SVG icon size token,
//! non-clickable status capsules with leading indicator dot, label-free
//! bottom-right toggles, and single blue section headers.

use gpui::{
    div, prelude::*, px, rgb, rgba, svg, AnyElement, CursorStyle, Div, ElementId, FontWeight, Hsla,
    SharedString, Stateful, WindowAppearance,
};
use meshrix_entry_core::terminal::TerminalColor;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Graphite,
}

impl ThemePreference {
    pub fn label(self) -> &'static str {
        match self {
            Self::System => "跟随系统",
            Self::Light => "雾白浅色",
            Self::Graphite => "石墨深色",
        }
    }

    pub fn all() -> [Self; 3] {
        [Self::System, Self::Light, Self::Graphite]
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ThemeTokens {
    pub app_bg: Hsla,
    pub sidebar_bg: Hsla,
    pub chrome_bg: Hsla,
    pub pane_bg: Hsla,
    pub surface_bg: Hsla,
    pub terminal_bg: Hsla,
    pub terminal_fg: Hsla,
    pub input_bg: Hsla,
    pub hover_bg: Hsla,
    pub selected_bg: Hsla,
    pub hairline: Hsla,
    pub border_strong: Hsla,
    pub fg: Hsla,
    pub fg_muted: Hsla,
    pub fg_subtle: Hsla,
    pub accent: Hsla,
    pub accent_soft: Hsla,
    pub green: Hsla,
    pub green_soft: Hsla,
    pub amber: Hsla,
    pub amber_soft: Hsla,
    pub red: Hsla,
    pub red_soft: Hsla,
    pub neutral_soft: Hsla,
}

pub fn resolve_theme(pref: ThemePreference, appearance: WindowAppearance) -> ThemeTokens {
    let dark = match pref {
        ThemePreference::System => {
            matches!(
                appearance,
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            )
        }
        ThemePreference::Light => false,
        ThemePreference::Graphite => true,
    };
    if dark {
        ThemeTokens {
            app_bg: rgb(0x16181c).into(),
            sidebar_bg: rgb(0x1b1e23).into(),
            chrome_bg: rgb(0x1b1e23).into(),
            pane_bg: rgb(0x181b20).into(),
            surface_bg: rgb(0x20242b).into(),
            terminal_bg: rgb(0x121418).into(),
            terminal_fg: rgb(0xe4e8ef).into(),
            input_bg: rgb(0x14171b).into(),
            hover_bg: rgba(0xffffff0f).into(),
            selected_bg: rgba(0x4c8dff29).into(),
            hairline: rgba(0xffffff17).into(),
            border_strong: rgba(0xffffff2b).into(),
            fg: rgb(0xedf0f5).into(),
            fg_muted: rgb(0x9aa3b2).into(),
            fg_subtle: rgb(0x697384).into(),
            accent: rgb(0x5b9bff).into(),
            accent_soft: rgba(0x5b9bff24).into(),
            green: rgb(0x34c759).into(),
            green_soft: rgba(0x34c75924).into(),
            amber: rgb(0xff9f0a).into(),
            amber_soft: rgba(0xff9f0a24).into(),
            red: rgb(0xff5449).into(),
            red_soft: rgba(0xff544926).into(),
            neutral_soft: rgba(0x7c859426).into(),
        }
    } else {
        ThemeTokens {
            app_bg: rgb(0xf5f7fa).into(),
            sidebar_bg: rgb(0xedeff4).into(),
            chrome_bg: rgb(0xf1f3f7).into(),
            pane_bg: rgb(0xfafbfd).into(),
            surface_bg: rgb(0xffffff).into(),
            terminal_bg: rgb(0x15181e).into(),
            terminal_fg: rgb(0xe6eaf2).into(),
            input_bg: rgb(0xffffff).into(),
            hover_bg: rgba(0x0f172a0b).into(),
            selected_bg: rgba(0x1967d21c).into(),
            hairline: rgba(0x0f172a17).into(),
            border_strong: rgba(0x0f172a29).into(),
            fg: rgb(0x171c26).into(),
            fg_muted: rgb(0x525c6e).into(),
            fg_subtle: rgb(0x7d8799).into(),
            accent: rgb(0x1967d2).into(),
            accent_soft: rgba(0x1967d217).into(),
            green: rgb(0x1e8e3e).into(),
            green_soft: rgba(0x1e8e3e1a).into(),
            amber: rgb(0xc26401).into(),
            amber_soft: rgba(0xc264011a).into(),
            red: rgb(0xc5221f).into(),
            red_soft: rgba(0xc5221f1a).into(),
            neutral_soft: rgba(0x737d8f1a).into(),
        }
    }
}

/// Platform-native UI font family (never Inter/Roboto/Arial).
pub fn ui_font_family() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "PingFang SC"
    }
    #[cfg(target_os = "windows")]
    {
        "Microsoft YaHei UI"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "Noto Sans CJK SC"
    }
}

/// Platform-native crisp monospace font family.
pub fn mono_font_family() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "Menlo"
    }
    #[cfg(target_os = "windows")]
    {
        "Consolas"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "DejaVu Sans Mono"
    }
}

/// Consistent 14px SVG icon token across all surfaces.
pub fn icon(path: &'static str, color: Hsla) -> gpui::Svg {
    svg()
        .path(path)
        .size(px(14.0))
        .text_color(color)
        .flex_shrink_0()
}

/// Single blue section header — never dual gray+black stacked headers.
pub fn section_title(t: &ThemeTokens, title: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(12.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(t.accent)
        .child(title.into())
}

/// Compact form label above an input control.
pub fn field_label(t: &ThemeTokens, label: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(11.5))
        .font_weight(FontWeight::MEDIUM)
        .text_color(t.fg_muted)
        .child(label.into())
}

/// Hairline horizontal divider separating logical category groups.
pub fn divider(t: &ThemeTokens) -> Div {
    div().w_full().h(px(1.0)).bg(t.hairline).flex_shrink_0()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapsuleTone {
    Active,
    Accent,
    Warn,
    Danger,
    Neutral,
}

/// Non-clickable status capsule (dot + short text, unified 6px radius).
pub fn status_capsule(t: &ThemeTokens, tone: CapsuleTone, label: impl Into<SharedString>) -> Div {
    let (fg, bg) = match tone {
        CapsuleTone::Active => (t.green, t.green_soft),
        CapsuleTone::Accent => (t.accent, t.accent_soft),
        CapsuleTone::Warn => (t.amber, t.amber_soft),
        CapsuleTone::Danger => (t.red, t.red_soft),
        CapsuleTone::Neutral => (t.fg_muted, t.neutral_soft),
    };
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(5.0))
        .px(px(7.0))
        .py(px(2.0))
        .rounded(px(6.0))
        .bg(bg)
        .flex_shrink_0()
        .child(div().size(px(5.5)).rounded(px(3.0)).bg(fg))
        .child(
            div()
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(fg)
                .child(label.into()),
        )
}

/// Label-free graphical Toggle switch for card bottom-right placement.
pub fn toggle_switch(id: impl Into<ElementId>, t: &ThemeTokens, enabled: bool) -> Stateful<Div> {
    let track_bg = if enabled { t.green } else { t.neutral_soft };
    let border_col = if enabled { t.green } else { t.border_strong };
    let knob_bg: Hsla = rgb(0xffffff).into();
    div()
        .id(id.into())
        .w(px(32.0))
        .h(px(18.0))
        .rounded(px(6.0))
        .bg(track_bg)
        .border_1()
        .border_color(border_col)
        .px(px(2.0))
        .flex()
        .flex_row()
        .items_center()
        .flex_shrink_0()
        .cursor(CursorStyle::PointingHand)
        .when(enabled, |d| d.justify_end())
        .when(!enabled, |d| d.justify_start())
        .child(div().size(px(12.0)).rounded(px(4.0)).bg(knob_bg))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Secondary,
    Danger,
}

pub fn action_button(
    id: impl Into<ElementId>,
    t: &ThemeTokens,
    label: impl Into<SharedString>,
    icon_path: Option<&'static str>,
    variant: ButtonVariant,
    disabled: bool,
) -> Stateful<Div> {
    let white: Hsla = rgb(0xffffff).into();
    let (bg, border_c, fg, hover_bg) = match variant {
        ButtonVariant::Primary => (t.accent, t.accent, white, t.accent.opacity(0.88)),
        ButtonVariant::Secondary => (t.surface_bg, t.hairline, t.fg, t.hover_bg),
        ButtonVariant::Danger => (t.red_soft, t.red.opacity(0.45), t.red, t.red.opacity(0.22)),
    };
    let mut el = div()
        .id(id.into())
        .h(px(28.0))
        .px(px(10.0))
        .rounded(px(6.0))
        .bg(bg)
        .border_1()
        .border_color(border_c)
        .flex()
        .flex_row()
        .items_center()
        .justify_center()
        .gap(px(5.0))
        .flex_shrink_0()
        .text_size(px(12.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(fg);
    if disabled {
        el = el.opacity(0.45).cursor(CursorStyle::Arrow);
    } else {
        el = el
            .cursor(CursorStyle::PointingHand)
            .hover(move |s| s.bg(hover_bg));
    }
    if let Some(p) = icon_path {
        el = el.child(icon(p, fg));
    }
    el.child(label.into())
}

/// Segmented option button sharing the unified 6px control radius.
pub fn segmented_option(
    id: impl Into<ElementId>,
    t: &ThemeTokens,
    label: impl Into<SharedString>,
    selected: bool,
) -> Stateful<Div> {
    let (bg, border_c, fg) = if selected {
        (t.accent_soft, t.accent, t.accent)
    } else {
        (t.surface_bg, t.hairline, t.fg_muted)
    };
    let hover_bg = t.hover_bg;
    div()
        .id(id.into())
        .h(px(26.0))
        .px(px(9.0))
        .rounded(px(6.0))
        .bg(bg)
        .border_1()
        .border_color(border_c)
        .flex()
        .items_center()
        .justify_center()
        .cursor(CursorStyle::PointingHand)
        .hover(move |s| if selected { s } else { s.bg(hover_bg) })
        .text_size(px(11.5))
        .font_weight(if selected {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(fg)
        .child(label.into())
}

/// Icon-only chrome button (28x28, 6px radius).
pub fn chrome_icon_button(
    id: impl Into<ElementId>,
    t: &ThemeTokens,
    icon_path: &'static str,
    active: bool,
    danger: bool,
) -> Stateful<Div> {
    let fg = if danger {
        t.red
    } else if active {
        t.accent
    } else {
        t.fg_muted
    };
    let bg: Hsla = if active {
        t.accent_soft
    } else {
        rgba(0x00000000).into()
    };
    let hover_bg = t.hover_bg;
    div()
        .id(id.into())
        .size(px(28.0))
        .rounded(px(6.0))
        .bg(bg)
        .flex()
        .items_center()
        .justify_center()
        .cursor(CursorStyle::PointingHand)
        .hover(move |s| s.bg(hover_bg))
        .child(icon(icon_path, fg))
}

/// Key-value metadata row inside detail panes.
pub fn kv_row(
    t: &ThemeTokens,
    key: impl Into<SharedString>,
    value: impl Into<SharedString>,
    mono: bool,
) -> AnyElement {
    let mut val = div()
        .text_size(px(12.0))
        .text_color(t.fg)
        .min_w_0()
        .overflow_hidden()
        .child(value.into());
    if mono {
        val = val.font_family(mono_font_family());
    }
    div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .py(px(4.0))
        .child(
            div()
                .text_size(px(12.0))
                .text_color(t.fg_muted)
                .flex_shrink_0()
                .child(key.into()),
        )
        .child(val)
        .into_any_element()
}

/// Map `entry_core::terminal::TerminalColor` onto ANSI palette colors on dark terminal canvas.
pub fn terminal_color_to_hsla(color: TerminalColor) -> Option<Hsla> {
    match color {
        TerminalColor::Default => None,
        TerminalColor::Ansi16(idx) | TerminalColor::Indexed(idx) => Some(ansi_256_to_hsla(idx)),
        TerminalColor::Rgb(r, g, b) => {
            let packed = ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
            Some(rgb(packed).into())
        }
    }
}

fn ansi_256_to_hsla(idx: u8) -> Hsla {
    const BASE_16: [u32; 16] = [
        0x1e222a, 0xe06c75, 0x98c379, 0xe5c07b, 0x61afef, 0xc678dd, 0x56b6c2, 0xd7dae0, 0x5c6370,
        0xff7b72, 0x7ee787, 0xf2cc60, 0x79c0ff, 0xd2a8ff, 0x76e3ea, 0xffffff,
    ];
    if (idx as usize) < 16 {
        return rgb(BASE_16[idx as usize]).into();
    }
    if idx < 232 {
        let c = idx - 16;
        let r = c / 36;
        let g = (c % 36) / 6;
        let b = c % 6;
        let step = |v: u8| if v == 0 { 0u32 } else { 55 + (v as u32) * 40 };
        return rgb((step(r) << 16) | (step(g) << 8) | step(b)).into();
    }
    let gray = 8 + ((idx - 232) as u32) * 10;
    rgb((gray << 16) | (gray << 8) | gray).into()
}
