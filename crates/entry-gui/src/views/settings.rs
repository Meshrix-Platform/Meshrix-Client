//! Reflowing right-hand Settings side panel (narrows the main split pane
//! rather than overlaying or obscuring the work surface).

use gpui::{div, prelude::*, px, AnyElement, Context, CursorStyle, FontWeight};

use crate::app::EntryWorkspace;
use crate::assets::icons;
use crate::theme::{
    action_button, chrome_icon_button, divider, field_label, kv_row, mono_font_family,
    section_title, status_capsule, ButtonVariant, CapsuleTone, ThemePreference, ThemeTokens,
};
use crate::worker::WorkerCommand;

pub fn render_settings_panel(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let current_pref = ws.theme_pref;
    let hover_bg = t.hover_bg;

    let theme_options: Vec<AnyElement> = ThemePreference::all()
        .into_iter()
        .enumerate()
        .map(|(idx, pref)| {
            let selected = pref == current_pref;
            div()
                .id(("theme-choice", idx))
                .w_full()
                .h(px(30.0))
                .px(px(10.0))
                .rounded(px(6.0))
                .bg(if selected {
                    t.accent_soft
                } else {
                    t.surface_bg
                })
                .border_1()
                .border_color(if selected { t.accent } else { t.hairline })
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .cursor(CursorStyle::PointingHand)
                .hover(move |s| if selected { s } else { s.bg(hover_bg) })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_theme_preference(pref, cx);
                }))
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(if selected {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        })
                        .text_color(if selected { t.accent } else { t.fg })
                        .child(pref.label()),
                )
                .when(selected, |d| {
                    d.child(crate::theme::icon(icons::CHECK, t.accent))
                })
                .into_any_element()
        })
        .collect();

    let log_items: Vec<AnyElement> = if ws.logs.is_empty() {
        vec![div()
            .text_size(px(11.0))
            .text_color(t.fg_subtle)
            .child("暂无事件记录")
            .into_any_element()]
    } else {
        ws.logs
            .iter()
            .rev()
            .take(40)
            .map(|entry| {
                div()
                    .text_size(px(11.0))
                    .font_family(mono_font_family())
                    .text_color(t.fg_muted)
                    .py(px(2.0))
                    .child(entry.clone())
                    .into_any_element()
            })
            .collect()
    };

    div()
        .w(px(240.0))
        .flex_shrink_0()
        .h_full()
        .min_h_0()
        .bg(t.sidebar_bg)
        .border_l_1()
        .border_color(t.hairline)
        .flex()
        .flex_col()
        .child(
            div()
                .h(px(44.0))
                .px(px(12.0))
                .flex_shrink_0()
                .border_b_1()
                .border_color(t.hairline)
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(section_title(t, "全局设置"))
                .child(
                    chrome_icon_button("close-settings-panel", t, icons::CLOSE, false, false)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.settings_open = false;
                            cx.notify();
                        })),
                ),
        )
        .child(
            div()
                .id("settings-side-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p(px(12.0))
                .flex()
                .flex_col()
                .gap(px(12.0))
                .child(section_title(t, "外观主题"))
                .child(
                    div()
                        .w_full()
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .children(theme_options),
                )
                .child(divider(t))
                .child(section_title(t, "执行调度参数"))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "最大并发任务数"))
                        .child(ws.inputs.tune_concurrency.clone()),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "长轮询等待 (ms)"))
                        .child(ws.inputs.tune_poll_ms.clone()),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "租约心跳间隔 (ms)"))
                        .child(ws.inputs.tune_heartbeat_ms.clone()),
                )
                .child(
                    action_button(
                        "apply-runtime-tuning-btn",
                        t,
                        "应用调度参数",
                        Some(icons::CHECK),
                        ButtonVariant::Primary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let conc = this
                            .inputs
                            .tune_concurrency
                            .read(cx)
                            .text()
                            .trim()
                            .parse::<u32>()
                            .ok();
                        let poll = this
                            .inputs
                            .tune_poll_ms
                            .read(cx)
                            .text()
                            .trim()
                            .parse::<u64>()
                            .ok();
                        let hb = this
                            .inputs
                            .tune_heartbeat_ms
                            .read(cx)
                            .text()
                            .trim()
                            .parse::<u64>()
                            .ok();
                        this.send_cmd(WorkerCommand::UpdateRuntimeTuning {
                            concurrency: conc,
                            poll_wait_ms: poll,
                            heartbeat_ms: hb,
                        });
                    })),
                )
                .child(divider(t))
                .child(section_title(t, "本机存储与托管"))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(field_label(t, "凭据后端"))
                        .child(status_capsule(
                            t,
                            if ws.snapshot.custody_available {
                                CapsuleTone::Active
                            } else {
                                CapsuleTone::Danger
                            },
                            ws.snapshot.custody_kind.clone(),
                        )),
                )
                .child(kv_row(
                    t,
                    "状态目录",
                    ws.snapshot.data_dir.display().to_string(),
                    true,
                ))
                .child(divider(t))
                .child(section_title(t, "运行日志"))
                .child(
                    div()
                        .p(px(8.0))
                        .rounded(px(8.0))
                        .bg(t.surface_bg)
                        .border_1()
                        .border_color(t.hairline)
                        .flex()
                        .flex_col()
                        .children(log_items),
                ),
        )
        .into_any_element()
}
