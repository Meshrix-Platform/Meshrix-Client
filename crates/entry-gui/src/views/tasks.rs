//! Tab 1 (`任务`): Master task list, local sovereignty permission bar,
//! one-click process-tree Kill-Switch, and read-only ANSI-safe terminal stream.

use std::ops::Range;

use gpui::{
    div, prelude::*, px, AnyElement, ClipboardItem, Context, CursorStyle, FontStyle, FontWeight,
    HighlightStyle, Hsla, SharedString, StyledText, UnderlineStyle,
};
use meshrix_entry_core::agent::execution::ExecutionPermissionResolution;
use meshrix_entry_core::managed::journal::ManagedJournalRecord;
use meshrix_entry_core::managed::runtime::{LivePermissionRequest, ManagedOutputStream};
use meshrix_entry_core::managed::wire::ManagedTaskOutcomeState;
use meshrix_entry_core::terminal::{TerminalColor, TerminalLine};

use crate::app::{EntryWorkspace, TaskDetailViewMode};
use crate::assets::icons;
use crate::theme::{
    action_button, divider, kv_row, mono_font_family, section_title, segmented_option,
    status_capsule, terminal_color_to_hsla, ButtonVariant, CapsuleTone, ThemeTokens,
};
use crate::worker::WorkerCommand;

pub fn render_tasks_view(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let left_pane = render_task_list(ws, t, cx);
    let right_pane = render_task_detail(ws, t, cx);

    div()
        .flex()
        .flex_row()
        .size_full()
        .min_h_0()
        .min_w_0()
        .overflow_hidden()
        .child(left_pane)
        .child(right_pane)
        .into_any_element()
}

fn render_task_list(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let tasks = ws.snapshot.tasks.clone();
    let active_ids = ws.snapshot.active_task_ids.clone();
    let pending_perms = ws.snapshot.pending_permissions.clone();
    let selected_id = ws.selected_task_id.clone();

    let total_count = tasks.len();
    let live_count = active_ids.len();

    let mut list_items: Vec<AnyElement> = Vec::with_capacity(tasks.len().max(1));

    if tasks.is_empty() {
        list_items.push(
            div()
                .p(px(16.0))
                .text_size(px(12.0))
                .text_color(t.fg_subtle)
                .child("暂无受管任务记录")
                .into_any_element(),
        );
    } else {
        for (idx, record) in tasks.iter().enumerate() {
            let tid = record.task_id.clone();
            let is_selected = selected_id.as_deref() == Some(tid.as_str());
            let is_live = active_ids.iter().any(|a| a == &tid);
            let has_perm = pending_perms.iter().any(|p| p.task_id == tid);

            let (cap_tone, cap_label) = task_status_badge(record, is_live, has_perm);
            let (sig_tone, sig_label) = signature_badge(record);

            let row_bg = if is_selected {
                t.selected_bg
            } else {
                t.pane_bg
            };
            let hover_bg = t.hover_bg;
            let tid_click = tid.clone();

            let mut meta_badges: Vec<AnyElement> = Vec::new();
            meta_badges.push(
                div()
                    .text_size(px(11.0))
                    .font_family(mono_font_family())
                    .text_color(t.fg_subtle)
                    .child(short_id(&record.task_id))
                    .into_any_element(),
            );
            if let Some(ws_id) = &record.workspace_id {
                meta_badges.push(
                    div()
                        .text_size(px(11.0))
                        .font_family(mono_font_family())
                        .text_color(t.fg_muted)
                        .child(format!("@{ws_id}"))
                        .into_any_element(),
                );
            }
            meta_badges.push(status_capsule(t, sig_tone, sig_label).into_any_element());

            let item = div()
                .id(("task-row", idx))
                .w_full()
                .p(px(12.0))
                .bg(row_bg)
                .border_b_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .gap(px(6.0))
                .cursor(CursorStyle::PointingHand)
                .hover(move |s| if is_selected { s } else { s.bg(hover_bg) })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.select_task(tid_click.clone(), cx);
                }))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.fg)
                                .min_w_0()
                                .overflow_hidden()
                                .child(record.capability_id.clone()),
                        )
                        .child(status_capsule(t, cap_tone, cap_label)),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(6.0))
                        .children(meta_badges),
                )
                .into_any_element();
            list_items.push(item);
        }
    }

    let header_status = if live_count > 0 {
        status_capsule(t, CapsuleTone::Active, format!("{live_count} 运行中"))
    } else {
        status_capsule(t, CapsuleTone::Neutral, format!("{total_count} 条"))
    };

    div()
        .w(px(248.0))
        .flex_shrink_0()
        .h_full()
        .min_h_0()
        .bg(t.pane_bg)
        .border_r_1()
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
                .child(section_title(t, "任务队列"))
                .child(header_status),
        )
        .child(
            div()
                .id("tasks-master-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .children(list_items),
        )
        .into_any_element()
}

fn render_task_detail(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let selected_record = ws
        .selected_task_id
        .as_ref()
        .and_then(|id| ws.snapshot.tasks.iter().find(|r| &r.task_id == id))
        .cloned();

    // Check if any OTHER task has a pending local permission so an operator never misses it.
    let global_pending = ws.snapshot.pending_permissions.first().cloned();

    let Some(record) = selected_record else {
        let mut empty = div()
            .flex_1()
            .min_w_0()
            .h_full()
            .bg(t.app_bg)
            .p(px(16.0))
            .flex()
            .flex_col()
            .gap(px(12.0));

        if let Some(req) = global_pending {
            empty = empty.child(render_permission_banner(ws, t, &req, cx));
        }
        empty = empty.child(
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(12.5))
                .text_color(t.fg_subtle)
                .child("从左侧选择任务以查看受控终端流与执行详情"),
        );
        return empty.into_any_element();
    };

    let tid = record.task_id.clone();
    let is_live = ws.snapshot.active_task_ids.iter().any(|a| a == &tid);
    let task_permissions: Vec<LivePermissionRequest> = ws
        .snapshot
        .pending_permissions
        .iter()
        .filter(|p| p.task_id == tid)
        .cloned()
        .collect();

    let (status_tone, status_label) =
        task_status_badge(&record, is_live, !task_permissions.is_empty());
    let view_mode = ws.task_detail_mode;
    let follow = ws.terminal_follow;

    // Top control strip inside detail pane
    let tid_kill = tid.clone();
    let mut right_controls: Vec<AnyElement> = Vec::new();

    right_controls.push(
        segmented_option(
            "mode-stdout",
            t,
            "标准输出",
            view_mode == TaskDetailViewMode::Stdout,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.set_task_detail_mode(TaskDetailViewMode::Stdout, cx);
        }))
        .into_any_element(),
    );
    right_controls.push(
        segmented_option(
            "mode-stderr",
            t,
            "标准错误",
            view_mode == TaskDetailViewMode::Stderr,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.set_task_detail_mode(TaskDetailViewMode::Stderr, cx);
        }))
        .into_any_element(),
    );
    right_controls.push(
        segmented_option(
            "mode-meta",
            t,
            "审计详情",
            view_mode == TaskDetailViewMode::Audit,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.set_task_detail_mode(TaskDetailViewMode::Audit, cx);
        }))
        .into_any_element(),
    );

    if view_mode != TaskDetailViewMode::Audit {
        right_controls.push(
            segmented_option("toggle-follow", t, "跟随尾部", follow)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.terminal_follow = !this.terminal_follow;
                    if this.terminal_follow {
                        this.terminal_scroll.scroll_to_bottom();
                    }
                    cx.notify();
                }))
                .into_any_element(),
        );
        right_controls.push(
            action_button(
                "copy-sanitized-output",
                t,
                "复制纯文本",
                None,
                ButtonVariant::Secondary,
                false,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                let text = this.current_terminal_plain_text();
                cx.write_to_clipboard(ClipboardItem::new_string(text));
            }))
            .into_any_element(),
        );
    }

    if is_live {
        right_controls.push(
            action_button(
                "kill-task-btn",
                t,
                "终止进程树",
                Some(icons::KILL),
                ButtonVariant::Danger,
                false,
            )
            .on_click(cx.listener(move |this, _, _, _cx| {
                this.send_cmd(WorkerCommand::KillTask {
                    task_id: tid_kill.clone(),
                });
            }))
            .into_any_element(),
        );
    }

    let detail_header = div()
        .min_h(px(44.0))
        .px(px(12.0))
        .py(px(8.0))
        .flex_shrink_0()
        .bg(t.pane_bg)
        .border_b_1()
        .border_color(t.hairline)
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.0))
                .min_w_0()
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.fg)
                        .child(record.capability_id.clone()),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .font_family(mono_font_family())
                        .text_color(t.fg_muted)
                        .child(record.task_id.clone()),
                )
                .child(status_capsule(t, status_tone, status_label)),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(6.0))
                .children(right_controls),
        );

    let mut permission_bars: Vec<AnyElement> = Vec::new();
    for perm in &task_permissions {
        permission_bars.push(render_permission_banner(ws, t, perm, cx));
    }
    if let Some(other_perm) =
        global_pending.filter(|p| task_permissions.is_empty() && p.task_id != tid)
    {
        let other_tid = other_perm.task_id.clone();
        permission_bars.push(
            div()
                .mx(px(12.0))
                .mt(px(10.0))
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(t.amber_soft)
                .border_1()
                .border_color(t.amber)
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(10.0))
                .child(div().text_size(px(12.0)).text_color(t.amber).child(format!(
                    "任务 {} 正在等待本机主权审批：{}",
                    short_id(&other_perm.task_id),
                    other_perm.prompt.tool_call.title
                )))
                .child(
                    action_button(
                        "jump-pending-perm",
                        t,
                        "前往处理",
                        Some(icons::SHIELD),
                        ButtonVariant::Secondary,
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_task(other_tid.clone(), cx);
                    })),
                )
                .into_any_element(),
        );
    }

    let body = match view_mode {
        TaskDetailViewMode::Stdout | TaskDetailViewMode::Stderr => {
            render_terminal_surface(ws, t, &record, is_live)
        }
        TaskDetailViewMode::Audit => render_audit_surface(ws, t, &record),
    };

    div()
        .flex_1()
        .min_w_0()
        .h_full()
        .min_h_0()
        .bg(t.app_bg)
        .flex()
        .flex_col()
        .child(detail_header)
        .children(permission_bars)
        .child(body)
        .into_any_element()
}

fn render_permission_banner(
    _ws: &EntryWorkspace,
    t: &ThemeTokens,
    req: &LivePermissionRequest,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let perm_id = req.permission_id.clone();
    let border_col = if req.requires_local_approval {
        t.red
    } else {
        t.amber
    };
    let bg_col = if req.requires_local_approval {
        t.red_soft
    } else {
        t.amber_soft
    };

    let mut reason_chips: Vec<AnyElement> = Vec::new();
    if req.requires_local_approval {
        reason_chips
            .push(status_capsule(t, CapsuleTone::Danger, "需本机主权确认").into_any_element());
    } else {
        reason_chips.push(status_capsule(t, CapsuleTone::Warn, "操作审批").into_any_element());
    }
    for reason in &req.risk_reasons {
        reason_chips.push(status_capsule(t, CapsuleTone::Warn, reason.clone()).into_any_element());
    }

    let locations: Vec<String> = req
        .prompt
        .tool_call
        .locations
        .iter()
        .map(|loc| match loc.line {
            Some(line) => format!("{}:{line}", loc.path),
            None => loc.path.clone(),
        })
        .collect();

    let mut option_buttons: Vec<AnyElement> = Vec::new();
    for (idx, opt) in req
        .prompt
        .tool_call
        .options_or(&req.prompt.options)
        .iter()
        .enumerate()
    {
        let pid = perm_id.clone();
        let oid = opt.option_id.clone();
        let is_reject = opt.kind.contains("reject") || opt.kind.contains("deny");
        let variant = if is_reject {
            ButtonVariant::Secondary
        } else {
            ButtonVariant::Primary
        };
        option_buttons.push(
            action_button(
                ("perm-opt", idx),
                t,
                opt.name.clone(),
                if is_reject {
                    Some(icons::CLOSE)
                } else {
                    Some(icons::CHECK)
                },
                variant,
                false,
            )
            .on_click(cx.listener(move |this, _, _, _cx| {
                this.send_cmd(WorkerCommand::ResolvePermission {
                    permission_id: pid.clone(),
                    resolution: ExecutionPermissionResolution::Selected {
                        option_id: oid.clone(),
                    },
                });
            }))
            .into_any_element(),
        );
    }

    let pid_cancel = perm_id.clone();
    option_buttons.push(
        action_button(
            "perm-cancel",
            t,
            "拒绝并取消",
            Some(icons::CLOSE),
            ButtonVariant::Danger,
            false,
        )
        .on_click(cx.listener(move |this, _, _, _cx| {
            this.send_cmd(WorkerCommand::ResolvePermission {
                permission_id: pid_cancel.clone(),
                resolution: ExecutionPermissionResolution::Cancelled,
            });
        }))
        .into_any_element(),
    );

    let mut details = div().flex().flex_col().gap(px(4.0)).child(
        div()
            .text_size(px(12.5))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(t.fg)
            .child(req.prompt.tool_call.title.clone()),
    );
    if !locations.is_empty() {
        details = details.child(
            div()
                .text_size(px(11.5))
                .font_family(mono_font_family())
                .text_color(t.fg_muted)
                .child(locations.join(" · ")),
        );
    }
    if let Some(raw_in) = &req.prompt.tool_call.raw_input {
        let compact = serde_json::to_string(raw_in).unwrap_or_default();
        if !compact.is_empty() && compact != "null" && compact != "{}" {
            let truncated = truncate_chars(&compact, 220);
            details = details.child(
                div()
                    .text_size(px(11.0))
                    .font_family(mono_font_family())
                    .text_color(t.fg_muted)
                    .child(truncated),
            );
        }
    }

    div()
        .mx(px(12.0))
        .mt(px(10.0))
        .p(px(12.0))
        .rounded(px(8.0))
        .bg(bg_col)
        .border_1()
        .border_color(border_col)
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(8.0))
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(6.0))
                .children(reason_chips),
        )
        .child(details)
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(8.0))
                .children(option_buttons),
        )
        .into_any_element()
}

trait ToolCallOptionsExt {
    fn options_or<'a>(
        &self,
        opts: &'a [meshrix_entry_core::agent::execution::ExecutionPermissionOption],
    ) -> &'a [meshrix_entry_core::agent::execution::ExecutionPermissionOption];
}

impl ToolCallOptionsExt for meshrix_entry_core::agent::execution::ExecutionPermissionToolCall {
    fn options_or<'a>(
        &self,
        opts: &'a [meshrix_entry_core::agent::execution::ExecutionPermissionOption],
    ) -> &'a [meshrix_entry_core::agent::execution::ExecutionPermissionOption] {
        opts
    }
}

fn render_terminal_surface(
    ws: &EntryWorkspace,
    t: &ThemeTokens,
    record: &ManagedJournalRecord,
    is_live: bool,
) -> AnyElement {
    let stream = match ws.task_detail_mode {
        TaskDetailViewMode::Stderr => ManagedOutputStream::Stderr,
        _ => ManagedOutputStream::Stdout,
    };
    let lines = ws.current_terminal_lines();
    let total_bytes = ws.current_terminal_total_bytes();
    let live_events = ws
        .live_progress_by_task
        .get(&record.task_id)
        .cloned()
        .unwrap_or_default();

    let non_empty_spool = !(lines.len() <= 1 && lines.first().is_none_or(TerminalLine::is_empty));

    let mut rendered_rows: Vec<AnyElement> = Vec::new();

    if non_empty_spool {
        for (line_no, line) in lines.iter().enumerate() {
            rendered_rows.push(render_terminal_line(t, line_no + 1, line));
        }
    } else if stream == ManagedOutputStream::Stdout && !live_events.is_empty() {
        for (line_no, ev_line) in live_events.iter().enumerate() {
            rendered_rows.push(
                div()
                    .flex()
                    .flex_row()
                    .items_start()
                    .gap(px(10.0))
                    .py(px(1.0))
                    .child(
                        div()
                            .w(px(36.0))
                            .flex_shrink_0()
                            .text_size(px(11.0))
                            .text_color(t.fg_subtle)
                            .child(format!("{:>4}", line_no + 1)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.0))
                            .text_color(t.terminal_fg)
                            .child(ev_line.clone()),
                    )
                    .into_any_element(),
            );
        }
    } else if let Some(outcome) = &record.outcome {
        // If spooled file is empty (e.g. structured JSON Agent result), display outcome text cleanly.
        let fallback_text = extract_outcome_summary(&outcome.result, stream);
        if fallback_text.is_empty() {
            rendered_rows.push(
                div()
                    .text_size(px(12.0))
                    .text_color(t.fg_subtle)
                    .child("该输出流为空")
                    .into_any_element(),
            );
        } else {
            for (idx, line_str) in fallback_text.lines().enumerate() {
                rendered_rows.push(
                    div()
                        .flex()
                        .flex_row()
                        .items_start()
                        .gap(px(10.0))
                        .py(px(1.0))
                        .child(
                            div()
                                .w(px(36.0))
                                .flex_shrink_0()
                                .text_size(px(11.0))
                                .text_color(t.fg_subtle)
                                .child(format!("{:>4}", idx + 1)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(12.0))
                                .text_color(t.terminal_fg)
                                .child(line_str.to_string()),
                        )
                        .into_any_element(),
                );
            }
        }
    } else {
        rendered_rows.push(
            div()
                .text_size(px(12.0))
                .text_color(t.fg_subtle)
                .child(if is_live {
                    "正在等待受控进程输出…"
                } else {
                    "暂无输出数据"
                })
                .into_any_element(),
        );
    }

    let stream_name = match stream {
        ManagedOutputStream::Stdout => "STDOUT",
        ManagedOutputStream::Stderr => "STDERR",
    };

    div()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .m(px(12.0))
        .rounded(px(8.0))
        .bg(t.terminal_bg)
        .border_1()
        .border_color(t.hairline)
        .flex()
        .flex_col()
        .overflow_hidden()
        .child(
            div()
                .h(px(30.0))
                .px(px(12.0))
                .flex_shrink_0()
                .border_b_1()
                .border_color(gpui::rgba(0xffffff14))
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .font_family(mono_font_family())
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(t.accent)
                                .child(stream_name),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(t.fg_subtle)
                                .child(format!("{total_bytes} B · ANSI 净化只读终端")),
                        ),
                )
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(t.fg_subtle)
                        .child("STDIN 已隔离关闭"),
                ),
        )
        .child(
            div()
                .id("controlled-terminal-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .track_scroll(&ws.terminal_scroll)
                .p(px(12.0))
                .font_family(mono_font_family())
                .flex()
                .flex_col()
                .children(rendered_rows),
        )
        .into_any_element()
}

fn render_terminal_line(t: &ThemeTokens, line_number: usize, line: &TerminalLine) -> AnyElement {
    let mut full_text = String::new();
    let mut highlights: Vec<(Range<usize>, HighlightStyle)> = Vec::new();

    for span in &line.spans {
        if span.text.is_empty() {
            continue;
        }
        let start = full_text.len();
        full_text.push_str(&span.text);
        let end = full_text.len();

        let st = &span.style;
        let has_custom = st.fg != TerminalColor::Default
            || st.bg != TerminalColor::Default
            || st.bold
            || st.dim
            || st.italic
            || st.underline;
        if has_custom {
            let fg_hsla: Option<Hsla> = terminal_color_to_hsla(st.fg);
            let bg_hsla: Option<Hsla> = terminal_color_to_hsla(st.bg);
            highlights.push((
                start..end,
                HighlightStyle {
                    color: fg_hsla,
                    background_color: bg_hsla,
                    font_weight: st.bold.then_some(FontWeight::BOLD),
                    font_style: st.italic.then_some(FontStyle::Italic),
                    underline: st.underline.then_some(UnderlineStyle {
                        thickness: px(1.0),
                        color: fg_hsla,
                        wavy: false,
                    }),
                    strikethrough: None,
                    fade_out: st.dim.then_some(0.65),
                },
            ));
        }
    }

    let content_el: AnyElement = if full_text.is_empty() {
        div().h(px(17.0)).child(" ").into_any_element()
    } else if highlights.is_empty() {
        div()
            .flex_1()
            .min_w_0()
            .text_size(px(12.0))
            .line_height(px(17.5))
            .text_color(t.terminal_fg)
            .child(SharedString::from(full_text))
            .into_any_element()
    } else {
        let styled = StyledText::new(full_text).with_highlights(highlights);
        div()
            .flex_1()
            .min_w_0()
            .text_size(px(12.0))
            .line_height(px(17.5))
            .text_color(t.terminal_fg)
            .child(styled)
            .into_any_element()
    };

    div()
        .flex()
        .flex_row()
        .items_start()
        .gap(px(10.0))
        .child(
            div()
                .w(px(38.0))
                .flex_shrink_0()
                .text_size(px(11.0))
                .line_height(px(17.5))
                .text_color(t.fg_subtle)
                .child(format!("{line_number:>4}")),
        )
        .child(content_el)
        .into_any_element()
}

fn render_audit_surface(
    _ws: &EntryWorkspace,
    t: &ThemeTokens,
    record: &ManagedJournalRecord,
) -> AnyElement {
    let (sig_tone, sig_label) = signature_badge(record);
    let input_pretty =
        serde_json::to_string_pretty(&record.input).unwrap_or_else(|_| "{}".to_string());
    let outcome_pretty = record
        .outcome
        .as_ref()
        .and_then(|o| serde_json::to_string_pretty(o).ok())
        .unwrap_or_else(|| "尚未落盘最终结果".to_string());

    let mut sig_rows: Vec<AnyElement> = Vec::new();
    sig_rows.push(kv_row(
        t,
        "验签结果",
        record
            .signature_status
            .clone()
            .unwrap_or_else(|| sig_label.to_string()),
        true,
    ));
    if let Some(sig) = &record.signature {
        sig_rows.push(kv_row(t, "签名算法", sig.algorithm.clone(), true));
        sig_rows.push(kv_row(t, "公钥标识 (keyId)", sig.key_id.clone(), true));
    }

    div()
        .id("task-audit-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .p(px(16.0))
        .flex()
        .flex_col()
        .gap(px(14.0))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(section_title(t, "任务租约与验签"))
                .child(status_capsule(t, sig_tone, sig_label)),
        )
        .child(kv_row(t, "任务 ID", record.task_id.clone(), true))
        .child(kv_row(t, "能力标识", record.capability_id.clone(), true))
        .child(kv_row(
            t,
            "能力版本",
            record.capability_revision.to_string(),
            true,
        ))
        .child(kv_row(
            t,
            "工作区绑定",
            record
                .workspace_id
                .clone()
                .unwrap_or_else(|| "未绑定（隔离临时目录）".to_string()),
            true,
        ))
        .child(kv_row(
            t,
            "租约标识",
            format!("{} #{}", record.lease_id, record.lease_seq),
            true,
        ))
        .child(kv_row(t, "持久化阶段", record.state.clone(), true))
        .children(sig_rows)
        .child(divider(t))
        .child(section_title(t, "任务输入载荷"))
        .child(
            div()
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .font_family(mono_font_family())
                .text_size(px(11.5))
                .text_color(t.fg)
                .child(input_pretty),
        )
        .child(divider(t))
        .child(section_title(t, "持久化执行结果"))
        .child(
            div()
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .font_family(mono_font_family())
                .text_size(px(11.5))
                .text_color(t.fg)
                .child(outcome_pretty),
        )
        .into_any_element()
}

fn task_status_badge(
    record: &ManagedJournalRecord,
    is_live: bool,
    has_perm: bool,
) -> (CapsuleTone, &'static str) {
    if has_perm {
        return (CapsuleTone::Warn, "待本机审批");
    }
    if is_live {
        return (CapsuleTone::Active, "执行中");
    }
    if let Some(outcome) = &record.outcome {
        return match outcome.state {
            ManagedTaskOutcomeState::Succeeded => (CapsuleTone::Active, "已完成"),
            ManagedTaskOutcomeState::Failed => (CapsuleTone::Danger, "执行失败"),
            ManagedTaskOutcomeState::Cancelled => (CapsuleTone::Warn, "已终止"),
            ManagedTaskOutcomeState::Unknown => (CapsuleTone::Neutral, "状态未知"),
        };
    }
    match record.state.as_str() {
        "accepted" => (CapsuleTone::Accent, "已受理"),
        "launched" => (CapsuleTone::Warn, "曾启动"),
        _ => (CapsuleTone::Neutral, "处理中"),
    }
}

fn signature_badge(record: &ManagedJournalRecord) -> (CapsuleTone, &'static str) {
    if let Some(st) = record.signature_status.as_deref() {
        if st.starts_with("verified:") {
            return (CapsuleTone::Active, "已验签");
        }
        if st.starts_with("rejected:") {
            return (CapsuleTone::Danger, "拒签拦截");
        }
    }
    if record.signature.is_some() {
        (CapsuleTone::Accent, "附带签名")
    } else {
        (CapsuleTone::Neutral, "未签名")
    }
}

fn extract_outcome_summary(result: &serde_json::Value, stream: ManagedOutputStream) -> String {
    match stream {
        ManagedOutputStream::Stdout => {
            for key in ["stdoutPreview", "text", "message"] {
                if let Some(s) = result
                    .get(key)
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    return s.to_string();
                }
            }
            String::new()
        }
        ManagedOutputStream::Stderr => result
            .get("stderrPreview")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
    }
}

fn short_id(id: &str) -> String {
    if id.chars().count() <= 18 {
        id.to_string()
    } else {
        let prefix: String = id.chars().take(16).collect();
        format!("{prefix}…")
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_chars).collect();
        format!("{head}…")
    }
}
