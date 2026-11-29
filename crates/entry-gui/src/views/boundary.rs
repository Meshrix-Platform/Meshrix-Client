//! Tab 3 (`边界`): OS Sandbox Posture, read-only self-escalation locks,
//! shielded host credential paths, and logical workspace declarations.

use gpui::{div, prelude::*, px, AnyElement, Context, CursorStyle, FontWeight};
use meshrix_entry_core::sandbox::SandboxBackend;

use crate::app::{BoundarySelection, EntryWorkspace};
use crate::assets::icons;
use crate::theme::{
    action_button, chrome_icon_button, divider, field_label, kv_row, mono_font_family,
    section_title, status_capsule, ButtonVariant, CapsuleTone, ThemeTokens,
};
use crate::worker::WorkerCommand;

pub fn render_boundary_view(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let left = render_boundary_master(ws, t, cx);
    let right = render_boundary_detail(ws, t, cx);

    div()
        .flex()
        .flex_row()
        .size_full()
        .min_h_0()
        .min_w_0()
        .overflow_hidden()
        .child(left)
        .child(right)
        .into_any_element()
}

fn render_boundary_master(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let posture = ws.snapshot.sandbox_posture.clone();
    let workspaces = ws.snapshot.config.workspaces.clone();
    let sel = ws.boundary_selection.clone();

    let (sb_tone, sb_label) = if posture.available {
        (CapsuleTone::Active, backend_short_label(posture.backend))
    } else {
        (CapsuleTone::Danger, "不可用 · 闭锁拒执")
    };

    let posture_selected = matches!(sel, BoundarySelection::SandboxPosture);
    let hover_bg = t.hover_bg;

    let mut items: Vec<AnyElement> = Vec::new();
    items.push(
        div()
            .id("boundary-posture-card")
            .m(px(10.0))
            .p(px(10.0))
            .rounded(px(8.0))
            .bg(if posture_selected {
                t.selected_bg
            } else {
                t.surface_bg
            })
            .border_1()
            .border_color(if posture_selected {
                t.accent
            } else {
                t.hairline
            })
            .flex()
            .flex_col()
            .gap(px(6.0))
            .cursor(CursorStyle::PointingHand)
            .hover(move |s| if posture_selected { s } else { s.bg(hover_bg) })
            .on_click(cx.listener(|this, _, _, cx| {
                this.boundary_selection = BoundarySelection::SandboxPosture;
                cx.notify();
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
                            .child("系统沙盒与防自提权边界"),
                    )
                    .child(status_capsule(t, sb_tone, sb_label)),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .font_family(mono_font_family())
                    .text_color(t.fg_muted)
                    .child(
                        posture
                            .tool_path
                            .clone()
                            .unwrap_or_else(|| "内核进程隔离".to_string()),
                    ),
            )
            .into_any_element(),
    );

    items.push(divider(t).into_any_element());

    items.push(
        div()
            .px(px(12.0))
            .pt(px(10.0))
            .pb(px(6.0))
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .child(section_title(t, "已声明工作区"))
            .child(
                chrome_icon_button("new-workspace-icon", t, icons::PLUS, false, false).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.select_workspace_editor(None, cx);
                    }),
                ),
            )
            .into_any_element(),
    );

    if workspaces.is_empty() {
        items.push(
            div()
                .px(px(12.0))
                .py(px(8.0))
                .text_size(px(11.5))
                .text_color(t.fg_subtle)
                .child("未声明本地工作区；未绑定工作区的任务仅在隔离临时目录内运行")
                .into_any_element(),
        );
    } else {
        for (idx, w) in workspaces.iter().enumerate() {
            let wid = w.workspace_id.clone();
            let is_sel = matches!(&sel, BoundarySelection::Workspace(Some(s)) if s == &wid);
            let wid_click = wid.clone();
            items.push(
                div()
                    .id(("ws-card", idx))
                    .mx(px(10.0))
                    .mb(px(8.0))
                    .p(px(10.0))
                    .rounded(px(8.0))
                    .bg(if is_sel { t.selected_bg } else { t.surface_bg })
                    .border_1()
                    .border_color(if is_sel { t.accent } else { t.hairline })
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .cursor(CursorStyle::PointingHand)
                    .hover(move |s| if is_sel { s } else { s.bg(hover_bg) })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.select_workspace_editor(Some(&wid_click), cx);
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
                                    .child(w.label.clone()),
                            )
                            .child(status_capsule(t, CapsuleTone::Active, "已映射")),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .font_family(mono_font_family())
                            .text_color(t.fg_muted)
                            .overflow_hidden()
                            .child(format!("{} → {}", w.workspace_id, w.path)),
                    )
                    .into_any_element(),
            );
        }
    }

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
                .child(section_title(t, "执行边界"))
                .child(
                    action_button(
                        "add-ws-top-btn",
                        t,
                        "工作区",
                        Some(icons::PLUS),
                        ButtonVariant::Secondary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.select_workspace_editor(None, cx);
                    })),
                ),
        )
        .child(
            div()
                .id("boundary-master-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .pb(px(12.0))
                .flex()
                .flex_col()
                .children(items),
        )
        .into_any_element()
}

fn render_boundary_detail(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    match ws.boundary_selection.clone() {
        BoundarySelection::SandboxPosture => render_posture_detail(ws, t),
        BoundarySelection::Workspace(wid) => render_workspace_editor(ws, t, wid.as_deref(), cx),
    }
}

fn render_posture_detail(ws: &EntryWorkspace, t: &ThemeTokens) -> AnyElement {
    let posture = &ws.snapshot.sandbox_posture;

    let protected_chips: Vec<AnyElement> = posture
        .protected_workspace_relpaths
        .iter()
        .map(|p| status_capsule(t, CapsuleTone::Accent, p.clone()).into_any_element())
        .collect();

    let mut shielded_list = posture.shielded_host_relpaths.clone();
    shielded_list.push("managed/* (本机凭据与日志根)".to_string());
    let shielded_chips: Vec<AnyElement> = shielded_list
        .into_iter()
        .map(|p| status_capsule(t, CapsuleTone::Danger, p).into_any_element())
        .collect();

    div()
        .id("posture-detail-scroll")
        .flex_1()
        .min_w_0()
        .h_full()
        .min_h_0()
        .bg(t.app_bg)
        .overflow_y_scroll()
        .p(px(16.0))
        .flex()
        .flex_col()
        .gap(px(14.0))
        .child(section_title(t, "操作系统强制沙盒姿态"))
        .child(kv_row(
            t,
            "检测到的沙盒后端",
            backend_short_label(posture.backend),
            true,
        ))
        .child(kv_row(
            t,
            "执行器路径",
            posture
                .tool_path
                .clone()
                .unwrap_or_else(|| "无独立二进制".to_string()),
            true,
        ))
        .child(kv_row(
            t,
            "缺失时准入策略",
            if posture.available {
                "已就绪（全部 4 通道子进程均受限包裹）"
            } else {
                "闭锁拒执（Fail-Closed：拒绝启动任何云端任务）"
            },
            false,
        ))
        .child(divider(t))
        .child(section_title(t, "工作区内强制只读锁定的防自提权路径"))
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(6.0))
                .children(protected_chips),
        )
        .child(divider(t))
        .child(section_title(t, "对任务完全不可读写的主机敏感凭据目录"))
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(6.0))
                .children(shielded_chips),
        )
        .into_any_element()
}

fn render_workspace_editor(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    editing_id: Option<&str>,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let existing = editing_id.and_then(|id| {
        ws.snapshot
            .config
            .workspaces
            .iter()
            .find(|w| w.workspace_id == id)
            .cloned()
    });

    let mut actions: Vec<AnyElement> = Vec::new();
    actions.push(
        action_button(
            "save-workspace-btn",
            t,
            "保存工作区映射",
            Some(icons::CHECK),
            ButtonVariant::Primary,
            false,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            let workspace_id = this.inputs.ws_id.read(cx).text();
            let label = this.inputs.ws_label.read(cx).text();
            let path = this.inputs.ws_path.read(cx).text();
            this.send_cmd(WorkerCommand::SaveWorkspace {
                workspace_id: workspace_id.clone(),
                label,
                path,
            });
            if !workspace_id.trim().is_empty() {
                this.boundary_selection =
                    BoundarySelection::Workspace(Some(workspace_id.trim().to_string()));
                cx.notify();
            }
        }))
        .into_any_element(),
    );

    if let Some(ex) = existing {
        let wid_del = ex.workspace_id.clone();
        actions.push(
            action_button(
                "remove-workspace-btn",
                t,
                "移除工作区",
                Some(icons::TRASH),
                ButtonVariant::Danger,
                false,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.send_cmd(WorkerCommand::RemoveWorkspace {
                    workspace_id: wid_del.clone(),
                });
                this.boundary_selection = BoundarySelection::SandboxPosture;
                cx.notify();
            }))
            .into_any_element(),
        );
    }

    div()
        .id("workspace-editor-scroll")
        .flex_1()
        .min_w_0()
        .h_full()
        .min_h_0()
        .bg(t.app_bg)
        .overflow_y_scroll()
        .p(px(16.0))
        .flex()
        .flex_col()
        .gap(px(14.0))
        .child(section_title(
            t,
            "逻辑工作区与本机目录映射（本地路径永不上云）",
        ))
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(10.0))
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "公开工作区标识（workspaceId）"))
                        .child(ws.inputs.ws_id.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "展示名称"))
                        .child(ws.inputs.ws_label.clone()),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(t, "本机绝对目录路径（仅限此目录内可写）"))
                .child(ws.inputs.ws_path.clone()),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.0))
                .children(actions),
        )
        .into_any_element()
}

pub fn backend_short_label(backend: SandboxBackend) -> &'static str {
    match backend {
        SandboxBackend::MacosSeatbelt => "macOS Seatbelt",
        SandboxBackend::LinuxBubblewrap => "Linux Bubblewrap",
        SandboxBackend::WindowsJobRestricted => "Windows Job",
        SandboxBackend::Unavailable => "沙盒不可用",
    }
}
