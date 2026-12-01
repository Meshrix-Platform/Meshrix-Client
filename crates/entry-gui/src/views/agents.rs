//! Tab 2 (`代理`): Published capabilities, AwP profiles, 4-lane switcher
//! (`PTY/CLI`, `ACP`, `RPC`, `Serve`), OS custody secret writer, discovered
//! A4AA cards, custom 4-lane agent registration, and command capabilities.

use gpui::{div, prelude::*, px, AnyElement, Context, CursorStyle, FontWeight};
use meshrix_entry_core::managed::config::{ApprovalMode, ExecutionSecurityPolicy};
use meshrix_entry_core::sandbox::SandboxMode;

use crate::app::{AgentDetailTarget, CustomLaneChoice, EntryWorkspace};
use crate::assets::icons;
use crate::theme::{
    action_button, chrome_icon_button, divider, field_label, mono_font_family, section_title,
    segmented_option, status_capsule, toggle_switch, ButtonVariant, CapsuleTone, ThemeTokens,
};
use crate::worker::{
    lane_summary_label, CustomAgentInput, CustomLaneForm, ProfileFormInput, WorkerCommand,
};

pub fn render_agents_view(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let left_pane = render_agents_master(ws, t, cx);
    let right_pane = render_agents_detail(ws, t, cx);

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

fn render_agents_master(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let agent_caps = ws.snapshot.config.agent_profiles.clone();
    let cmd_caps = ws.snapshot.config.commands.clone();
    let profiles = ws.snapshot.profiles.clone();
    let cards = ws.snapshot.discovered_cards.clone();
    let target = ws.agent_detail_target.clone();

    let mut items: Vec<AnyElement> = Vec::new();

    // Group 1: Published Capabilities (Agent + Command)
    items.push(
        div()
            .px(px(12.0))
            .pt(px(12.0))
            .pb(px(6.0))
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .child(section_title(t, "已声明受管能力"))
            .child(status_capsule(
                t,
                CapsuleTone::Neutral,
                format!("{}", agent_caps.len() + cmd_caps.len()),
            ))
            .into_any_element(),
    );

    if agent_caps.is_empty() && cmd_caps.is_empty() {
        items.push(
            div()
                .px(px(12.0))
                .pb(px(10.0))
                .text_size(px(11.5))
                .text_color(t.fg_subtle)
                .child("尚未声明对外能力，可从已纳管配置中发布或新增命令能力")
                .into_any_element(),
        );
    }

    for (idx, cap) in agent_caps.iter().enumerate() {
        let cid = cap.capability_id.clone();
        let pid = cap.profile_id.clone();
        let enabled = cap.enabled;
        let selected = matches!(
            &target,
            AgentDetailTarget::Profile(sel_p) if sel_p == &pid
        );
        let policy = ws.snapshot.config.capability_policy(&cid);
        let sb_tag = match policy.sandbox_mode {
            SandboxMode::WorkspaceWrite => "读写沙盒",
            SandboxMode::ReadOnly => "只读沙盒",
        };
        let hover_bg = t.hover_bg;
        let row_bg = if selected {
            t.selected_bg
        } else {
            t.surface_bg
        };
        let pid_click = pid.clone();
        let cid_toggle = cid.clone();

        items.push(
            div()
                .id(("agent-cap-card", idx))
                .mx(px(10.0))
                .mb(px(8.0))
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(row_bg)
                .border_1()
                .border_color(if selected { t.accent } else { t.hairline })
                .flex()
                .flex_col()
                .gap(px(8.0))
                .cursor(CursorStyle::PointingHand)
                .hover(move |s| if selected { s } else { s.bg(hover_bg) })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.select_profile_editor(&pid_click, cx);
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
                                .child(cap.label.clone()),
                        )
                        .child(status_capsule(
                            t,
                            if enabled {
                                CapsuleTone::Active
                            } else {
                                CapsuleTone::Neutral
                            },
                            if enabled { "已开启" } else { "已关闭" },
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(11.0))
                                .font_family(mono_font_family())
                                .text_color(t.fg_muted)
                                .min_w_0()
                                .overflow_hidden()
                                .child(format!("{cid} · {sb_tag}")),
                        )
                        .child(toggle_switch(("toggle-acap", idx), t, enabled).on_click(
                            cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.send_cmd(WorkerCommand::SetAgentCapabilityEnabled {
                                    capability_id: cid_toggle.clone(),
                                    enabled: !enabled,
                                });
                            }),
                        )),
                )
                .into_any_element(),
        );
    }

    for (idx, cmd) in cmd_caps.iter().enumerate() {
        let cid = cmd.capability_id.clone();
        let enabled = cmd.enabled;
        let selected = matches!(
            &target,
            AgentDetailTarget::CommandCapability(Some(sel_c)) if sel_c == &cid
        );
        let hover_bg = t.hover_bg;
        let row_bg = if selected {
            t.selected_bg
        } else {
            t.surface_bg
        };
        let cid_click = cid.clone();
        let cid_toggle = cid.clone();

        items.push(
            div()
                .id(("cmd-cap-card", idx))
                .mx(px(10.0))
                .mb(px(8.0))
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(row_bg)
                .border_1()
                .border_color(if selected { t.accent } else { t.hairline })
                .flex()
                .flex_col()
                .gap(px(8.0))
                .cursor(CursorStyle::PointingHand)
                .hover(move |s| if selected { s } else { s.bg(hover_bg) })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.select_command_editor(Some(&cid_click), cx);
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
                                .child(cmd.label.clone()),
                        )
                        .child(status_capsule(
                            t,
                            if enabled {
                                CapsuleTone::Active
                            } else {
                                CapsuleTone::Neutral
                            },
                            if enabled { "已开启" } else { "已关闭" },
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(11.0))
                                .font_family(mono_font_family())
                                .text_color(t.fg_muted)
                                .min_w_0()
                                .overflow_hidden()
                                .child(format!("{cid} · 命令")),
                        )
                        .child(toggle_switch(("toggle-ccap", idx), t, enabled).on_click(
                            cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.send_cmd(WorkerCommand::SetCommandCapabilityEnabled {
                                    capability_id: cid_toggle.clone(),
                                    enabled: !enabled,
                                });
                            }),
                        )),
                )
                .into_any_element(),
        );
    }

    items.push(divider(t).into_any_element());

    // Group 2: Enrolled AwP Profiles
    items.push(
        div()
            .px(px(12.0))
            .pt(px(10.0))
            .pb(px(6.0))
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .child(section_title(t, "已纳管代理配置"))
            .child(status_capsule(
                t,
                CapsuleTone::Neutral,
                format!("{}", profiles.len()),
            ))
            .into_any_element(),
    );

    if profiles.is_empty() {
        items.push(
            div()
                .px(px(12.0))
                .pb(px(10.0))
                .text_size(px(11.5))
                .text_color(t.fg_subtle)
                .child("从下方本机发现列表点击「纳管」或新建自定义代理")
                .into_any_element(),
        );
    }

    for (idx, pv) in profiles.iter().enumerate() {
        let pid = pv.profile.id.clone();
        let enabled = pv.enabled;
        let selected = matches!(&target, AgentDetailTarget::Profile(sel) if sel == &pid);
        let row_bg = if selected {
            t.selected_bg
        } else {
            t.surface_bg
        };
        let hover_bg = t.hover_bg;
        let pid_click = pid.clone();
        let pid_toggle = pid.clone();
        let lane_txt = pv.transport.clone().unwrap_or_else(|| "未检测".to_string());
        let model_txt = pv
            .profile
            .model
            .clone()
            .unwrap_or_else(|| "默认模型".to_string());

        items.push(
            div()
                .id(("profile-card", idx))
                .mx(px(10.0))
                .mb(px(8.0))
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(row_bg)
                .border_1()
                .border_color(if selected { t.accent } else { t.hairline })
                .flex()
                .flex_col()
                .gap(px(8.0))
                .cursor(CursorStyle::PointingHand)
                .hover(move |s| if selected { s } else { s.bg(hover_bg) })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.select_profile_editor(&pid_click, cx);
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
                                .child(if pv.profile.name.is_empty() {
                                    pid.clone()
                                } else {
                                    pv.profile.name.clone()
                                }),
                        )
                        .child(status_capsule(
                            t,
                            if enabled {
                                CapsuleTone::Active
                            } else {
                                CapsuleTone::Neutral
                            },
                            if enabled { "已开启" } else { "已关闭" },
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(11.0))
                                .font_family(mono_font_family())
                                .text_color(t.fg_muted)
                                .min_w_0()
                                .overflow_hidden()
                                .child(format!("{lane_txt} · {model_txt}")),
                        )
                        .child(toggle_switch(("toggle-prof", idx), t, enabled).on_click(
                            cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.send_cmd(WorkerCommand::SetProfileEnabled {
                                    profile_id: pid_toggle.clone(),
                                    enabled: !enabled,
                                });
                            }),
                        )),
                )
                .into_any_element(),
        );
    }

    items.push(divider(t).into_any_element());

    // Group 3: Discovered Local A4AA Cards
    items.push(
        div()
            .px(px(12.0))
            .pt(px(10.0))
            .pb(px(6.0))
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .child(section_title(t, "本机代理发现"))
            .child(
                chrome_icon_button("scan-local-agents", t, icons::REFRESH, false, false).on_click(
                    cx.listener(|this, _, _, _cx| {
                        this.send_cmd(WorkerCommand::DiscoverAgents);
                    }),
                ),
            )
            .into_any_element(),
    );

    for (idx, card) in cards.iter().enumerate() {
        let cid = card.id.clone();
        let pid = card.profile_id.clone();
        let (tone, badge_txt) = if card.enrolled {
            (CapsuleTone::Active, "已纳管")
        } else if card.callable {
            (CapsuleTone::Accent, "可纳管")
        } else {
            (CapsuleTone::Neutral, "未安装")
        };
        let evidence = match (&card.transport, &card.detected) {
            (Some(tr), Some(det)) => format!("{} · {det}", tr.to_uppercase()),
            (None, Some(det)) => det.clone(),
            _ => cid.clone(),
        };

        let bottom_right: AnyElement = if card.enrolled {
            let pid_open = pid.clone();
            action_button(
                ("open-card-prof", idx),
                t,
                "配置",
                None,
                ButtonVariant::Secondary,
                false,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select_profile_editor(&pid_open, cx);
            }))
            .into_any_element()
        } else if card.callable {
            let cid_enroll = cid.clone();
            action_button(
                ("enroll-card-btn", idx),
                t,
                "纳管",
                Some(icons::PLUS),
                ButtonVariant::Primary,
                false,
            )
            .on_click(cx.listener(move |this, _, _, _cx| {
                this.send_cmd(WorkerCommand::EnrollCard {
                    card_id: cid_enroll.clone(),
                });
            }))
            .into_any_element()
        } else {
            div().into_any_element()
        };

        items.push(
            div()
                .mx(px(10.0))
                .mb(px(8.0))
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(t.surface_bg)
                .border_1()
                .border_color(t.hairline)
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(t.fg)
                                .child(card.display_name.clone()),
                        )
                        .child(status_capsule(t, tone, badge_txt)),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(11.0))
                                .font_family(mono_font_family())
                                .text_color(t.fg_muted)
                                .child(evidence),
                        )
                        .child(bottom_right),
                )
                .into_any_element(),
        );
    }

    div()
        .w(px(256.0))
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
                .gap(px(6.0))
                .child(section_title(t, "代理与能力"))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            action_button(
                                "new-custom-agent-btn",
                                t,
                                "代理",
                                Some(icons::PLUS),
                                ButtonVariant::Secondary,
                                false,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.select_custom_agent_editor(None, cx);
                            })),
                        )
                        .child(
                            action_button(
                                "new-cmd-cap-btn",
                                t,
                                "命令",
                                Some(icons::PLUS),
                                ButtonVariant::Secondary,
                                false,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.select_command_editor(None, cx);
                            })),
                        ),
                ),
        )
        .child(
            div()
                .id("agents-master-scroll")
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

fn render_agents_detail(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let target = ws.agent_detail_target.clone();
    match target {
        AgentDetailTarget::Profile(pid) => render_profile_detail(ws, t, &pid, cx),
        AgentDetailTarget::CustomAgent(agent_id) => {
            render_custom_agent_detail(ws, t, agent_id.as_deref(), cx)
        }
        AgentDetailTarget::CommandCapability(cap_id) => {
            render_command_detail(ws, t, cap_id.as_deref(), cx)
        }
    }
}

fn render_profile_detail(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    profile_id: &str,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let pv_opt = ws
        .snapshot
        .profiles
        .iter()
        .find(|p| p.profile.id == profile_id)
        .cloned();

    let Some(pv) = pv_opt else {
        return div()
            .flex_1()
            .min_w_0()
            .h_full()
            .bg(t.app_bg)
            .flex()
            .items_center()
            .justify_center()
            .text_size(px(12.5))
            .text_color(t.fg_subtle)
            .child("从左侧选择已纳管代理配置，或新建自定义代理 / 命令能力")
            .into_any_element();
    };

    let agent_id = pv.profile.agent.clone();
    let is_custom_agent = ws
        .snapshot
        .agents
        .iter()
        .find(|a| a.id == agent_id)
        .is_some_and(|a| !a.is_card);

    // Section 1: Four-Lane Switcher
    let mut lane_buttons: Vec<AnyElement> = Vec::new();
    for lane in &pv.lanes {
        let idx = lane.index;
        let aid = agent_id.clone();
        let lbl = format!(
            "{}{}",
            lane_summary_label(lane),
            if lane.is_primary { " · 主用" } else { "" }
        );
        lane_buttons.push(
            segmented_option(("lane-opt", idx), t, lbl, lane.is_primary)
                .on_click(cx.listener(move |this, _, _, _cx| {
                    this.send_cmd(WorkerCommand::SelectAgentLane {
                        agent_id: aid.clone(),
                        lane_index: idx,
                    });
                }))
                .into_any_element(),
        );
    }

    let cmd_base = pv
        .lanes
        .iter()
        .find(|l| l.is_primary)
        .map(|l| {
            if l.args.is_empty() {
                l.program.clone()
            } else {
                format!("{} {}", l.program, l.args.join(" "))
            }
        })
        .unwrap_or_default();
    let primary_cmd_info = match pv.detected.as_deref().filter(|s| !s.is_empty()) {
        Some(det) if !cmd_base.is_empty() => format!("{cmd_base}  ·  {det}"),
        Some(det) => det.to_string(),
        None => cmd_base,
    };

    let mut agent_header_actions: Vec<AnyElement> = Vec::new();
    if is_custom_agent {
        let aid_edit = agent_id.clone();
        agent_header_actions.push(
            action_button(
                "edit-backing-custom-agent",
                t,
                "编辑底层定义",
                None,
                ButtonVariant::Secondary,
                false,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.select_custom_agent_editor(Some(&aid_edit), cx);
            }))
            .into_any_element(),
        );
    }
    let aid_remove = agent_id.clone();
    agent_header_actions.push(
        action_button(
            "remove-agent-btn",
            t,
            "解除纳管",
            Some(icons::TRASH),
            ButtonVariant::Danger,
            false,
        )
        .on_click(cx.listener(move |this, _, _, _cx| {
            this.send_cmd(WorkerCommand::RemoveAgent {
                agent_id: aid_remove.clone(),
            });
        }))
        .into_any_element(),
    );

    // Section 2: AwP Profile form
    let pid_save = pv.profile.id.clone();
    let aid_save = pv.profile.agent.clone();
    let pid_remove = pv.profile.id.clone();
    let sibling_profile_count = ws
        .snapshot
        .profiles
        .iter()
        .filter(|p| p.profile.agent == pv.profile.agent)
        .count();

    // Section 3: Publish as Managed Capability
    let sb_mode = ws.cap_sandbox_mode;
    let app_mode = ws.cap_approval_mode;
    let req_sig = ws.cap_require_signature;
    let prompt_env = ws.cap_prompt_envelope;
    let existing_cap = ws
        .snapshot
        .config
        .agent_profiles
        .iter()
        .find(|c| c.profile_id == pv.profile.id)
        .cloned();
    let pid_pub = pv.profile.id.clone();
    let existing_cap_for_save = existing_cap.clone();

    let mut cap_actions: Vec<AnyElement> = Vec::new();
    cap_actions.push(
        action_button(
            "save-agent-cap-btn",
            t,
            if existing_cap.is_some() {
                "更新能力发布"
            } else {
                "发布为受管能力"
            },
            Some(icons::CHECK),
            ButtonVariant::Primary,
            false,
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            let cap_id = this.inputs.cap_id.read(cx).text();
            let cap_label = this.inputs.cap_label.read(cx).text();
            let enabled = existing_cap_for_save.as_ref().is_none_or(|c| c.enabled);
            this.send_cmd(WorkerCommand::SaveAgentCapability {
                capability_id: cap_id,
                profile_id: pid_pub.clone(),
                label: cap_label,
                enabled,
                policy: ExecutionSecurityPolicy {
                    sandbox_mode: this.cap_sandbox_mode,
                    approval_mode: this.cap_approval_mode,
                    require_signature: this.cap_require_signature,
                    prompt_envelope: this.cap_prompt_envelope,
                },
            });
        }))
        .into_any_element(),
    );
    if let Some(ex) = &existing_cap {
        let cid_del = ex.capability_id.clone();
        cap_actions.push(
            action_button(
                "del-agent-cap-btn",
                t,
                "撤销发布",
                Some(icons::TRASH),
                ButtonVariant::Danger,
                false,
            )
            .on_click(cx.listener(move |this, _, _, _cx| {
                this.send_cmd(WorkerCommand::RemoveAgentCapability {
                    capability_id: cid_del.clone(),
                });
            }))
            .into_any_element(),
        );
    }

    div()
        .id("profile-detail-scroll")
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
        // 1. Execution Lane Switcher
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(section_title(t, "执行通道（PTY / ACP / RPC / Serve）"))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.0))
                        .children(agent_header_actions),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(6.0))
                .children(lane_buttons),
        )
        .child(
            div()
                .text_size(px(11.5))
                .font_family(mono_font_family())
                .text_color(t.fg_muted)
                .child(primary_cmd_info),
        )
        .child(divider(t))
        // 2. AwP Profile Editor
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(section_title(t, "行为配置（AwP Profile）"))
                .child(status_capsule(
                    t,
                    CapsuleTone::Accent,
                    format!("ID: {}", pv.profile.id),
                )),
        )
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
                        .child(field_label(t, "显示名称"))
                        .child(ws.inputs.prof_name.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "备注说明"))
                        .child(ws.inputs.prof_desc.clone()),
                ),
        )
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
                        .child(field_label(t, "模型标识（Model）"))
                        .child(ws.inputs.prof_model.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "推理强度（Effort）"))
                        .child(ws.inputs.prof_effort.clone()),
                ),
        )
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
                        .child(field_label(t, "执行模式（Mode）"))
                        .child(ws.inputs.prof_mode.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "代理内权限预设（Permission）"))
                        .child(ws.inputs.prof_perm.clone()),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(t, "固定附加指令（Instructions）"))
                .child(ws.inputs.prof_instructions.clone()),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.0))
                .child(
                    action_button(
                        "save-profile-btn",
                        t,
                        "保存 Profile",
                        Some(icons::CHECK),
                        ButtonVariant::Primary,
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let input = ProfileFormInput {
                            profile_id: pid_save.clone(),
                            agent_id: aid_save.clone(),
                            name: this.inputs.prof_name.read(cx).text(),
                            description: Some(this.inputs.prof_desc.read(cx).text()),
                            model: Some(this.inputs.prof_model.read(cx).text()),
                            effort: Some(this.inputs.prof_effort.read(cx).text()),
                            mode: Some(this.inputs.prof_mode.read(cx).text()),
                            permission: Some(this.inputs.prof_perm.read(cx).text()),
                            instructions: Some(this.inputs.prof_instructions.read(cx).text()),
                        };
                        this.send_cmd(WorkerCommand::UpsertProfile { input });
                    })),
                )
                .when(sibling_profile_count > 1 && existing_cap.is_none(), |row| {
                    row.child(
                        action_button(
                            "delete-profile-btn",
                            t,
                            "删除 Profile",
                            Some(icons::TRASH),
                            ButtonVariant::Danger,
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, _cx| {
                            this.send_cmd(WorkerCommand::RemoveProfile {
                                profile_id: pid_remove.clone(),
                            });
                        })),
                    )
                }),
        )
        .child(divider(t))
        // 3. Publish as Managed Capability + Controlled Security Policy
        .child(section_title(t, "组织目录发布与受控防注入策略"))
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
                        .child(field_label(t, "能力标识（capabilityId）"))
                        .child(ws.inputs.cap_id.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "目录展示名"))
                        .child(ws.inputs.cap_label.clone()),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(16.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(5.0))
                        .child(field_label(t, "OS 沙盒模式"))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap(px(6.0))
                                .child(
                                    segmented_option(
                                        "sb-ws-write",
                                        t,
                                        "工作区读写（锁自提权目录）",
                                        sb_mode == SandboxMode::WorkspaceWrite,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.cap_sandbox_mode = SandboxMode::WorkspaceWrite;
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    segmented_option(
                                        "sb-readonly",
                                        t,
                                        "严格只读",
                                        sb_mode == SandboxMode::ReadOnly,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.cap_sandbox_mode = SandboxMode::ReadOnly;
                                            cx.notify();
                                        },
                                    )),
                                ),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(5.0))
                        .child(field_label(t, "本机主权审批"))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .gap(px(6.0))
                                .child(
                                    segmented_option(
                                        "app-guarded",
                                        t,
                                        "高危/越界本机审批",
                                        app_mode == ApprovalMode::SandboxGuarded,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.cap_approval_mode = ApprovalMode::SandboxGuarded;
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    segmented_option(
                                        "app-auto",
                                        t,
                                        "沙箱内自动放行",
                                        app_mode == ApprovalMode::SandboxAuto,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.cap_approval_mode = ApprovalMode::SandboxAuto;
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    segmented_option(
                                        "app-strict",
                                        t,
                                        "全部本机审批",
                                        app_mode == ApprovalMode::StrictLocal,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.cap_approval_mode = ApprovalMode::StrictLocal;
                                            cx.notify();
                                        },
                                    )),
                                )
                                .child(
                                    segmented_option(
                                        "app-ro",
                                        t,
                                        "自动拒批变更",
                                        app_mode == ApprovalMode::ReadOnly,
                                    )
                                    .on_click(cx.listener(
                                        |this, _, _, cx| {
                                            this.cap_approval_mode = ApprovalMode::ReadOnly;
                                            cx.notify();
                                        },
                                    )),
                                ),
                        ),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(16.0))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .child(field_label(t, "强制任务 Ed25519 签名"))
                        .child(
                            toggle_switch("toggle-cap-sig", t, req_sig).on_click(cx.listener(
                                |this, _, _, cx| {
                                    this.cap_require_signature = !this.cap_require_signature;
                                    cx.notify();
                                },
                            )),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .child(field_label(t, "随机边界防注入信封"))
                        .child(toggle_switch("toggle-cap-env", t, prompt_env).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.cap_prompt_envelope = !this.cap_prompt_envelope;
                                cx.notify();
                            }),
                        )),
                ),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.0))
                .children(cap_actions),
        )
        .child(divider(t))
        // 4. Custody Secret Writer
        .child(section_title(t, "系统凭据托管写入"))
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_end()
                .gap(px(10.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "凭据引用名（Custody Ref）"))
                        .child(ws.inputs.secret_ref.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "密钥明文（仅写入系统托管）"))
                        .child(ws.inputs.secret_val.clone()),
                )
                .child(
                    action_button(
                        "store-custody-secret-btn",
                        t,
                        "写入凭据库",
                        Some(icons::KEY),
                        ButtonVariant::Secondary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let reference = this.inputs.secret_ref.read(cx).text();
                        let value = this.inputs.secret_val.read(cx).text();
                        this.inputs
                            .secret_val
                            .update(cx, |inp, cx| inp.set_text("", cx));
                        this.send_cmd(WorkerCommand::StoreSecret { reference, value });
                    })),
                ),
        )
        .into_any_element()
}

fn render_custom_agent_detail(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    editing_id: Option<&str>,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let is_update = editing_id.is_some();
    let lane_choice = ws.custom_lane_choice;

    let lane_specific_row: AnyElement = match lane_choice {
        CustomLaneChoice::PtyCli | CustomLaneChoice::StdioCli => div()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(field_label(t, "回合参数模板（空格分隔，含 {prompt}）"))
            .child(ws.inputs.custom_extra.clone())
            .into_any_element(),
        CustomLaneChoice::Rpc => div()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(field_label(t, "JSON-RPC Prompt 方法名"))
            .child(ws.inputs.custom_extra.clone())
            .into_any_element(),
        CustomLaneChoice::Acp | CustomLaneChoice::Serve => div().into_any_element(),
    };

    div()
        .id("custom-agent-scroll")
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
            if is_update {
                "编辑自定义四通道代理"
            } else {
                "注册自定义四通道代理"
            },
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
                        .child(field_label(t, "代理标识（agentId）"))
                        .child(ws.inputs.custom_id.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "显示名称"))
                        .child(ws.inputs.custom_name.clone()),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(5.0))
                .child(field_label(t, "接入通道（Lane）"))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap(px(6.0))
                        .child(
                            segmented_option(
                                "cl-pty",
                                t,
                                "PTY / CLI",
                                lane_choice == CustomLaneChoice::PtyCli,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.custom_lane_choice = CustomLaneChoice::PtyCli;
                                cx.notify();
                            })),
                        )
                        .child(
                            segmented_option(
                                "cl-stdio",
                                t,
                                "Stdio CLI",
                                lane_choice == CustomLaneChoice::StdioCli,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.custom_lane_choice = CustomLaneChoice::StdioCli;
                                cx.notify();
                            })),
                        )
                        .child(
                            segmented_option(
                                "cl-acp",
                                t,
                                "ACP",
                                lane_choice == CustomLaneChoice::Acp,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.custom_lane_choice = CustomLaneChoice::Acp;
                                cx.notify();
                            })),
                        )
                        .child(
                            segmented_option(
                                "cl-rpc",
                                t,
                                "JSON-RPC",
                                lane_choice == CustomLaneChoice::Rpc,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.custom_lane_choice = CustomLaneChoice::Rpc;
                                cx.notify();
                            })),
                        )
                        .child(
                            segmented_option(
                                "cl-serve",
                                t,
                                "HTTP Serve",
                                lane_choice == CustomLaneChoice::Serve,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.custom_lane_choice = CustomLaneChoice::Serve;
                                cx.notify();
                            })),
                        ),
                ),
        )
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
                        .child(field_label(t, "可执行程序路径"))
                        .child(ws.inputs.custom_program.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "启动固定参数（空格分隔）"))
                        .child(ws.inputs.custom_spawn_args.clone()),
                ),
        )
        .child(lane_specific_row)
        .child(
            div().flex().flex_row().items_center().gap(px(8.0)).child(
                action_button(
                    "save-custom-agent-btn",
                    t,
                    "保存代理",
                    Some(icons::CHECK),
                    ButtonVariant::Primary,
                    false,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    let id = this.inputs.custom_id.read(cx).text();
                    let display_name = this.inputs.custom_name.read(cx).text();
                    let program = this.inputs.custom_program.read(cx).text();
                    let spawn_args =
                        split_shell_words(&this.inputs.custom_spawn_args.read(cx).text());
                    let extra = this.inputs.custom_extra.read(cx).text();
                    let lane = match this.custom_lane_choice {
                        CustomLaneChoice::PtyCli => CustomLaneForm::Cli {
                            pty: true,
                            prompt_args: split_shell_words(&extra),
                        },
                        CustomLaneChoice::StdioCli => CustomLaneForm::Cli {
                            pty: false,
                            prompt_args: split_shell_words(&extra),
                        },
                        CustomLaneChoice::Acp => CustomLaneForm::Acp { prefer_load: true },
                        CustomLaneChoice::Rpc => CustomLaneForm::Rpc {
                            prompt_method: extra,
                        },
                        CustomLaneChoice::Serve => CustomLaneForm::Serve,
                    };
                    this.send_cmd(WorkerCommand::SaveCustomAgent {
                        input: CustomAgentInput {
                            id: id.clone(),
                            display_name,
                            program,
                            spawn_args,
                            lane,
                            is_update,
                        },
                    });
                    if !id.trim().is_empty() {
                        this.agent_detail_target =
                            AgentDetailTarget::Profile(id.trim().to_string());
                        cx.notify();
                    }
                })),
            ),
        )
        .into_any_element()
}

fn render_command_detail(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    editing_cap: Option<&str>,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let sb_mode = ws.cmd_sandbox_mode;
    let req_sig = ws.cmd_require_signature;
    let existing = editing_cap.and_then(|cid| {
        ws.snapshot
            .config
            .commands
            .iter()
            .find(|c| c.capability_id == cid)
            .cloned()
    });

    let mut actions: Vec<AnyElement> = Vec::new();
    let keep_enabled = existing.as_ref().is_none_or(|c| c.enabled);
    actions.push(
        action_button(
            "save-cmd-cap-btn",
            t,
            "保存命令能力",
            Some(icons::CHECK),
            ButtonVariant::Primary,
            false,
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            let capability_id = this.inputs.cmd_id.read(cx).text();
            let label = this.inputs.cmd_label.read(cx).text();
            let executable = this.inputs.cmd_exe.read(cx).text();
            let argv = split_shell_words(&this.inputs.cmd_argv.read(cx).text());
            let working_dir = Some(this.inputs.cmd_cwd.read(cx).text());
            this.send_cmd(WorkerCommand::SaveCommandCapability {
                capability_id: capability_id.clone(),
                label,
                executable,
                argv,
                working_dir,
                enabled: keep_enabled,
                policy: ExecutionSecurityPolicy {
                    sandbox_mode: this.cmd_sandbox_mode,
                    approval_mode: ApprovalMode::SandboxGuarded,
                    require_signature: this.cmd_require_signature,
                    prompt_envelope: false,
                },
            });
            if !capability_id.trim().is_empty() {
                this.agent_detail_target =
                    AgentDetailTarget::CommandCapability(Some(capability_id.trim().to_string()));
                cx.notify();
            }
        }))
        .into_any_element(),
    );

    if let Some(ex) = existing {
        let cid_del = ex.capability_id.clone();
        actions.push(
            action_button(
                "remove-cmd-cap-btn",
                t,
                "删除命令能力",
                Some(icons::TRASH),
                ButtonVariant::Danger,
                false,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.send_cmd(WorkerCommand::RemoveCommandCapability {
                    capability_id: cid_del.clone(),
                });
                this.select_command_editor(None, cx);
            }))
            .into_any_element(),
        );
    }

    div()
        .id("cmd-detail-scroll")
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
        .child(section_title(t, "受管固定命令能力（零参数拼接沙盒执行）"))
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
                        .child(field_label(t, "能力标识（capabilityId）"))
                        .child(ws.inputs.cmd_id.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "展示名称"))
                        .child(ws.inputs.cmd_label.clone()),
                ),
        )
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
                        .child(field_label(t, "固定可执行文件"))
                        .child(ws.inputs.cmd_exe.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "固定参数（空格分隔，禁止拼入远程输入）"))
                        .child(ws.inputs.cmd_argv.clone()),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(t, "默认本地工作目录（可选，绝对路径）"))
                .child(ws.inputs.cmd_cwd.clone()),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(18.0))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(6.0))
                        .child(
                            segmented_option(
                                "cmd-sb-rw",
                                t,
                                "工作区读写沙盒",
                                sb_mode == SandboxMode::WorkspaceWrite,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cmd_sandbox_mode = SandboxMode::WorkspaceWrite;
                                cx.notify();
                            })),
                        )
                        .child(
                            segmented_option(
                                "cmd-sb-ro",
                                t,
                                "严格只读沙盒",
                                sb_mode == SandboxMode::ReadOnly,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cmd_sandbox_mode = SandboxMode::ReadOnly;
                                cx.notify();
                            })),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .child(field_label(t, "强制任务签名"))
                        .child(
                            toggle_switch("toggle-cmd-sig", t, req_sig).on_click(cx.listener(
                                |this, _, _, cx| {
                                    this.cmd_require_signature = !this.cmd_require_signature;
                                    cx.notify();
                                },
                            )),
                        ),
                ),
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

fn split_shell_words(raw: &str) -> Vec<String> {
    raw.split_whitespace().map(str::to_string).collect()
}
