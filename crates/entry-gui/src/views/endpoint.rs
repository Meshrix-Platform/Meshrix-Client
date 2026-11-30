//! Tab 4 (`接入`): Cloud endpoint origin, device enrollment, organization
//! signature policy sync, and pinned Ed25519 verifying keys.

use gpui::{div, prelude::*, px, AnyElement, Context, CursorStyle, FontWeight};
use meshrix_entry_core::managed::signature::TrustedSigningKey;

use crate::app::{EndpointSelection, EntryWorkspace};
use crate::assets::icons;
use crate::theme::{
    action_button, chrome_icon_button, divider, field_label, kv_row, mono_font_family,
    section_title, status_capsule, toggle_switch, ButtonVariant, CapsuleTone, ThemeTokens,
};
use crate::worker::WorkerCommand;

pub fn render_endpoint_view(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let left = render_endpoint_master(ws, t, cx);
    let right = render_endpoint_detail(ws, t, cx);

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

fn render_endpoint_master(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let status = ws.snapshot.status.clone();
    let require_sig = ws.snapshot.config.security.require_signature;
    let keys = ws.snapshot.config.security.trusted_keys.clone();
    let sel = ws.endpoint_selection.clone();
    let hover_bg = t.hover_bg;

    let (enroll_tone, enroll_label) = match status.state.as_str() {
        "enrolled" => (CapsuleTone::Active, "已注册"),
        "configured" => (CapsuleTone::Warn, "待注册"),
        _ => (CapsuleTone::Neutral, "未配置"),
    };

    let origin_sel = matches!(sel, EndpointSelection::OriginAndEnroll);
    let policy_sel = matches!(sel, EndpointSelection::SignatureAndKeys(None));

    let mut items: Vec<AnyElement> = Vec::new();

    // Card 1: Cloud Endpoint Registration
    items.push(
        div()
            .id("ep-origin-card")
            .m(px(10.0))
            .p(px(10.0))
            .rounded(px(8.0))
            .bg(if origin_sel {
                t.selected_bg
            } else {
                t.surface_bg
            })
            .border_1()
            .border_color(if origin_sel { t.accent } else { t.hairline })
            .flex()
            .flex_col()
            .gap(px(6.0))
            .cursor(CursorStyle::PointingHand)
            .hover(move |s| if origin_sel { s } else { s.bg(hover_bg) })
            .on_click(cx.listener(|this, _, _, cx| {
                this.endpoint_selection = EndpointSelection::OriginAndEnroll;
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
                            .child("云端端点注册"),
                    )
                    .child(status_capsule(t, enroll_tone, enroll_label)),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .font_family(mono_font_family())
                    .text_color(t.fg_muted)
                    .overflow_hidden()
                    .child(if status.server_origin.is_empty() {
                        "尚未配置服务端地址".to_string()
                    } else {
                        status.server_origin.clone()
                    }),
            )
            .into_any_element(),
    );

    // Card 2: Global Signature Policy (top-right status capsule + bottom-right label-free toggle)
    items.push(
        div()
            .id("ep-sig-policy-card")
            .mx(px(10.0))
            .mb(px(10.0))
            .p(px(10.0))
            .rounded(px(8.0))
            .bg(if policy_sel {
                t.selected_bg
            } else {
                t.surface_bg
            })
            .border_1()
            .border_color(if policy_sel { t.accent } else { t.hairline })
            .flex()
            .flex_col()
            .gap(px(8.0))
            .cursor(CursorStyle::PointingHand)
            .hover(move |s| if policy_sel { s } else { s.bg(hover_bg) })
            .on_click(cx.listener(|this, _, _, cx| {
                this.select_trusted_key_editor(None, cx);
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
                            .child("全机强制任务验签"),
                    )
                    .child(status_capsule(
                        t,
                        if require_sig {
                            CapsuleTone::Active
                        } else {
                            CapsuleTone::Neutral
                        },
                        if require_sig {
                            "已开启"
                        } else {
                            "按策略"
                        },
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(div().text_size(px(11.0)).text_color(t.fg_muted).child(
                        if ws.snapshot.signature_policy.is_some() {
                            "已缓存组织签名策略"
                        } else {
                            "未缓存组织签名策略"
                        },
                    ))
                    .child(
                        toggle_switch("toggle-global-req-sig", t, require_sig).on_click(
                            cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.send_cmd(WorkerCommand::SetGlobalRequireSignature {
                                    required: !require_sig,
                                });
                            }),
                        ),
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
            .child(section_title(t, "本机固定 Ed25519 公钥"))
            .child(
                chrome_icon_button("add-trusted-key-icon", t, icons::PLUS, false, false).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.select_trusted_key_editor(None, cx);
                    }),
                ),
            )
            .into_any_element(),
    );

    if keys.is_empty() {
        items.push(
            div()
                .px(px(12.0))
                .py(px(8.0))
                .text_size(px(11.5))
                .text_color(t.fg_subtle)
                .child("未固定额外本机公钥")
                .into_any_element(),
        );
    } else {
        for (idx, k) in keys.iter().enumerate() {
            let kid = k.key_id.clone();
            let is_sel = matches!(
                &sel,
                EndpointSelection::SignatureAndKeys(Some(s)) if s == &kid
            );
            let kid_click = kid.clone();
            items.push(
                div()
                    .id(("trusted-key-card", idx))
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
                        this.select_trusted_key_editor(Some(&kid_click), cx);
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
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .font_family(mono_font_family())
                                    .text_color(t.fg)
                                    .child(k.key_id.clone()),
                            )
                            .child(status_capsule(t, CapsuleTone::Active, "已固定")),
                    )
                    .child(
                        div().text_size(px(11.0)).text_color(t.fg_muted).child(
                            k.label
                                .clone()
                                .unwrap_or_else(|| "Ed25519 验证公钥".to_string()),
                        ),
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
                .child(section_title(t, "组织接入与验签"))
                .child(status_capsule(t, enroll_tone, enroll_label)),
        )
        .child(
            div()
                .id("endpoint-master-scroll")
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

fn render_endpoint_detail(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    match ws.endpoint_selection.clone() {
        EndpointSelection::OriginAndEnroll => render_origin_enroll_detail(ws, t, cx),
        EndpointSelection::SignatureAndKeys(kid) => {
            render_signature_keys_detail(ws, t, kid.as_deref(), cx)
        }
    }
}

fn render_origin_enroll_detail(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let status = &ws.snapshot.status;
    let origin_locked = !status.server_origin.is_empty();
    let allow_loopback = ws.allow_loopback_http;

    div()
        .id("endpoint-origin-scroll")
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
        .child(section_title(t, "服务端连接配置"))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(
                    t,
                    if origin_locked {
                        "Meshrix 服务端 Origin（绑定后固定，防重绑定劫持）"
                    } else {
                        "Meshrix 服务端 Origin（例如 https://meshrix.example.org）"
                    },
                ))
                .child(ws.inputs.origin_url.clone()),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_end()
                .gap(px(12.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "自签名 / 私有 CA 证书路径（可选 PEM 文件）"))
                        .child(ws.inputs.private_ca_path.clone()),
                )
                .child(
                    div()
                        .h(px(30.0))
                        .flex_shrink_0()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .child(field_label(t, "允许本机回环 HTTP"))
                        .child(
                            toggle_switch("toggle-loopback-http", t, allow_loopback).on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.allow_loopback_http = !this.allow_loopback_http;
                                    cx.notify();
                                }),
                            ),
                        ),
                ),
        )
        .child(
            div().flex().flex_row().items_center().gap(px(8.0)).child(
                action_button(
                    "save-origin-btn",
                    t,
                    "保存服务端配置",
                    Some(icons::CHECK),
                    ButtonVariant::Primary,
                    false,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    let origin = this.inputs.origin_url.read(cx).text();
                    let ca = this.inputs.private_ca_path.read(cx).text();
                    this.send_cmd(WorkerCommand::InitOrigin {
                        origin,
                        allow_loopback: this.allow_loopback_http,
                        private_ca_pem_path: (!ca.trim().is_empty()).then_some(ca),
                    });
                })),
            ),
        )
        .child(divider(t))
        .child(section_title(t, "登录并登记组织设备"))
        .child(field_label(t, "组织 ID"))
        .child(ws.inputs.login_org.clone())
        .child(field_label(t, "设备名称"))
        .child(ws.inputs.login_label.clone())
        .child(field_label(t, "允许的操作 ID"))
        .child(ws.inputs.login_cap.clone())
        .child(
            action_button(
                "desktop-web-login",
                t,
                "在浏览器中登录 Meshrix",
                Some(icons::KEY),
                ButtonVariant::Primary,
                false,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.send_cmd(WorkerCommand::PortalLogin {
                    organization: this.inputs.login_org.read(cx).text(),
                    capability: this.inputs.login_cap.read(cx).text(),
                    label: this.inputs.login_label.read(cx).text(),
                });
            })),
        )
        .child(field_label(t, "未自动返回？输入网页完成码"))
        .child(ws.inputs.completion_code.clone())
        .child(
            action_button(
                "manual-login-completion",
                t,
                "用完成码返回",
                None,
                ButtonVariant::Secondary,
                false,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                let code = this.inputs.completion_code.read(cx).text();
                this.inputs
                    .completion_code
                    .update(cx, |input, cx| input.set_text("", cx));
                this.send_cmd(WorkerCommand::FinishLogin { code });
            })),
        )
        .child(divider(t))
        .child(section_title(
            t,
            "组织设备注册（Token 仅单次换取本机托管凭据）",
        ))
        .child(
            div()
                .flex()
                .flex_row()
                .items_end()
                .gap(px(10.0))
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "组织注册令牌（met_...）"))
                        .child(ws.inputs.enroll_token.clone()),
                )
                .child(
                    action_button(
                        "submit-enroll-btn",
                        t,
                        "提交注册",
                        Some(icons::KEY),
                        ButtonVariant::Primary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let token = this.inputs.enroll_token.read(cx).text();
                        this.inputs
                            .enroll_token
                            .update(cx, |inp, cx| inp.set_text("", cx));
                        this.send_cmd(WorkerCommand::Enroll { token });
                    })),
                ),
        )
        .child(divider(t))
        .child(section_title(t, "当前端点身份事实"))
        .child(kv_row(t, "注册状态", status.state.clone(), true))
        .child(kv_row(
            t,
            "端点 ID (endpointId)",
            status
                .endpoint_id
                .clone()
                .unwrap_or_else(|| "—".to_string()),
            true,
        ))
        .child(kv_row(
            t,
            "组织 ID (organizationId)",
            status
                .organization_id
                .clone()
                .unwrap_or_else(|| "—".to_string()),
            true,
        ))
        .child(kv_row(
            t,
            "租户 ID (tenantId)",
            status.tenant_id.clone().unwrap_or_else(|| "—".to_string()),
            true,
        ))
        .child(kv_row(
            t,
            "已启用对外能力数",
            status.published_capabilities.len().to_string(),
            true,
        ))
        .into_any_element()
}

fn render_signature_keys_detail(
    ws: &mut EntryWorkspace,
    t: &ThemeTokens,
    editing_key_id: Option<&str>,
    cx: &mut Context<EntryWorkspace>,
) -> AnyElement {
    let policy_pretty = ws
        .snapshot
        .signature_policy
        .as_ref()
        .and_then(|v| serde_json::to_string_pretty(v).ok())
        .unwrap_or_else(|| "尚未同步或服务端未下发组织 signaturePolicy".to_string());

    let existing_key = editing_key_id.and_then(|kid| {
        ws.snapshot
            .config
            .security
            .trusted_keys
            .iter()
            .find(|k| k.key_id == kid)
            .cloned()
    });

    let mut key_actions: Vec<AnyElement> = Vec::new();
    key_actions.push(
        action_button(
            "pin-trusted-key-btn",
            t,
            "固定 Ed25519 公钥",
            Some(icons::KEY),
            ButtonVariant::Primary,
            false,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            let key_id = this.inputs.key_id.read(cx).text().trim().to_string();
            let public_key = this.inputs.key_pub.read(cx).text().trim().to_string();
            let label_raw = this.inputs.key_label.read(cx).text().trim().to_string();
            let key = TrustedSigningKey {
                key_id: key_id.clone(),
                public_key,
                label: (!label_raw.is_empty()).then_some(label_raw),
            };
            this.send_cmd(WorkerCommand::AddTrustedKey { key });
            if !key_id.is_empty() {
                this.endpoint_selection = EndpointSelection::SignatureAndKeys(Some(key_id));
                cx.notify();
            }
        }))
        .into_any_element(),
    );

    if let Some(ex) = existing_key {
        let kid_del = ex.key_id.clone();
        key_actions.push(
            action_button(
                "del-trusted-key-btn",
                t,
                "移除该公钥",
                Some(icons::TRASH),
                ButtonVariant::Danger,
                false,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.send_cmd(WorkerCommand::RemoveTrustedKey {
                    key_id: kid_del.clone(),
                });
                this.select_trusted_key_editor(None, cx);
            }))
            .into_any_element(),
        );
    }

    div()
        .id("endpoint-sig-scroll")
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
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(section_title(
                    t,
                    "组织任务签名策略（meshrix.managed-endpoint/1）",
                ))
                .child(
                    action_button(
                        "sync-sig-policy-btn",
                        t,
                        "从服务端同步",
                        Some(icons::REFRESH),
                        ButtonVariant::Secondary,
                        false,
                    )
                    .on_click(cx.listener(|this, _, _, _cx| {
                        this.send_cmd(WorkerCommand::SyncSignaturePolicy);
                    })),
                ),
        )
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
                .child(policy_pretty),
        )
        .child(divider(t))
        .child(section_title(
            t,
            "本机固定可信签名公钥（优先于云端下发公钥）",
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
                        .child(field_label(t, "公钥标识（keyId）"))
                        .child(ws.inputs.key_id.clone()),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(t, "备注标签（可选）"))
                        .child(ws.inputs.key_label.clone()),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(
                    t,
                    "Ed25519 公钥（32 字节 Base64URL 无填充 或 64 位 Hex）",
                ))
                .child(ws.inputs.key_pub.clone()),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.0))
                .children(key_actions),
        )
        .into_any_element()
}
