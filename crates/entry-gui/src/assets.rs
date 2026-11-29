//! Embedded SVG, brand tile, and font asset bundle for the GPUI shell.
//!
//! Uses one uniform 16x16 geometric 1.5px-stroke outline icon set across the
//! entire application plus the build-time rasterized canonical brand tile so
//! zero external runtime asset files are required.

use std::borrow::Cow;

use anyhow::Result;
use gpui::{AssetSource, SharedString};

pub struct EmbeddedAssets;

pub mod icons {
    pub const BRAND_LOGO: &str = "brand/logo.png";
    pub const BRAND: &str = "icons/brand.svg";
    pub const TASKS: &str = "icons/tasks.svg";
    pub const AGENTS: &str = "icons/agents.svg";
    pub const BOUNDARY: &str = "icons/boundary.svg";
    pub const ENDPOINT: &str = "icons/endpoint.svg";
    pub const PLAY: &str = "icons/play.svg";
    pub const STOP: &str = "icons/stop.svg";
    pub const REFRESH: &str = "icons/refresh.svg";
    pub const SETTINGS: &str = "icons/settings.svg";
    pub const KILL: &str = "icons/kill.svg";
    pub const SHIELD: &str = "icons/shield.svg";
    pub const KEY: &str = "icons/key.svg";
    pub const PLUS: &str = "icons/plus.svg";
    pub const TRASH: &str = "icons/trash.svg";
    pub const CHECK: &str = "icons/check.svg";
    pub const CLOSE: &str = "icons/close.svg";
    pub const CHEVRON_DOWN: &str = "icons/chevron-down.svg";
}

const BRAND_LOGO_PNG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/logo.png"));

const INTER_REGULAR_TTF: &[u8] = include_bytes!("../assets/fonts/Inter-Regular.ttf");
const INTER_MEDIUM_TTF: &[u8] = include_bytes!("../assets/fonts/Inter-Medium.ttf");
const INTER_SEMIBOLD_TTF: &[u8] = include_bytes!("../assets/fonts/Inter-SemiBold.ttf");
const INTER_BOLD_TTF: &[u8] = include_bytes!("../assets/fonts/Inter-Bold.ttf");
const INTER_DISPLAY_SEMIBOLD_TTF: &[u8] =
    include_bytes!("../assets/fonts/InterDisplay-SemiBold.ttf");
const INTER_DISPLAY_BOLD_TTF: &[u8] = include_bytes!("../assets/fonts/InterDisplay-Bold.ttf");

/// Bundled fallback fonts registered with GPUI's text system at startup
/// (covered by `crates/entry-gui/assets/fonts/INTER-LICENSE.txt`).
pub fn embedded_fonts() -> Vec<Cow<'static, [u8]>> {
    vec![
        Cow::Borrowed(INTER_REGULAR_TTF),
        Cow::Borrowed(INTER_MEDIUM_TTF),
        Cow::Borrowed(INTER_SEMIBOLD_TTF),
        Cow::Borrowed(INTER_BOLD_TTF),
        Cow::Borrowed(INTER_DISPLAY_SEMIBOLD_TTF),
        Cow::Borrowed(INTER_DISPLAY_BOLD_TTF),
    ]
}

const BRAND_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"><path d="M8 2.2L2.8 5.2v5.6l3.7 2.1M8 2.2l5.2 3v5.6l-3.7 2.1"/><path d="M2.8 5.2L6.5 7.3M13.2 5.2L9.5 7.3M2.8 10.8l3.7-2.1M13.2 10.8L9.5 8.7"/><path d="M6.5 13.4V8.3a1.5 1.5 0 0 1 3 0v5.1" stroke-width="1.4"/></svg>"##;

const TASKS_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2.5" width="12" height="11" rx="2"/><path d="M5 6.5l2 1.8-2 1.8"/><path d="M8.5 10.2H11"/></svg>"##;

const AGENTS_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="10" height="10" rx="2"/><path d="M6 1.5v1.5M10 1.5v1.5M6 13v1.5M10 13v1.5M1.5 6H3M1.5 10H3M13 6h1.5M13 10h1.5"/><rect x="6" y="6" width="4" height="4" rx="0.8"/></svg>"##;

const BOUNDARY_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 1.8L2.8 4v4.1c0 3.2 2.2 5.4 5.2 6.2 3-0.8 5.2-3 5.2-6.2V4L8 1.8z"/><path d="M6 8.1l1.4 1.4 2.8-2.9"/></svg>"##;

const ENDPOINT_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="2"/><path d="M4.9 4.9a4.4 4.4 0 0 0 0 6.2"/><path d="M11.1 4.9a4.4 4.4 0 0 1 0 6.2"/><path d="M2.8 2.8a7.3 7.3 0 0 0 0 10.4"/><path d="M13.2 2.8a7.3 7.3 0 0 1 0 10.4"/></svg>"##;

const PLAY_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polygon points="4.5,3 12.5,8 4.5,13" fill="currentColor"/></svg>"##;

const STOP_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="8" height="8" rx="1.2" fill="currentColor"/></svg>"##;

const REFRESH_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M13.2 7.2A5.3 5.3 0 1 0 12 11.4"/><path d="M13.4 3.6v3.6H9.8"/></svg>"##;

const SETTINGS_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><line x1="2.5" y1="4.5" x2="13.5" y2="4.5"/><circle cx="5.5" cy="4.5" r="1.5" fill="currentColor"/><line x1="2.5" y1="8" x2="13.5" y2="8"/><circle cx="10.5" cy="8" r="1.5" fill="currentColor"/><line x1="2.5" y1="11.5" x2="13.5" y2="11.5"/><circle cx="6.5" cy="11.5" r="1.5" fill="currentColor"/></svg>"##;

const KILL_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polygon points="5.4,2 10.6,2 14,5.4 14,10.6 10.6,14 5.4,14 2,10.6 2,5.4"/><path d="M6 6l4 4M10 6l-4 4"/></svg>"##;

const SHIELD_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 1.8L2.8 4v4.1c0 3.2 2.2 5.4 5.2 6.2 3-0.8 5.2-3 5.2-6.2V4L8 1.8z"/></svg>"##;

const KEY_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="5.5" cy="8.5" r="3"/><path d="M8.2 7.2L13.5 3v2.5M11.2 4.8l1.6 1.6"/></svg>"##;

const PLUS_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 3.2v9.6M3.2 8h9.6"/></svg>"##;

const TRASH_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 4.5h10M6 4.5V3h4v1.5M4.4 4.5l.6 8.5h6l.6-8.5"/></svg>"##;

const CHECK_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3.2 8.4l3.1 3.1 6.5-6.6"/></svg>"##;

const CLOSE_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4.2 4.2l7.6 7.6M11.8 4.2l-7.6 7.6"/></svg>"##;

const CHEVRON_DOWN_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4.2 6.2L8 10l3.8-3.8"/></svg>"##;

impl AssetSource for EmbeddedAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        let bytes = match path {
            icons::BRAND_LOGO => Some(BRAND_LOGO_PNG),
            icons::BRAND => Some(BRAND_SVG),
            icons::TASKS => Some(TASKS_SVG),
            icons::AGENTS => Some(AGENTS_SVG),
            icons::BOUNDARY => Some(BOUNDARY_SVG),
            icons::ENDPOINT => Some(ENDPOINT_SVG),
            icons::PLAY => Some(PLAY_SVG),
            icons::STOP => Some(STOP_SVG),
            icons::REFRESH => Some(REFRESH_SVG),
            icons::SETTINGS => Some(SETTINGS_SVG),
            icons::KILL => Some(KILL_SVG),
            icons::SHIELD => Some(SHIELD_SVG),
            icons::KEY => Some(KEY_SVG),
            icons::PLUS => Some(PLUS_SVG),
            icons::TRASH => Some(TRASH_SVG),
            icons::CHECK => Some(CHECK_SVG),
            icons::CLOSE => Some(CLOSE_SVG),
            icons::CHEVRON_DOWN => Some(CHEVRON_DOWN_SVG),
            _ => None,
        };
        Ok(bytes.map(Cow::Borrowed))
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        if path == "brand" {
            return Ok(vec![icons::BRAND_LOGO.into()]);
        }
        Ok(vec![
            icons::BRAND.into(),
            icons::TASKS.into(),
            icons::AGENTS.into(),
            icons::BOUNDARY.into(),
            icons::ENDPOINT.into(),
            icons::PLAY.into(),
            icons::STOP.into(),
            icons::REFRESH.into(),
            icons::SETTINGS.into(),
            icons::KILL.into(),
            icons::SHIELD.into(),
            icons::KEY.into(),
            icons::PLUS.into(),
            icons::TRASH.into(),
            icons::CHECK.into(),
            icons::CLOSE.into(),
            icons::CHEVRON_DOWN.into(),
        ])
    }
}
