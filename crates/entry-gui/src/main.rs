// Release builds ship as a Windows GUI binary: the console subsystem would
// otherwise flash a terminal window on launch. Debug builds keep the console
// so tracing output stays visible.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Meshrix Entry — native GPU-accelerated managed-endpoint desktop shell (GPUI).

mod app;
mod assets;
mod text_input;
mod theme;
mod views;
mod worker;

use std::path::PathBuf;

use anyhow::{bail, Context};
use gpui::{px, size, App, AppContext, Bounds, TitlebarOptions, WindowBounds, WindowOptions};
use meshrix_entry_core::managed::config::default_data_dir;

use crate::app::EntryWorkspace;
use crate::assets::EmbeddedAssets;
use crate::text_input::bind_text_input_keys;
use crate::worker::spawn_worker;

const DEFAULT_WINDOW_WIDTH: f32 = 900.0;
const DEFAULT_WINDOW_HEIGHT: f32 = 580.0;
const MIN_WINDOW_WIDTH: f32 = 760.0;
const MIN_WINDOW_HEIGHT: f32 = 500.0;

#[derive(Debug, PartialEq, Eq)]
struct GuiOptions {
    data_dir: Option<PathBuf>,
    custody: String,
    custody_secret: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum EarlyExit {
    Version,
    Help,
}

fn usage_text() -> &'static str {
    concat!(
        "meshrix-entry-gui ",
        env!("CARGO_PKG_VERSION"),
        "\nMeshrix Entry GPUI desktop shell\n\n",
        "USAGE:\n",
        "    meshrix-entry-gui [OPTIONS]\n\n",
        "OPTIONS:\n",
        "    --data-dir <PATH>          Managed state directory (or MESHRIX_ENTRY_DATA_DIR)\n",
        "    --custody <auto|file>      Custody adapter preference (or MESHRIX_CUSTODY)\n",
        "    --custody-secret <HEX64>   64-hex wrap key for file custody (or MESHRIX_CUSTODY_SECRET)\n",
        "    -h, --help                 Print help information\n",
        "    -V, --version              Print version information\n"
    )
}

fn parse_cli_args_from<I, S>(
    args: I,
    env_data_dir: Option<PathBuf>,
    env_custody: Option<String>,
    env_custody_secret: Option<String>,
) -> anyhow::Result<Result<GuiOptions, EarlyExit>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut data_dir = env_data_dir;
    let mut custody = env_custody.unwrap_or_else(|| "auto".to_string());
    let mut custody_secret = env_custody_secret;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_ref() {
            "-V" | "--version" => return Ok(Err(EarlyExit::Version)),
            "-h" | "--help" => return Ok(Err(EarlyExit::Help)),
            "--data-dir" => {
                let val = iter.next().context("--data-dir requires a path value")?;
                data_dir = Some(PathBuf::from(val.as_ref()));
            }
            "--custody" => {
                custody = iter
                    .next()
                    .context("--custody requires a value")?
                    .as_ref()
                    .to_string();
            }
            "--custody-secret" => {
                custody_secret = Some(
                    iter.next()
                        .context("--custody-secret requires a hex value")?
                        .as_ref()
                        .to_string(),
                );
            }
            // macOS LaunchServices may pass `-psn_0_...` when opening `.app` bundles.
            other if other.starts_with("-psn_") => {}
            other => bail!("unexpected argument '{other}'; pass --help for usage"),
        }
    }

    Ok(Ok(GuiOptions {
        data_dir,
        custody,
        custody_secret,
    }))
}

fn parse_cli_args() -> anyhow::Result<Result<GuiOptions, EarlyExit>> {
    parse_cli_args_from(
        std::env::args().skip(1),
        std::env::var_os("MESHRIX_ENTRY_DATA_DIR").map(PathBuf::from),
        std::env::var("MESHRIX_CUSTODY").ok(),
        std::env::var("MESHRIX_CUSTODY_SECRET").ok(),
    )
}

fn parse_wrap_secret(custody: &str, secret: Option<&str>) -> anyhow::Result<Option<[u8; 32]>> {
    match custody.trim() {
        "auto" => {
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            {
                let _ = secret;
                Ok(None)
            }
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            {
                if let Some(raw) = secret.map(str::trim).filter(|s| !s.is_empty()) {
                    return decode_hex_32(raw).map(Some);
                }
                Ok(None)
            }
        }
        "file" => {
            let raw = secret
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .context("--custody file requires --custody-secret (64 hex chars)")?;
            decode_hex_32(raw).map(Some)
        }
        other => bail!("unsupported custody mode '{other}'; expected 'auto' or 'file'"),
    }
}

fn decode_hex_32(raw: &str) -> anyhow::Result<[u8; 32]> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("custody secret must be exactly 64 hexadecimal characters");
    }
    let bytes: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).ok())
        .collect::<Option<_>>()
        .context("invalid hexadecimal custody secret")?;
    <[u8; 32]>::try_from(bytes.as_slice()).context("custody secret length mismatch")
}

fn main() -> anyhow::Result<()> {
    let opts = match parse_cli_args()? {
        Ok(opts) => opts,
        Err(EarlyExit::Version) => {
            println!("meshrix-entry-gui {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Err(EarlyExit::Help) => {
            print!("{}", usage_text());
            return Ok(());
        }
    };

    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .try_init();

    let data_dir = opts
        .data_dir
        .or_else(default_data_dir)
        .context("no per-user data directory could be resolved; pass --data-dir explicitly")?;
    let wrap_secret = parse_wrap_secret(&opts.custody, opts.custody_secret.as_deref())?;
    let bridge = spawn_worker(data_dir.clone(), wrap_secret)?;

    gpui_platform::application()
        .with_assets(EmbeddedAssets)
        .run(move |cx: &mut App| {
            let _ = cx.text_system().add_fonts(crate::assets::embedded_fonts());
            bind_text_input_keys(cx);
            cx.activate(true);

            let bounds = Bounds::centered(
                None,
                size(px(DEFAULT_WINDOW_WIDTH), px(DEFAULT_WINDOW_HEIGHT)),
                cx,
            );
            let window_options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(MIN_WINDOW_WIDTH), px(MIN_WINDOW_HEIGHT))),
                titlebar: Some(TitlebarOptions {
                    title: Some("Meshrix Entry".into()),
                    appears_transparent: false,
                    traffic_light_position: None,
                }),
                focus: true,
                show: true,
                app_id: Some("ai.meshrix.entry".to_string()),
                ..Default::default()
            };

            cx.open_window(window_options, |_window, cx| {
                cx.new(|cx| EntryWorkspace::new(data_dir, bridge, cx))
            })
            .expect("open Meshrix Entry GPUI window");
        });

    Ok(())
}

#[cfg(test)]
mod gui_cli_tests {
    use super::*;
    use gpui::AssetSource;
    use meshrix_entry_core::terminal::{TerminalColor, TerminalSanitizer};

    #[test]
    fn cli_version_and_help_exit_before_window() {
        assert_eq!(
            parse_cli_args_from(["--version"], None, None, None).unwrap(),
            Err(EarlyExit::Version)
        );
        assert_eq!(
            parse_cli_args_from(["-V"], None, None, None).unwrap(),
            Err(EarlyExit::Version)
        );
        assert_eq!(
            parse_cli_args_from(["--help"], None, None, None).unwrap(),
            Err(EarlyExit::Help)
        );
        assert_eq!(
            parse_cli_args_from(["-h"], None, None, None).unwrap(),
            Err(EarlyExit::Help)
        );
    }

    #[test]
    fn cli_ignores_macos_psn_and_parses_explicit_options() {
        let mut key_bytes = [0u8; 32];
        rand::TryRngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut key_bytes).unwrap();
        let hex = key_bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let parsed = parse_cli_args_from(
            [
                "-psn_0_424242",
                "--data-dir",
                "/tmp/meshrix-gui-test",
                "--custody",
                "file",
                "--custody-secret",
                &hex,
            ],
            None,
            None,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            parsed,
            GuiOptions {
                data_dir: Some(PathBuf::from("/tmp/meshrix-gui-test")),
                custody: "file".to_string(),
                custody_secret: Some(hex.to_string()),
            }
        );

        let key = parse_wrap_secret(&parsed.custody, parsed.custody_secret.as_deref())
            .unwrap()
            .expect("file custody decodes 32-byte key");
        assert_eq!(key, key_bytes);
    }

    #[test]
    fn cli_rejects_unknown_flags_and_invalid_hex_secret() {
        assert!(parse_cli_args_from(["--bogus"], None, None, None).is_err());
        assert!(parse_wrap_secret("file", None).is_err());
        assert!(parse_wrap_secret("file", Some("deadbeef")).is_err());
        assert!(parse_wrap_secret("unknown", None).is_err());
    }

    #[test]
    fn embedded_svg_assets_all_resolve() {
        let assets = EmbeddedAssets;
        let listed = assets.list("icons").unwrap();
        assert!(listed.len() >= 16);
        for item in listed {
            let bytes = assets
                .load(&item)
                .unwrap()
                .unwrap_or_else(|| panic!("missing icon asset {item}"));
            let text = std::str::from_utf8(&bytes).expect("svg must be valid utf-8");
            assert!(text.contains("<svg"), "asset {item} must contain <svg");
        }
        let logo = assets
            .load(crate::assets::icons::BRAND_LOGO)
            .unwrap()
            .expect("brand logo png embedded");
        assert!(logo.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert_eq!(crate::assets::embedded_fonts().len(), 6);
    }

    #[test]
    fn terminal_color_mapping_and_sanitizer_render_cleanly() {
        let mut san = TerminalSanitizer::new(128);
        san.push_bytes(
            b"\x1b]52;c;c2VjcmV0\x07\x1b[32mPASS\x1b[0m \x1b[38;2;255;80;40mWARN\x1b[0m\n",
        );
        let lines = san.rendered_lines();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].plain_text(), "PASS WARN");
        let c0 = crate::theme::terminal_color_to_hsla(lines[0].spans[0].style.fg);
        let c2 = crate::theme::terminal_color_to_hsla(TerminalColor::Rgb(255, 80, 40));
        assert!(c0.is_some());
        assert!(c2.is_some());
        assert!(crate::theme::terminal_color_to_hsla(TerminalColor::Default).is_none());
    }

    #[test]
    fn default_and_minimum_window_dimensions_stay_compact() {
        const {
            assert!(MIN_WINDOW_WIDTH < DEFAULT_WINDOW_WIDTH);
            assert!(MIN_WINDOW_HEIGHT < DEFAULT_WINDOW_HEIGHT);
        }
        assert_eq!(
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT),
            (900.0, 580.0)
        );
        assert_eq!((MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT), (760.0, 500.0));
    }
}
