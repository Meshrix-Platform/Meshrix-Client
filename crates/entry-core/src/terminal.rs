//! Safe, read-only ANSI/VT terminal stream sanitizer.
//!
//! Raw spooled task output may contain malicious terminal escape sequences
//! emitted by untrusted builds, dependencies, or prompt-injected processes
//! (for example OSC 52 clipboard read/write, OSC 8 deceptive hyperlinks,
//! window title spoofing, device-status-report queries `\x1b[6n`, or cursor
//! up-and-overwrite log forgery).
//!
//! `TerminalSanitizer` parses arbitrary chunked byte streams incrementally:
//! - Preserves valid UTF-8 (including multi-byte sequences split across chunk
//!   boundaries), `\n`, `\t`, bounded `\r` single-line carriage return
//!   updates, and `CSI ... m` SGR visual attributes (bold, dim, italic,
//!   underline, 16-color ANSI, 256-color indexed, and 24-bit RGB TrueColor).
//! - Strips all OSC, DCS, SOS, PM, APC, non-SGR CSI sequences, and raw C0/C1
//!   control bytes.

use serde::{Deserialize, Serialize};

const MAX_LINES_DEFAULT: usize = 4_000;
const MAX_LINE_CHARS: usize = 8_192;
const MAX_CSI_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminalColor {
    #[default]
    Default,
    Ansi16(u8),
    Indexed(u8),
    Rgb(u8, u8, u8),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalStyle {
    pub fg: TerminalColor,
    pub bg: TerminalColor,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalSpan {
    pub text: String,
    pub style: TerminalStyle,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalLine {
    pub spans: Vec<TerminalSpan>,
}

impl TerminalLine {
    pub fn plain_text(&self) -> String {
        let mut out = String::new();
        for span in &self.spans {
            out.push_str(&span.text);
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.spans.iter().all(|s| s.text.is_empty())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    Ground,
    Escape,
    Csi,
    /// Ignored string control sequence (`OSC`, `DCS`, `SOS`, `PM`, `APC`)
    /// discarded until BEL (`0x07`), C1 ST (`0x9c`), or `ESC \` (`0x1b 0x5c`).
    IgnoreString {
        allow_bel: bool,
        saw_esc: bool,
    },
    /// Two-byte charset designation like `ESC ( B` or `ESC ) 0`.
    Charset,
}

/// Stateful incremental sanitizer for one task stream (`stdout` or `stderr`).
#[derive(Debug, Clone)]
pub struct TerminalSanitizer {
    state: ParserState,
    csi_buf: Vec<u8>,
    utf8_tail: Vec<u8>,
    current_style: TerminalStyle,
    lines: Vec<TerminalLine>,
    /// Active line cell buffer supporting `\r` progress-bar overwrites on the
    /// current line without allowing vertical cursor movement to forge prior
    /// log lines.
    active_cells: Vec<(char, TerminalStyle)>,
    cursor_col: usize,
    max_lines: usize,
}

impl Default for TerminalSanitizer {
    fn default() -> Self {
        Self::new(MAX_LINES_DEFAULT)
    }
}

impl TerminalSanitizer {
    pub fn new(max_lines: usize) -> Self {
        Self {
            state: ParserState::Ground,
            csi_buf: Vec::with_capacity(32),
            utf8_tail: Vec::with_capacity(4),
            current_style: TerminalStyle::default(),
            lines: Vec::new(),
            active_cells: Vec::new(),
            cursor_col: 0,
            max_lines: max_lines.max(64),
        }
    }

    pub fn clear(&mut self) {
        self.state = ParserState::Ground;
        self.csi_buf.clear();
        self.utf8_tail.clear();
        self.current_style = TerminalStyle::default();
        self.lines.clear();
        self.active_cells.clear();
        self.cursor_col = 0;
    }

    /// Feed a raw byte chunk into the sanitizer.
    pub fn push_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.step_byte(byte);
        }
    }

    /// Snapshot of all rendered lines (completed lines + active tail line).
    pub fn rendered_lines(&self) -> Vec<TerminalLine> {
        let mut out = self.lines.clone();
        if !self.active_cells.is_empty() || out.is_empty() {
            out.push(cells_to_line(&self.active_cells));
        }
        out
    }

    pub fn line_count(&self) -> usize {
        self.lines.len() + usize::from(!self.active_cells.is_empty())
    }

    fn step_byte(&mut self, byte: u8) {
        match self.state {
            ParserState::Ground => self.step_ground(byte),
            ParserState::Escape => {
                self.flush_invalid_utf8_tail();
                match byte {
                    b'[' => {
                        self.csi_buf.clear();
                        self.state = ParserState::Csi;
                    }
                    b']' => {
                        self.state = ParserState::IgnoreString {
                            allow_bel: true,
                            saw_esc: false,
                        };
                    }
                    b'P' | b'X' | b'^' | b'_' => {
                        self.state = ParserState::IgnoreString {
                            allow_bel: false,
                            saw_esc: false,
                        };
                    }
                    b'(' | b')' | b'*' | b'+' | b'-' | b'.' | b'/' | b'#' => {
                        self.state = ParserState::Charset;
                    }
                    b'c' => {
                        // RIS reset style only; never clear historical lines.
                        self.current_style = TerminalStyle::default();
                        self.state = ParserState::Ground;
                    }
                    _ => {
                        self.state = ParserState::Ground;
                    }
                }
            }
            ParserState::Charset => {
                self.state = ParserState::Ground;
            }
            ParserState::IgnoreString { allow_bel, saw_esc } => {
                if saw_esc {
                    if byte == b'\\' {
                        self.state = ParserState::Ground;
                    } else if byte == 0x1b {
                        self.state = ParserState::IgnoreString {
                            allow_bel,
                            saw_esc: true,
                        };
                    } else {
                        self.state = ParserState::IgnoreString {
                            allow_bel,
                            saw_esc: false,
                        };
                    }
                } else if (allow_bel && byte == 0x07) || byte == 0x9c {
                    self.state = ParserState::Ground;
                } else if byte == 0x1b {
                    self.state = ParserState::IgnoreString {
                        allow_bel,
                        saw_esc: true,
                    };
                }
            }
            ParserState::Csi => {
                if byte == 0x1b {
                    self.csi_buf.clear();
                    self.state = ParserState::Escape;
                    return;
                }
                if (0x40..=0x7e).contains(&byte) {
                    if byte == b'm' {
                        let params = self.csi_buf.clone();
                        self.apply_sgr(&params);
                    } else if byte == b'K' {
                        // Erase in current line from cursor (`\r\x1b[K` idiom used by spinners).
                        let mode = std::str::from_utf8(&self.csi_buf)
                            .ok()
                            .and_then(|s| s.trim().parse::<u8>().ok())
                            .unwrap_or(0);
                        match mode {
                            0 => self.active_cells.truncate(self.cursor_col),
                            2 => {
                                self.active_cells.clear();
                                self.cursor_col = 0;
                            }
                            _ => {}
                        }
                    }
                    self.csi_buf.clear();
                    self.state = ParserState::Ground;
                } else if (0x20..=0x3f).contains(&byte) {
                    if self.csi_buf.len() < MAX_CSI_BYTES {
                        self.csi_buf.push(byte);
                    }
                } else {
                    // Malformed control inside CSI: abort CSI cleanly.
                    self.csi_buf.clear();
                    self.state = ParserState::Ground;
                }
            }
        }
    }

    fn step_ground(&mut self, byte: u8) {
        match byte {
            0x1b => {
                self.flush_invalid_utf8_tail();
                self.state = ParserState::Escape;
            }
            b'\n' => {
                self.flush_invalid_utf8_tail();
                self.commit_line();
            }
            b'\r' => {
                self.flush_invalid_utf8_tail();
                self.cursor_col = 0;
            }
            b'\t' => {
                self.flush_invalid_utf8_tail();
                let spaces = 4 - (self.cursor_col % 4);
                for _ in 0..spaces {
                    self.put_char(' ');
                }
            }
            // Strip C0 controls (NUL, BEL, BS, VT, FF, etc.) and DEL.
            0x00..=0x1f | 0x7f => {
                self.flush_invalid_utf8_tail();
            }
            0x20..=0x7e => {
                self.flush_invalid_utf8_tail();
                self.put_char(byte as char);
            }
            _ => {
                self.utf8_tail.push(byte);
                self.try_drain_utf8();
            }
        }
    }

    fn try_drain_utf8(&mut self) {
        loop {
            if self.utf8_tail.is_empty() {
                break;
            }
            match std::str::from_utf8(&self.utf8_tail) {
                Ok(valid) => {
                    let chars: Vec<char> = valid.chars().collect();
                    self.utf8_tail.clear();
                    for ch in chars {
                        if !is_c1_control(ch) {
                            self.put_char(ch);
                        }
                    }
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid_prefix: Vec<char> =
                            std::str::from_utf8(&self.utf8_tail[..valid_up_to])
                                .unwrap_or_default()
                                .chars()
                                .collect();
                        self.utf8_tail.drain(..valid_up_to);
                        for ch in valid_prefix {
                            if !is_c1_control(ch) {
                                self.put_char(ch);
                            }
                        }
                        continue;
                    }
                    if let Some(error_len) = err.error_len() {
                        // Definite invalid byte sequence (including raw C1 bytes 0x80..0x9f).
                        self.utf8_tail.drain(..error_len);
                        self.put_char('\u{fffd}');
                    } else {
                        // Incomplete multi-byte sequence at end of chunk; wait for next byte.
                        break;
                    }
                }
            }
        }
    }

    fn flush_invalid_utf8_tail(&mut self) {
        if !self.utf8_tail.is_empty() {
            self.utf8_tail.clear();
            self.put_char('\u{fffd}');
        }
    }

    fn put_char(&mut self, ch: char) {
        if self.cursor_col >= MAX_LINE_CHARS {
            self.commit_line();
        }
        let cell = (ch, self.current_style);
        if self.cursor_col < self.active_cells.len() {
            self.active_cells[self.cursor_col] = cell;
        } else {
            self.active_cells.push(cell);
        }
        self.cursor_col += 1;
    }

    fn commit_line(&mut self) {
        let line = cells_to_line(&self.active_cells);
        self.active_cells.clear();
        self.cursor_col = 0;
        self.lines.push(line);
        if self.lines.len() > self.max_lines {
            let drop_count = self.lines.len() - self.max_lines;
            self.lines.drain(..drop_count);
        }
    }

    fn apply_sgr(&mut self, raw_params: &[u8]) {
        let Ok(param_str) = std::str::from_utf8(raw_params) else {
            return;
        };
        // Ignore DEC private CSI (`?`, `>`, `!`) accidentally ending in `m`.
        if param_str
            .bytes()
            .next()
            .is_some_and(|b| matches!(b, b'?' | b'>' | b'!' | b'='))
        {
            return;
        }
        if param_str.trim().is_empty() {
            self.current_style = TerminalStyle::default();
            return;
        }
        let nums: Vec<u16> = param_str
            .split([';', ':'])
            .map(|part| {
                if part.is_empty() {
                    0
                } else {
                    part.parse::<u16>().unwrap_or(u16::MAX)
                }
            })
            .collect();

        let mut i = 0;
        while i < nums.len() {
            match nums[i] {
                0 => self.current_style = TerminalStyle::default(),
                1 => {
                    self.current_style.bold = true;
                    self.current_style.dim = false;
                }
                2 => {
                    self.current_style.dim = true;
                    self.current_style.bold = false;
                }
                3 => self.current_style.italic = true,
                4 => self.current_style.underline = true,
                22 => {
                    self.current_style.bold = false;
                    self.current_style.dim = false;
                }
                23 => self.current_style.italic = false,
                24 => self.current_style.underline = false,
                code @ 30..=37 => {
                    self.current_style.fg = TerminalColor::Ansi16((code - 30) as u8);
                }
                39 => self.current_style.fg = TerminalColor::Default,
                code @ 40..=47 => {
                    self.current_style.bg = TerminalColor::Ansi16((code - 40) as u8);
                }
                49 => self.current_style.bg = TerminalColor::Default,
                code @ 90..=97 => {
                    self.current_style.fg = TerminalColor::Ansi16((code - 90 + 8) as u8);
                }
                code @ 100..=107 => {
                    self.current_style.bg = TerminalColor::Ansi16((code - 100 + 8) as u8);
                }
                38 | 48 => {
                    let is_fg = nums[i] == 38;
                    if i + 2 < nums.len() && nums[i + 1] == 5 && nums[i + 2] <= 255 {
                        let color = TerminalColor::Indexed(nums[i + 2] as u8);
                        if is_fg {
                            self.current_style.fg = color;
                        } else {
                            self.current_style.bg = color;
                        }
                        i += 3;
                        continue;
                    } else if i + 4 < nums.len()
                        && nums[i + 1] == 2
                        && nums[i + 2] <= 255
                        && nums[i + 3] <= 255
                        && nums[i + 4] <= 255
                    {
                        let color = TerminalColor::Rgb(
                            nums[i + 2] as u8,
                            nums[i + 3] as u8,
                            nums[i + 4] as u8,
                        );
                        if is_fg {
                            self.current_style.fg = color;
                        } else {
                            self.current_style.bg = color;
                        }
                        i += 5;
                        continue;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
}

fn is_c1_control(ch: char) -> bool {
    let code = ch as u32;
    (0x80..=0x9f).contains(&code)
}

fn cells_to_line(cells: &[(char, TerminalStyle)]) -> TerminalLine {
    if cells.is_empty() {
        return TerminalLine::default();
    }
    let mut spans: Vec<TerminalSpan> = Vec::new();
    for &(ch, style) in cells {
        if let Some(last) = spans.last_mut() {
            if last.style == style {
                last.text.push(ch);
                continue;
            }
        }
        spans.push(TerminalSpan {
            text: ch.to_string(),
            style,
        });
    }
    TerminalLine { spans }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_osc52_clipboard_and_osc8_links_and_csi_dsr() {
        let mut s = TerminalSanitizer::new(100);
        // Split malicious OSC 52 clipboard payload across two chunks + OSC 8 link + DSR `\x1b[6n`.
        s.push_bytes(b"safe \x1b]52;c;cHduZWQ=");
        s.push_bytes(
            b"\x07middle \x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\ \x1b[6n\x1b[2Jend\n",
        );

        let lines = s.rendered_lines();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].plain_text(), "safe middle click end");
    }

    #[test]
    fn preserves_sgr_truecolor_and_split_multibyte_utf8() {
        let mut s = TerminalSanitizer::new(100);
        let cjk = "任务完成".as_bytes();
        s.push_bytes(b"\x1b[1;38;2;76;141;255m");
        s.push_bytes(&cjk[..5]); // split inside second UTF-8 character
        s.push_bytes(&cjk[5..]);
        s.push_bytes(b"\x1b[0m ok\n");

        let lines = s.rendered_lines();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].plain_text(), "任务完成 ok");
        assert_eq!(lines[0].spans.len(), 2);
        assert!(lines[0].spans[0].style.bold);
        assert_eq!(lines[0].spans[0].style.fg, TerminalColor::Rgb(76, 141, 255));
        assert_eq!(lines[0].spans[1].style, TerminalStyle::default());
    }

    #[test]
    fn handles_carriage_return_progress_without_touching_previous_lines() {
        let mut s = TerminalSanitizer::new(100);
        s.push_bytes(b"immutable header\nbuilding 10%\r\x1b[Kbuilding 100%\n");
        let lines = s.rendered_lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].plain_text(), "immutable header");
        assert_eq!(lines[1].plain_text(), "building 100%");
    }
}
