//! Pure-Rust, zero-dependency PNG chart renderer for Telegram PPS/DDoS alerts.
//! Outputs a compact 640×260 8-bit indexed (palette) PNG in Liquid Stealth SOC v2 dark theme
//! using uncompressed DEFLATE stored blocks (trivial CRC-32 + Adler-32, < 1 ms per frame).

use crate::cluster::PpsSample;

const WIDTH: usize = 640;
const HEIGHT: usize = 260;

// Palette indices (16-color RGB palette)
const C_BG: u8 = 0; // #0b1120
const C_PANEL: u8 = 1; // #0f172a
const C_BORDER: u8 = 2; // #1e293b
const C_GRID: u8 = 3; // #243045
const C_TEAL: u8 = 4; // #2dd4bf
const C_TEAL_FILL: u8 = 5; // #113a3d
const C_ROSE: u8 = 6; // #fb7185
const C_ROSE_FILL: u8 = 7; // #3f1d2e
const C_TEXT: u8 = 8; // #e2e8f0
const C_MUTED: u8 = 9; // #94a3b8
const C_SKY: u8 = 10; // #38bdf8
const C_AMBER: u8 = 11; // #fbbf24

const PALETTE: &[[u8; 3]] = &[
    [0x0b, 0x11, 0x20], // 0: bg
    [0x0f, 0x17, 0x2a], // 1: panel
    [0x1e, 0x29, 0x3b], // 2: border
    [0x24, 0x30, 0x45], // 3: grid
    [0x2d, 0xd4, 0xbf], // 4: teal
    [0x11, 0x3a, 0x3d], // 5: teal fill
    [0xfb, 0x71, 0x85], // 6: rose
    [0x3f, 0x1d, 0x2e], // 7: rose fill
    [0xe2, 0xe8, 0xf0], // 8: text
    [0x94, 0xa3, 0xb8], // 9: muted
    [0x38, 0xbd, 0xf8], // 10: sky
    [0xfb, 0xbf, 0x24], // 11: amber
];

struct Canvas {
    w: usize,
    h: usize,
    px: Vec<u8>,
}

impl Canvas {
    fn new(w: usize, h: usize, fill: u8) -> Self {
        Self {
            w,
            h,
            px: vec![fill; w * h],
        }
    }

    #[inline]
    fn set(&mut self, x: i32, y: i32, c: u8) {
        if x >= 0 && y >= 0 && (x as usize) < self.w && (y as usize) < self.h {
            self.px[(y as usize) * self.w + (x as usize)] = c;
        }
    }

    fn fill_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, c: u8) {
        let sx = x0.max(0);
        let sy = y0.max(0);
        let ex = x1.min(self.w as i32 - 1);
        let ey = y1.min(self.h as i32 - 1);
        for y in sy..=ey {
            let row = (y as usize) * self.w;
            for x in sx..=ex {
                self.px[row + (x as usize)] = c;
            }
        }
    }

    fn rect_outline(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, c: u8) {
        self.fill_rect(x0, y0, x1, y0, c);
        self.fill_rect(x0, y1, x1, y1, c);
        self.fill_rect(x0, y0, x0, y1, c);
        self.fill_rect(x1, y0, x1, y1, c);
    }

    fn dashed_hline(&mut self, x0: i32, x1: i32, y: i32, c: u8) {
        let mut x = x0;
        while x <= x1 {
            if ((x - x0) / 5) % 2 == 0 {
                self.set(x, y, c);
            }
            x += 1;
        }
    }

    fn draw_line(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, c: u8, thick: bool) {
        let dx = (x1 - x0).abs();
        let dy = -(y1 - y0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        let mut x = x0;
        let mut y = y0;
        loop {
            self.set(x, y, c);
            if thick {
                self.set(x, y + 1, c);
                self.set(x + 1, y, c);
            }
            if x == x1 && y == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x += sx;
            }
            if e2 <= dx {
                err += dx;
                y += sy;
            }
        }
    }

    fn fill_circle(&mut self, cx: i32, cy: i32, r: i32, c: u8) {
        for dy in -r..=r {
            for dx in -r..=r {
                if dx * dx + dy * dy <= r * r {
                    self.set(cx + dx, cy + dy, c);
                }
            }
        }
    }

    fn draw_text(&mut self, mut x: i32, y: i32, text: &str, c: u8, scale: i32) {
        for ch in text.chars() {
            let g = glyph_5x7(ch.to_ascii_uppercase());
            for (row, bits) in g.iter().enumerate() {
                for col in 0..5 {
                    if (bits >> (4 - col)) & 1 == 1 {
                        let px = x + col * scale;
                        let py = y + (row as i32) * scale;
                        self.fill_rect(px, py, px + scale - 1, py + scale - 1, c);
                    }
                }
            }
            x += 6 * scale;
        }
    }
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0E],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x0C, 0x04, 0x08],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '|' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        _ => [0x00; 7],
    }
}

fn fmt_num_commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Renders a crisp 640×260 dark-theme indexed PNG showing a node's recent PPS time series.
pub fn render_pps_chart_png(
    agent_id: &str,
    region: &str,
    current_pps: u64,
    peak_pps: u64,
    under_attack: bool,
    history: &[PpsSample],
) -> Vec<u8> {
    let mut c = Canvas::new(WIDTH, HEIGHT, C_BG);
    // Card background & border
    c.fill_rect(10, 10, 629, 249, C_PANEL);
    c.rect_outline(10, 10, 629, 249, C_BORDER);

    // Header
    let title = if region.trim().is_empty() {
        format!("PPS: {}", agent_id.to_ascii_uppercase())
    } else {
        format!(
            "PPS: {} ({})",
            agent_id.to_ascii_uppercase(),
            region.to_ascii_uppercase()
        )
    };
    c.draw_text(24, 22, &title, C_TEXT, 2);

    // Status pill
    let (badge_txt, badge_fg, badge_bg) = if under_attack {
        ("UNDER ATTACK", C_ROSE, C_ROSE_FILL)
    } else {
        ("LIVE CHART", C_TEAL, C_TEAL_FILL)
    };
    let bw = (badge_txt.len() as i32) * 6 + 16;
    let bx0 = 615 - bw;
    c.fill_rect(bx0, 20, 615, 38, badge_bg);
    c.rect_outline(bx0, 20, 615, 38, badge_fg);
    c.draw_text(bx0 + 8, 26, badge_txt, badge_fg, 1);

    // Sub-header KPIs
    let sub = format!(
        "NOW: {} PPS   PEAK: {} PPS",
        fmt_num_commas(current_pps),
        fmt_num_commas(peak_pps)
    );
    c.draw_text(24, 46, &sub, if under_attack { C_AMBER } else { C_SKY }, 1);

    // Plot area
    let pl: i32 = 76;
    let pr: i32 = 612;
    let pt: i32 = 68;
    let pb: i32 = 222;
    let pw = pr - pl;
    let ph = pb - pt;

    let mut max_v = current_pps.max(peak_pps).max(10);
    for s in history {
        if s.pps > max_v {
            max_v = s.pps;
        }
    }
    let scale_max = ((max_v as f64) * 1.15).ceil() as u64;

    // Gridlines + Y-axis labels
    for i in 0..=4 {
        let frac = i as f64 / 4.0;
        let y = pb - ((frac * ph as f64).round() as i32);
        if i == 0 {
            c.fill_rect(pl, y, pr, y, C_BORDER);
        } else {
            c.dashed_hline(pl, pr, y, C_GRID);
        }
        let val = ((scale_max as f64) * frac).round() as u64;
        let lbl = fmt_num_commas(val);
        let lx = (pl - 8 - (lbl.len() as i32) * 6).max(16);
        c.draw_text(lx, y - 3, &lbl, C_MUTED, 1);
    }

    let line_color = if under_attack { C_ROSE } else { C_TEAL };
    let fill_color = if under_attack {
        C_ROSE_FILL
    } else {
        C_TEAL_FILL
    };

    // Plot series
    let points: Vec<(i32, i32, bool)> = if history.len() >= 2 {
        history
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let x = pl + ((i as f64 / (history.len() - 1) as f64) * pw as f64).round() as i32;
                let ratio = (s.pps as f64 / scale_max.max(1) as f64).clamp(0.0, 1.0);
                let y = pb - (ratio * ph as f64).round() as i32;
                (x, y, s.under_attack)
            })
            .collect()
    } else {
        let ratio = (current_pps as f64 / scale_max.max(1) as f64).clamp(0.0, 1.0);
        let y = pb - (ratio * ph as f64).round() as i32;
        vec![(pl, y, under_attack), (pr, y, under_attack)]
    };

    // Area fill under polyline
    for win in points.windows(2) {
        let (x0, y0, _) = win[0];
        let (x1, y1, _) = win[1];
        let span = (x1 - x0).max(1);
        for x in x0..=x1 {
            let t = (x - x0) as f64 / span as f64;
            let y_top = (y0 as f64 + t * (y1 - y0) as f64).round() as i32;
            c.fill_rect(x, y_top, x, pb - 1, fill_color);
        }
    }

    // Thick polyline + DDoS spike markers
    for win in points.windows(2) {
        let (x0, y0, a0) = win[0];
        let (x1, y1, a1) = win[1];
        let seg_col = if a0 || a1 { C_ROSE } else { line_color };
        c.draw_line(x0, y0, x1, y1, seg_col, true);
    }
    for (x, y, spike) in &points {
        if *spike {
            c.fill_circle(*x, *y, 3, C_ROSE);
        }
    }

    // X-axis timestamps
    if let (Some(first), Some(last)) = (history.first(), history.last()) {
        let t0 = first.ts.format("%H:%M:%S UTC").to_string();
        let t1 = last.ts.format("%H:%M:%S UTC").to_string();
        c.draw_text(pl, pb + 10, &t0, C_MUTED, 1);
        let t1x = pr - (t1.len() as i32) * 6;
        c.draw_text(t1x, pb + 10, &t1, C_MUTED, 1);
    } else {
        c.draw_text(pl, pb + 10, "OBWG ATTACK ANALYZER", C_MUTED, 1);
    }

    encode_indexed_png(WIDTH as u32, HEIGHT as u32, PALETTE, &c.px)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn write_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc_buf = Vec::with_capacity(4 + data.len());
    crc_buf.extend_from_slice(tag);
    crc_buf.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_buf).to_be_bytes());
}

fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut z = Vec::with_capacity(raw.len() + 64);
    z.push(0x78); // CMF: DEFLATE, 32K window
    z.push(0x01); // FLG: no dict, check bits ok
    let mut offset = 0usize;
    while offset < raw.len() || raw.is_empty() {
        let end = (offset + 65_535).min(raw.len());
        let block = &raw[offset..end];
        let is_final = end == raw.len();
        z.push(if is_final { 0x01 } else { 0x00 });
        let len = block.len() as u16;
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(!len).to_le_bytes());
        z.extend_from_slice(block);
        offset = end;
        if is_final {
            break;
        }
    }
    z.extend_from_slice(&adler32(raw).to_be_bytes());
    z
}

fn encode_indexed_png(w: u32, h: u32, palette: &[[u8; 3]], pixels: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity((w as usize + 1) * h as usize);
    for y in 0..(h as usize) {
        raw.push(0); // filter type 0 (None)
        let row_start = y * w as usize;
        raw.extend_from_slice(&pixels[row_start..row_start + w as usize]);
    }

    let mut out = Vec::with_capacity(raw.len() + 256);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(3); // color type: indexed
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_chunk(&mut out, b"IHDR", &ihdr);

    let mut plte = Vec::with_capacity(palette.len() * 3);
    for rgb in palette {
        plte.extend_from_slice(rgb);
    }
    write_chunk(&mut out, b"PLTE", &plte);

    let idat = zlib_stored(&raw);
    write_chunk(&mut out, b"IDAT", &idat);
    write_chunk(&mut out, b"IEND", &[]);
    out
}
