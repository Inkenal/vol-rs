//! Native desktop workbench for the existing command-line engine.
//!
//! Licensed under the Volatility Software License 1.0. See LICENSE.

mod app;
pub mod model;
mod theme;
pub mod worker;

pub use app::Workbench;

/// Open the desktop window. Analysis is performed by an isolated worker process.
pub fn run() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("vol-rs")
            .with_icon(app_icon())
            .with_inner_size([1400.0, 880.0])
            .with_min_inner_size([900.0, 620.0]),
        ..Default::default()
    };
    eframe::run_native(
        "vol-rs",
        options,
        Box::new(|cc| Ok(Box::new(app::Workbench::new(cc)))),
    )
}

/// Original, dependency-free V icon, rendered with antialiased edges.
fn app_icon() -> eframe::egui::IconData {
    const SIZE: u32 = 64;
    const SAMPLES: u32 = 4;
    let mut rgba = Vec::with_capacity((SIZE * SIZE * 4) as usize);
    for y in 0..SIZE {
        for x in 0..SIZE {
            let mut sum = [0_u32; 4];
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let px = x as f32 + (sx as f32 + 0.5) / SAMPLES as f32;
                    let py = y as f32 + (sy as f32 + 0.5) / SAMPLES as f32;
                    // Rounded square, with transparent outer corners.
                    let dx = (px - 32.0).abs() - 22.0;
                    let dy = (py - 32.0).abs() - 22.0;
                    let inside = dx.max(0.0).hypot(dy.max(0.0)) <= 9.0;
                    if !inside {
                        continue;
                    }
                    // The two strokes of a bold V, joined at the base.
                    let mark = (14.0..=49.0).contains(&py)
                        && ((px - (17.0 + (py - 14.0) * 15.0 / 35.0)).abs() <= 4.2
                            || (px - (47.0 - (py - 14.0) * 15.0 / 35.0)).abs() <= 4.2);
                    let rgb = if mark { [239_u32, 239, 239] } else { [32, 32, 32] };
                    for i in 0..3 {
                        sum[i] += rgb[i];
                    }
                    sum[3] += 255;
                }
            }
            let covered = sum[3] / 255;
            // IconData uses straight (not premultiplied) RGBA.
            for channel in &sum[..3] {
                rgba.push(if covered == 0 { 0 } else { (channel / covered) as u8 });
            }
            rgba.push((sum[3] / (SAMPLES * SAMPLES)) as u8);
        }
    }
    eframe::egui::IconData { rgba, width: SIZE, height: SIZE }
}
