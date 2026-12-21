//! Screenshots: the screen's pixels ([`Frame`]), the model's view of them
//! ([`Shot`], scaled down to the model's display size and encoded), and
//! the mapping between the two spaces ([`Scale`]).
//!
//! The model always sees the same display size (1280×800 by default):
//! the screen is scaled to fit it, keeping its shape, with black bars if
//! the shapes differ. Its coordinates are mapped back to the screen's.
//!
//! ```
//! use cloak_computer::{Point, Scale};
//!
//! // A 2560×1600 screen shown to the model as 1280×800: half size.
//! let s = Scale::fit((2560, 1600), (1280, 800));
//! assert_eq!(s.to_screen(Point::new(100, 50)), Point::new(200, 100));
//! assert_eq!(s.to_model(Point::new(200, 100)), Point::new(100, 50));
//!
//! // A 1920×1080 screen in 1280×800: 1280×720, with bars of 40 pixels
//! // above and below.
//! let s = Scale::fit((1920, 1080), (1280, 800));
//! assert_eq!(s.to_screen(Point::new(0, 40)), Point::new(0, 0));
//! assert_eq!(s.to_screen(Point::new(0, 0)), Point::new(0, 0)); // a bar: clamped
//! ```

use std::io::Cursor;

use image::{ImageEncoder, RgbImage, codecs::jpeg::JpegEncoder, codecs::png::PngEncoder};

use crate::action::Point;

/// The display size models are shown by default (what computer-use
/// models are tuned for).
pub const DEFAULT_SIZE: (u32, u32) = (1280, 800);
/// The biggest display size a model may be shown.
pub const MAX_SIZE: (u32, u32) = (1920, 1200);

/// The screen's pixels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Width, in pixels.
    pub width: u32,
    /// Height.
    pub height: u32,
    /// RGB, three bytes a pixel, row by row.
    pub rgb: Vec<u8>,
}

impl Frame {
    /// A frame of one colour.
    pub fn solid(width: u32, height: u32, rgb: [u8; 3]) -> Frame {
        Frame {
            width,
            height,
            rgb: rgb
                .iter()
                .copied()
                .cycle()
                .take((width * height * 3) as usize)
                .collect(),
        }
    }

    /// As an image.
    pub fn image(&self) -> Result<RgbImage, String> {
        RgbImage::from_raw(self.width, self.height, self.rgb.clone())
            .ok_or_else(|| "a screenshot of the wrong size".to_string())
    }

    /// From an encoded image (PNG, JPEG).
    pub fn decode(bytes: &[u8]) -> Result<Frame, String> {
        let img = image::load_from_memory(bytes)
            .map_err(|e| format!("reading a screenshot: {e}"))?
            .to_rgb8();
        Ok(Frame {
            width: img.width(),
            height: img.height(),
            rgb: img.into_raw(),
        })
    }

    /// The pixel at a point (black outside).
    pub fn pixel(&self, p: Point) -> [u8; 3] {
        if p.x < 0 || p.y < 0 || p.x as u32 >= self.width || p.y as u32 >= self.height {
            return [0, 0, 0];
        }
        let i = ((p.y as u32 * self.width + p.x as u32) * 3) as usize;
        [self.rgb[i], self.rgb[i + 1], self.rgb[i + 2]]
    }
}

/// How screenshots are encoded for the model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Format {
    /// Lossless: text stays sharp.
    #[default]
    Png,
    /// Smaller, at this quality (1 to 100).
    Jpeg(u8),
}

/// What the model is shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shot {
    /// `image/png` or `image/jpeg`.
    pub media_type: &'static str,
    /// The encoded image (pixels only: no metadata is written).
    pub data: Vec<u8>,
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
}

impl Shot {
    /// The image as base64.
    pub fn base64(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(&self.data)
    }

    /// Encodes an image.
    pub fn encode(img: &RgbImage, format: Format) -> Result<Shot, String> {
        let mut data = Vec::new();
        let (w, h) = img.dimensions();
        let media_type = match format {
            Format::Png => {
                PngEncoder::new(Cursor::new(&mut data))
                    .write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
                    .map_err(|e| format!("encoding a screenshot: {e}"))?;
                "image/png"
            }
            Format::Jpeg(q) => {
                JpegEncoder::new_with_quality(Cursor::new(&mut data), q.clamp(1, 100))
                    .write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgb8)
                    .map_err(|e| format!("encoding a screenshot: {e}"))?;
                "image/jpeg"
            }
        };
        Ok(Shot {
            media_type,
            data,
            width: w,
            height: h,
        })
    }
}

/// The size that fits `(w, h)` inside `max`, keeping its shape (never
/// bigger than it was).
pub fn fit_within((w, h): (u32, u32), (mw, mh): (u32, u32)) -> (u32, u32) {
    if w == 0 || h == 0 {
        return (mw.max(1), mh.max(1));
    }
    let f = (mw as f64 / w as f64).min(mh as f64 / h as f64).min(1.0);
    (
        ((w as f64 * f).round() as u32).max(1),
        ((h as f64 * f).round() as u32).max(1),
    )
}

/// Between the screen's pixels and the model's.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Scale {
    /// The screen's size.
    pub screen: (u32, u32),
    /// The model's display size.
    pub model: (u32, u32),
    /// Model pixels per screen pixel.
    factor: f64,
    /// Where the screen's picture starts in the model's (the bars).
    offset: (u32, u32),
    /// The picture's size in the model's space.
    inner: (u32, u32),
}

impl Scale {
    /// The screen `screen` shown in a display of `model`, keeping its
    /// shape (scaled down or up to fill one side, bars on the other).
    pub fn fit(screen: (u32, u32), model: (u32, u32)) -> Scale {
        let (sw, sh) = (screen.0.max(1), screen.1.max(1));
        let (mw, mh) = (model.0.max(1), model.1.max(1));
        let factor = (mw as f64 / sw as f64).min(mh as f64 / sh as f64);
        let inner = (
            ((sw as f64 * factor).round() as u32).clamp(1, mw),
            ((sh as f64 * factor).round() as u32).clamp(1, mh),
        );
        Scale {
            screen: (sw, sh),
            model: (mw, mh),
            factor,
            offset: ((mw - inner.0) / 2, (mh - inner.1) / 2),
            inner,
        }
    }

    /// No scaling: the model sees the screen as it is.
    pub fn identity(size: (u32, u32)) -> Scale {
        Scale::fit(size, size)
    }

    /// Whether it changes nothing.
    pub fn is_identity(&self) -> bool {
        self.screen == self.model
    }

    /// A point the model gave, on the screen (clamped to it: a point on a
    /// bar goes to the nearest edge).
    pub fn to_screen(&self, p: Point) -> Point {
        let x = (p.x as f64 - self.offset.0 as f64) / self.factor;
        let y = (p.y as f64 - self.offset.1 as f64) / self.factor;
        Point::new(
            (x.round() as i64).clamp(0, self.screen.0 as i64 - 1) as i32,
            (y.round() as i64).clamp(0, self.screen.1 as i64 - 1) as i32,
        )
    }

    /// A point on the screen, as the model sees it.
    pub fn to_model(&self, p: Point) -> Point {
        let x = p.x as f64 * self.factor + self.offset.0 as f64;
        let y = p.y as f64 * self.factor + self.offset.1 as f64;
        Point::new(
            (x.round() as i64).clamp(0, self.model.0 as i64 - 1) as i32,
            (y.round() as i64).clamp(0, self.model.1 as i64 - 1) as i32,
        )
    }

    /// Whether the model's point is outside its display.
    pub fn outside(&self, p: Point) -> bool {
        p.x < 0 || p.y < 0 || p.x as u32 >= self.model.0 || p.y as u32 >= self.model.1
    }

    /// The model's view of `frame` (which must be the screen's size;
    /// another size is fitted the same way).
    pub fn render(&self, frame: &Frame, format: Format) -> Result<Shot, String> {
        let img = frame.image()?;
        let fitted = if (frame.width, frame.height) == self.screen {
            *self
        } else {
            Scale::fit((frame.width, frame.height), self.model)
        };
        let scaled = if fitted.inner == (frame.width, frame.height) {
            img
        } else {
            image::imageops::resize(
                &img,
                fitted.inner.0,
                fitted.inner.1,
                image::imageops::FilterType::Triangle,
            )
        };
        let out = if fitted.inner == fitted.model {
            scaled
        } else {
            let mut canvas = RgbImage::new(fitted.model.0, fitted.model.1);
            image::imageops::overlay(
                &mut canvas,
                &scaled,
                fitted.offset.0 as i64,
                fitted.offset.1 as i64,
            );
            canvas
        };
        Shot::encode(&out, format)
    }

    /// A region (in the model's space) of `frame`, at the screen's full
    /// resolution, scaled down only to fit the model's display.
    pub fn zoom(
        &self,
        frame: &Frame,
        from: Point,
        to: Point,
        format: Format,
    ) -> Result<Shot, String> {
        let a = self.to_screen(from);
        let b = self.to_screen(to);
        let (x0, y0) = (a.x.min(b.x).max(0) as u32, a.y.min(b.y).max(0) as u32);
        let (x1, y1) = (
            (a.x.max(b.x) as u32 + 1).min(frame.width),
            (a.y.max(b.y) as u32 + 1).min(frame.height),
        );
        if x1 <= x0 || y1 <= y0 {
            return Err("the region is empty".into());
        }
        let img = frame.image()?;
        let crop = image::imageops::crop_imm(&img, x0, y0, x1 - x0, y1 - y0).to_image();
        let (w, h) = fit_within(crop.dimensions(), self.model);
        let out = if (w, h) == crop.dimensions() {
            crop
        } else {
            image::imageops::resize(&crop, w, h, image::imageops::FilterType::Triangle)
        };
        Shot::encode(&out, format)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fits_keep_the_shape() {
        assert_eq!(fit_within((2560, 1440), (1280, 800)), (1280, 720));
        assert_eq!(fit_within((800, 600), (1280, 800)), (800, 600));
        assert_eq!(fit_within((1000, 4000), (1280, 800)), (200, 800));
    }

    #[test]
    fn identity_maps_points_to_themselves() {
        let s = Scale::identity((1280, 800));
        assert!(s.is_identity());
        for p in [
            Point::new(0, 0),
            Point::new(1279, 799),
            Point::new(640, 400),
        ] {
            assert_eq!(s.to_screen(p), p);
            assert_eq!(s.to_model(p), p);
        }
        // Off the display: clamped.
        assert_eq!(s.to_screen(Point::new(-5, 900)), Point::new(0, 799));
        assert!(s.outside(Point::new(1280, 0)));
    }

    #[test]
    fn round_trips_within_a_pixel() {
        for screen in [(3840, 2160), (1366, 768), (1920, 1200), (800, 600)] {
            let s = Scale::fit(screen, (1280, 800));
            for (x, y) in [(0, 0), (10, 10), (500, 300), (screen.0 - 1, screen.1 - 1)] {
                let p = Point::new(x as i32, y as i32);
                let back = s.to_screen(s.to_model(p));
                let tol = (1.0 / s.factor).ceil() as i32;
                assert!(
                    (back.x - p.x).abs() <= tol && (back.y - p.y).abs() <= tol,
                    "{screen:?} {p:?} -> {back:?}"
                );
            }
        }
    }

    #[test]
    fn renders_with_bars() {
        // A white 1920×1080 screen in 1280×800: bars of 40 rows.
        let f = Frame::solid(1920, 1080, [255, 255, 255]);
        let s = Scale::fit((1920, 1080), (1280, 800));
        let shot = s.render(&f, Format::Png).unwrap();
        assert_eq!((shot.width, shot.height), (1280, 800));
        let back = Frame::decode(&shot.data).unwrap();
        assert_eq!(back.pixel(Point::new(640, 10)), [0, 0, 0]);
        assert_eq!(back.pixel(Point::new(640, 400)), [255, 255, 255]);
        assert_eq!(back.pixel(Point::new(640, 790)), [0, 0, 0]);
        let j = s.render(&f, Format::Jpeg(80)).unwrap();
        assert_eq!(j.media_type, "image/jpeg");
    }

    #[test]
    fn zoom_is_full_resolution() {
        let mut f = Frame::solid(2560, 1600, [0, 0, 255]);
        // A red pixel at (1000, 1000) on the screen: (500, 500) for the model.
        let i = ((1000 * 2560 + 1000) * 3) as usize;
        f.rgb[i..i + 3].copy_from_slice(&[255, 0, 0]);
        let s = Scale::fit((2560, 1600), (1280, 800));
        let z = s
            .zoom(&f, Point::new(490, 490), Point::new(510, 510), Format::Png)
            .unwrap();
        // 20 model pixels are 41 screen pixels, shown as they are.
        assert_eq!((z.width, z.height), (41, 41));
        let back = Frame::decode(&z.data).unwrap();
        assert_eq!(back.pixel(Point::new(20, 20)), [255, 0, 0]);
    }
}
