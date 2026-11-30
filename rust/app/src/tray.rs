//! The tray icon (Windows only) and the icon image that the window shares with it.

/// What the user chose in the tray menu or with a double click.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    Quit,
}

/// A round blue icon with a white ring: `size` x `size` pixels, RGBA.
pub fn icon_rgba(size: u32) -> Vec<u8> {
    let mut pixels = Vec::with_capacity((size * size * 4) as usize);
    let center = (size as f32 - 1.0) / 2.0;
    let radius = size as f32 / 2.0;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt() / radius;
            let color = if dist > 1.0 {
                [0, 0, 0, 0]
            } else if (0.45..0.65).contains(&dist) {
                [255, 255, 255, 255]
            } else {
                [40, 110, 200, 255]
            };
            pixels.extend_from_slice(&color);
        }
    }
    pixels
}

#[cfg(windows)]
mod imp {
    use super::{icon_rgba, TrayAction};
    use crate::text;

    use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem};
    use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

    pub struct Tray {
        icon: TrayIcon,
        show: MenuId,
        quit: MenuId,
    }

    impl Tray {
        /// None if the system refuses the icon: the window works without it.
        pub fn new() -> Option<Self> {
            let show = MenuItem::new(text::TRAY_SHOW, true, None);
            let quit = MenuItem::new(text::TRAY_QUIT, true, None);
            let menu = Menu::new();
            menu.append(&show).ok()?;
            menu.append(&quit).ok()?;
            let image = Icon::from_rgba(icon_rgba(32), 32, 32).ok()?;
            let builder = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(false)
                .with_tooltip(text::TRAY_TITLE)
                .with_icon(image);
            let icon = builder.build().ok()?;
            Some(Self {
                icon,
                show: show.id().clone(),
                quit: quit.id().clone(),
            })
        }

        /// The choices the user made since the last call.
        pub fn poll(&self) -> Vec<TrayAction> {
            let mut actions = Vec::new();
            while let Ok(event) = MenuEvent::receiver().try_recv() {
                if event.id == self.show {
                    actions.push(TrayAction::Show);
                } else if event.id == self.quit {
                    actions.push(TrayAction::Quit);
                }
            }
            while let Ok(event) = TrayIconEvent::receiver().try_recv() {
                if matches!(event, TrayIconEvent::DoubleClick { .. }) {
                    actions.push(TrayAction::Show);
                }
            }
            actions
        }

        pub fn set_tooltip(&self, text: &str) {
            let _ = self.icon.set_tooltip(Some(text));
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::TrayAction;

    pub struct Tray;

    impl Tray {
        pub fn new() -> Option<Self> {
            None
        }

        pub fn poll(&self) -> Vec<TrayAction> {
            Vec::new()
        }

        pub fn set_tooltip(&self, _text: &str) {}
    }
}

pub use imp::Tray;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_icon_has_four_bytes_per_pixel() {
        assert_eq!(icon_rgba(32).len(), 32 * 32 * 4);
    }

    #[test]
    fn the_corner_is_clear_and_the_ring_is_white() {
        let pixels = icon_rgba(32);
        assert_eq!(pixels[3], 0);
        let ring = (32 * 16 + 24) * 4;
        let color = pixels[ring..ring + 4].to_vec();
        assert_eq!(color, vec![255, 255, 255, 255]);
    }

    #[test]
    fn the_center_is_blue() {
        let pixels = icon_rgba(32);
        let center = (32 * 16 + 16) * 4;
        assert_eq!(pixels[center + 2], 200);
    }
}
