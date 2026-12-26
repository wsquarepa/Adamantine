//! Embedded icons and typefaces for the desktop app.

use std::borrow::Cow;

use gpui::{App, AssetSource, Result, SharedString};

// The icons the toolkit's default bundle leaves out.
gpui_kit_assets::icon_assets!(
    ExtraIcons,
    [
        Brain,
        CodeXml,
        Download,
        GitFork,
        GripVertical,
        Image,
        KeyRound,
        LibraryBig,
        MessageSquare,
        Paperclip,
        Pencil,
        Regex,
        RotateCcw,
        SkipForward,
        SlidersHorizontal,
        StepForward,
        Trash,
        Upload,
        UserRound,
        UserX,
        Users
    ]
);

const NOTO_SANS: [&[u8]; 5] = [
    include_bytes!("../assets/fonts/NotoSans-Regular.ttf"),
    include_bytes!("../assets/fonts/NotoSans-Italic.ttf"),
    include_bytes!("../assets/fonts/NotoSans-Medium.ttf"),
    include_bytes!("../assets/fonts/NotoSans-SemiBold.ttf"),
    include_bytes!("../assets/fonts/NotoSans-Bold.ttf"),
];

/// Registers the bundled typeface with GPUI. Returns an error if the platform rejects the fonts.
pub(crate) fn register_fonts(cx: &App) -> Result<()> {
    cx.text_system()
        .add_fonts(NOTO_SANS.map(Cow::Borrowed).to_vec())
        .map_err(|error| error.context("failed to register the bundled Noto Sans fonts"))
}

/// The toolkit's default icons and the extra icons the app uses.
pub struct AppAssets;

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        match ExtraIcons.load(path)? {
            Some(icon) => Ok(Some(icon)),
            None => gpui_kit_assets::Assets.load(path),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut listed = ExtraIcons.list(path)?;
        listed.extend(gpui_kit_assets::Assets.list(path)?);
        Ok(listed)
    }
}

#[cfg(test)]
mod tests {
    use gpui::AssetSource as _;
    use gpui_kit_assets::IconName;

    use super::AppAssets;

    #[test]
    fn the_toolkits_icons_and_the_apps_own_are_drawn() {
        for icon in [
            IconName::Settings,
            IconName::Close,
            IconName::Paperclip,
            IconName::FileText,
            IconName::ArrowLeft,
            IconName::ChevronDown,
            IconName::ChevronUp,
            IconName::GripVertical,
            IconName::Brain,
            IconName::Search,
            IconName::PanelLeft,
            IconName::PanelLeftOpen,
            IconName::LibraryBig,
            IconName::Plus,
            IconName::SlidersHorizontal,
            IconName::UserRound,
            IconName::Users,
            IconName::ArrowUp,
            IconName::Check,
            IconName::Copy,
            IconName::Pencil,
            IconName::Image,
            IconName::Trash,
            IconName::TriangleAlert,
            IconName::ArrowRight,
            IconName::BookOpen,
            IconName::Download,
            IconName::Upload,
            IconName::GitFork,
            IconName::CodeXml,
            IconName::RotateCw,
            IconName::RefreshCw,
            IconName::ChevronLeft,
            IconName::ChevronRight,
            IconName::KeyRound,
            IconName::MessageSquare,
            IconName::Regex,
            IconName::RotateCcw,
            IconName::SkipForward,
            IconName::SquareTerminal,
            IconName::StepForward,
            IconName::UserX,
        ] {
            let path = icon.path();
            let loaded = AppAssets.load(&path).expect("the icon is bundled");
            assert!(loaded.is_some_and(|svg| !svg.is_empty()), "{path}");
        }
    }
}
