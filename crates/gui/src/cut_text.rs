//! Finding out whether text that is clamped with an ellipsis was cut short, so that a view offers
//! a way to the rest only when there is one.

use gpui::{App, ElementId, IntoElement, SharedString, Styled as _, TextLayout, Window, canvas};

/// Whether the text of `layout` was cut short when last drawn, kept under `key`, and the
/// empty element that keeps that so.
pub(crate) fn kept_cut(
    key: ElementId,
    layout: TextLayout,
    text: SharedString,
    window: &mut Window,
    cx: &mut App,
) -> (bool, impl IntoElement + use<>) {
    let cut = window.use_keyed_state(key, cx, |_, _| false);
    let was_cut = *cut.read(cx);
    let watch = canvas(
        |_, _, _| {},
        move |_, (), window, _| {
            let is_cut = layout.text() != text.as_ref();
            if is_cut != was_cut {
                // The layout is only known while the frame is drawn, which no longer takes changes.
                window.on_next_frame(move |_, cx| {
                    cut.update(cx, |cut, cx| {
                        *cut = is_cut;
                        cx.notify();
                    });
                });
            }
        },
    )
    .absolute();
    (was_cut, watch)
}
