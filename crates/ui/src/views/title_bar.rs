//! The title bar the app draws itself where the compositor leaves decorations to it (GNOME on Wayland): what moves and
//! closes its windows there. The resizable frame around it is [`gpui_component::Root`]'s.

use gpui::{
    AnyElement, App, Decorations, InteractiveElement as _, IntoElement as _, MouseButton,
    ParentElement as _, Styled as _, Window, div,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::{
    ActiveTheme as _, IconName, Sizable as _, TITLE_BAR_HEIGHT, TitleBar, h_flex,
    window_corner_radii,
};

/// A window's own title bar; none where the window manager is to draw one.
pub fn title_bar(title: &'static str, window: &Window, cx: &App) -> Option<AnyElement> {
    if !matches!(window.window_decorations(), Decorations::Client { .. }) {
        return None;
    }
    let title = div().text_sm().child(title);
    if window.is_minimizable() {
        return Some(TitleBar::new().child(title).into_any_element());
    }
    // The component's bar would have a minimize button all the same.
    let radii = window_corner_radii(window, cx);
    let bar = h_flex()
        .flex_none()
        .h(TITLE_BAR_HEIGHT)
        .pl_3()
        .pr_1()
        .rounded_tl(radii.top_left)
        .rounded_tr(radii.top_right)
        .border_b_1()
        .border_color(cx.theme().title_bar_border)
        .bg(cx.theme().title_bar)
        .child(
            h_flex()
                .flex_1()
                .h_full()
                .on_mouse_down(MouseButton::Left, |_, window, _| window.start_window_move())
                .child(title),
        )
        .child(
            Button::new("close-window")
                .small()
                .ghost()
                .icon(IconName::WindowClose)
                .on_click(|_, window, _| window.remove_window()),
        );
    Some(bar.into_any_element())
}
