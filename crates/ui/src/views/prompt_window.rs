//! The prompt window: a small window of its own that opens when a connection waits for an answer, whether or not the
//! main window is open, with the prompts of every node in one queue ("1 of 3"). Each is a [`PromptCard`].
//!
//! It is an ordinary window, placed and sized by the window manager as it places others (`app_id`
//! `snitchhiker-prompt`, for its rules: a tiling one can be told to float it); what doesn't fit scrolls. It doesn't ask
//! for the keyboard, and its answers arm only once it has been focused for a moment and take Alt with their keys, so
//! typing meant for another window can't answer a prompt that just appeared, even where it is given the keyboard.

use std::sync::mpsc;

use gpui::{
    AppContext as _, Bounds, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, SharedString, StatefulInteractiveElement as _, Styled as _, Window,
    WindowBounds, WindowKind, WindowOptions, div, prelude::FluentBuilder as _, px, size,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::{ActiveTheme as _, Disableable as _, Root, Sizable as _, h_flex, v_flex};

use crate::backend::Request;
use crate::model::Model;
use crate::views::ask::PromptCard;

/// A node whose prompts the window shows.
#[derive(Clone)]
pub struct Source {
    pub name: SharedString,
    pub model: Entity<Model>,
    pub requests: mpsc::Sender<Request>,
}

/// A prompt in the queue: its node (its model, as nodes come and go) and id.
pub type Key = (gpui::EntityId, u64);

pub struct PromptWindow {
    sources: Vec<Source>,
    /// The prompts waiting, oldest first, each with its card.
    cards: Vec<(Key, Entity<PromptCard>)>,
    /// The prompt shown.
    current: Option<Key>,
}

/// The window's size at first: room for a card with its fields on one line, below a title bar of its own. It can be
/// resized; what doesn't fit scrolls.
const WIDTH: f32 = 660.;
const HEIGHT: f32 = 374.;

const TITLE: &str = "Snitchhiker: a connection waits";

/// Opens the prompt window for `sources`' prompts: an ordinary window, placed by the window manager. What was chosen in
/// `previous`, which it is to replace, is kept.
pub fn open(
    sources: Vec<Source>,
    previous: Option<gpui::WindowHandle<Root>>,
    cx: &mut gpui::App,
) -> Option<gpui::WindowHandle<Root>> {
    let previous = previous
        .and_then(|window| window.read(cx).ok())
        .and_then(|root| root.view().clone().downcast::<PromptWindow>().ok());
    let options = WindowOptions {
        // Centred where the platform lets an app say (X11); on Wayland the compositor places it.
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
            None,
            size(px(WIDTH), px(HEIGHT)),
            cx,
        ))),
        window_min_size: Some(size(px(420.), px(260.))),
        titlebar: Some(gpui::TitlebarOptions {
            title: Some(TITLE.into()),
            ..gpui::TitlebarOptions::default()
        }),
        focus: false,
        kind: WindowKind::Normal,
        is_minimizable: false,
        app_id: Some("snitchhiker-prompt".to_owned()),
        ..WindowOptions::default()
    };
    cx.open_window(options, |window, cx| {
        let view = cx.new(|cx| PromptWindow::new(sources, previous.as_ref(), window, cx));
        cx.new(|cx| Root::new(view, window, cx))
    })
    .ok()
}

impl PromptWindow {
    fn new(
        sources: Vec<Source>,
        previous: Option<&Entity<Self>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        for source in &sources {
            cx.observe_in(&source.model, window, |this, _, window, cx| {
                this.sync(window, cx);
            })
            .detach();
        }
        let (cards, current) = previous.map_or_else(Default::default, |previous| {
            let previous = previous.read(cx);
            (previous.cards.clone(), previous.current)
        });
        for (_, card) in &cards {
            card.update(cx, |card, _| card.moved());
        }
        let mut this = Self {
            sources,
            cards,
            current,
        };
        this.sync(window, cx);
        this
    }

    /// Follows the nodes' prompts: cards for new ones, down with those answered; the window closes when none waits.
    fn sync(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut waiting: Vec<(Key, snitchhiker_proto::v1::Prompt)> = Vec::new();
        for source in &self.sources {
            for (id, prompt) in &source.model.read(cx).prompts {
                waiting.push(((source.model.entity_id(), *id), prompt.clone()));
            }
        }
        let before = self.cards.len();
        self.cards
            .retain(|(key, _)| waiting.iter().any(|(k, _)| k == key));
        let several = self.sources.len() > 1;
        for (key, prompt) in waiting {
            let Some(source) = self.sources.iter().find(|s| s.model.entity_id() == key.0) else {
                continue;
            };
            let node = several.then(|| source.name.clone());
            if let Some((_, card)) = self.cards.iter().find(|(k, _)| *k == key) {
                card.update(cx, |card, cx| {
                    card.set_node(node);
                    card.set_prompt(prompt, cx);
                });
                continue;
            }
            let requests = source.requests.clone();
            let card = cx.new(|cx| PromptCard::new(prompt, node, requests, cx));
            self.cards.push((key, card));
        }
        if self.cards.is_empty() {
            window.remove_window();
            return;
        }
        // The prompt shown stays while it waits; otherwise the oldest.
        if self
            .current
            .is_none_or(|current| !self.cards.iter().any(|(k, _)| *k == current))
        {
            self.show(self.cards.first().map(|(k, _)| *k), window, cx);
        }
        if self.cards.len() != before {
            cx.notify();
        }
    }

    fn show(&mut self, key: Option<Key>, window: &mut Window, cx: &mut Context<Self>) {
        self.current = key;
        if window.is_window_active()
            && let Some((_, card)) = self.cards.iter().find(|(k, _)| Some(*k) == key)
        {
            let handle = card.read(cx).focus_handle().clone();
            window.focus(&handle, cx);
        }
        cx.notify();
    }

    fn step(&mut self, by: isize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(at) = self
            .cards
            .iter()
            .position(|(k, _)| Some(*k) == self.current)
        else {
            return;
        };
        let next = at.saturating_add_signed(by).min(self.cards.len() - 1);
        self.show(self.cards.get(next).map(|(k, _)| *k), window, cx);
    }
}

impl Render for PromptWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let at = self
            .cards
            .iter()
            .position(|(k, _)| Some(*k) == self.current)
            .unwrap_or(0);
        let count = self.cards.len();
        let card = self.cards.get(at).map(|(_, card)| card.clone());
        v_flex()
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .children(crate::views::title_bar::title_bar(TITLE, window, cx))
            .child(
                div()
                    .id("prompt-window")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p_2()
                    .children(card),
            )
            .child(
                h_flex()
                    .px_3()
                    .py_1()
                    .gap_1()
                    .border_t_1()
                    .border_color(theme.border)
                    .child(
                        Button::new("prompt-later")
                            .xsmall()
                            .ghost()
                            .label("Later")
                            .tooltip("Close this window: the prompts wait in the app until they time out")
                            .on_click(|_, window, _| window.remove_window()),
                    )
                    .child(div().flex_1())
                    .when(count > 1, |bar| {
                        bar.child(
                            Button::new("prompt-previous")
                                .xsmall()
                                .ghost()
                                .icon(gpui_kit_assets::IconName::ChevronLeft)
                                .disabled(at == 0)
                                .on_click(cx.listener(|this, _, window, cx| this.step(-1, window, cx))),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(theme.muted_foreground)
                                .child(format!("{} of {count}", at + 1)),
                        )
                        .child(
                            Button::new("prompt-next")
                                .xsmall()
                                .ghost()
                                .icon(gpui_kit_assets::IconName::ChevronRight)
                                .disabled(at + 1 >= count)
                                .on_click(cx.listener(|this, _, window, cx| this.step(1, window, cx))),
                        )
                    }),
            )
    }
}
