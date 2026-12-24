//! A prompt to answer, as the prompt window and the Prompts page show it: who connects where, a countdown, the rule
//! to leave and four answers.
//!
//! The rule is put together from a row of fields (the program, the destination, the port, the user), each a menu of
//! its choices from narrowest to broadest, the narrowest chosen at first: a quick "Allow rule" leaves the narrowest
//! rule (the program: every version, this file, any program; the destination: the host, its domain, the address, its
//! network, anywhere). A container's or a VM's prompt offers the daemon's suggestions instead, which know their
//! identities.
//!
//! Interacting with a prompt (a pointer over it, a click) stops its countdown: the node is asked for more time, within
//! the limit it keeps, so choosing carefully never loses the answer. The answers arm only a moment after the window is
//! focused ([`Focus`]).

use std::net::IpAddr;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use gpui::{
    App, Context, FocusHandle, InteractiveElement as _, IntoElement, KeyBinding,
    ParentElement as _, Render, SharedString, StatefulInteractiveElement as _, Styled as _, Window,
    div, prelude::FluentBuilder as _, px, relative,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_component::tag::Tag;
use gpui_component::{ActiveTheme as _, Disableable as _, Icon, Sizable as _, h_flex, v_flex};
use snitchhiker_proto::v1;

use crate::backend::Request;
use crate::views::events::protocol;
use crate::views::prompts::Focus;

// With a modifier: the window may get the keyboard as it opens (a tiling compositor focuses new windows), and text
// typed for another window must not answer.
gpui::actions!(
    ask,
    [
        /// Alt+A: allow, leaving the rule shown.
        AllowRule,
        /// Alt+D: deny, leaving the rule shown.
        DenyRule,
        /// Alt+O: allow these connections once, leaving no rule.
        AllowOnce,
        /// Alt+R: reject these connections once, leaving no rule.
        RejectOnce,
    ]
);

/// Where a card's keys apply: while it has focus.
const KEYS: &str = "PromptCard";

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("alt-a", AllowRule, Some(KEYS)),
        KeyBinding::new("alt-d", DenyRule, Some(KEYS)),
        KeyBinding::new("alt-o", AllowOnce, Some(KEYS)),
        KeyBinding::new("alt-r", RejectOnce, Some(KEYS)),
    ]);
}

/// How long a rule lasts, as offered: the first is the default.
const DURATIONS: [(v1::Duration, &str); 4] = [
    (v1::Duration::Forever, "Forever"),
    (v1::Duration::HalfDay, "12 hours"),
    (v1::Duration::Hour, "1 hour"),
    (v1::Duration::UntilRestart, "Until restart"),
];

/// The time a prompt is given while someone interacts with it, and when it is asked for again.
const HOLD_FOR: Duration = Duration::from_secs(120);
const HOLD_AGAIN_UNDER: Duration = Duration::from_secs(60);

/// What one step of a field adds to the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Exe(String),
    Host(String),
    Net(String),
    Port(u32),
    Uid(u32),
    /// Nothing: any.
    Any,
}

/// One step of a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub label: String,
    pub part: Part,
    /// It lets more than this program or this destination through.
    pub broad: bool,
}

/// The fields of the rule, each with its steps, narrowest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fields {
    pub program: Vec<Step>,
    pub destination: Vec<Step>,
    pub port: Vec<Step>,
    pub user: Vec<Step>,
    pub protocol: String,
}

/// Which step of each field is chosen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Scope {
    pub program: usize,
    pub destination: usize,
    pub port: usize,
    pub user: usize,
}

/// Whether the rule's fields are offered for a prompt: on the host, where a program's path and its user say who it is.
#[must_use]
pub fn uses_fields(prompt: &v1::Prompt) -> bool {
    matches!(
        v1::Context::try_from(prompt.context),
        Ok(v1::Context::Host | v1::Context::Unspecified)
    )
}

/// The steps of the program: every version, this file, any program.
fn program_steps(prompt: &v1::Prompt) -> Vec<Step> {
    let name = if prompt.name.is_empty() {
        prompt.exe.rsplit('/').next().unwrap_or_default().to_owned()
    } else {
        prompt.name.clone()
    };
    let file = prompt.exe.rsplit('/').next().unwrap_or_default();
    let mut program = Vec::new();
    if !prompt.program.is_empty() && prompt.program != prompt.exe {
        program.push(Step {
            label: format!("{name}, any version"),
            part: Part::Exe(prompt.program.clone()),
            broad: false,
        });
    }
    if !prompt.exe.is_empty() {
        program.push(Step {
            label: if file == name {
                name.clone()
            } else {
                format!("{name} {file} only")
            },
            part: Part::Exe(prompt.exe.clone()),
            broad: false,
        });
    }
    program.push(Step {
        label: "any program".to_owned(),
        part: Part::Any,
        broad: true,
    });
    program
}

/// The steps of the destination: the host, its domain, the address, its network, anywhere.
fn destination_steps(prompt: &v1::Prompt) -> Vec<Step> {
    let address = snitchhiker_proto::convert::address_from(&prompt.address);
    let mut destination = Vec::new();
    if let Some(host) = prompt.hosts.first() {
        destination.push(Step {
            label: host.clone(),
            part: Part::Host(host.clone()),
            broad: false,
        });
        if let Some(domain) = snitchhiker_core::suggest::registrable_domain(host) {
            destination.push(Step {
                label: format!("*.{domain}"),
                part: Part::Host(format!("*.{domain}")),
                broad: true,
            });
        }
    }
    if let Some(address) = address {
        destination.push(Step {
            label: address.to_string(),
            part: Part::Net(address.to_string()),
            broad: false,
        });
        let network = match address {
            IpAddr::V4(v4) => ipnet::Ipv4Net::new(v4, 24).map(|n| ipnet::IpNet::V4(n.trunc())),
            IpAddr::V6(v6) => ipnet::Ipv6Net::new(v6, 64).map(|n| ipnet::IpNet::V6(n.trunc())),
        };
        if let Ok(network) = network {
            destination.push(Step {
                label: network.to_string(),
                part: Part::Net(network.to_string()),
                broad: true,
            });
        }
    }
    destination.push(Step {
        label: "anywhere".to_owned(),
        part: Part::Any,
        broad: true,
    });
    destination
}

/// The fields of the rule for a prompt.
#[must_use]
pub fn fields(prompt: &v1::Prompt) -> Fields {
    let program = program_steps(prompt);
    let destination = destination_steps(prompt);
    let mut port = Vec::new();
    if prompt.port != 0 {
        port.push(Step {
            label: format!("port {}", prompt.port),
            part: Part::Port(prompt.port),
            broad: false,
        });
    }
    port.push(Step {
        label: "any port".to_owned(),
        part: Part::Any,
        broad: false,
    });

    let mut user = Vec::new();
    if prompt.uid != u32::MAX {
        user.push(Step {
            label: if prompt.user.is_empty() {
                format!("uid {}", prompt.uid)
            } else {
                format!("as {}", prompt.user)
            },
            part: Part::Uid(prompt.uid),
            broad: false,
        });
    }
    user.push(Step {
        label: "any user".to_owned(),
        part: Part::Any,
        broad: false,
    });

    Fields {
        program,
        destination,
        port,
        user,
        protocol: protocol(u8::try_from(prompt.protocol).unwrap_or(0)).to_string(),
    }
}

impl Fields {
    fn steps(&self, scope: Scope) -> [Option<&Step>; 4] {
        [
            self.program.get(scope.program),
            self.destination.get(scope.destination),
            self.port.get(scope.port),
            self.user.get(scope.user),
        ]
    }

    /// The rule's conditions for the steps chosen.
    #[must_use]
    pub fn conditions(&self, scope: Scope) -> v1::Conditions {
        let mut conditions = v1::Conditions {
            protocol: vec![self.protocol.clone()],
            ..v1::Conditions::default()
        };
        for step in self.steps(scope).into_iter().flatten() {
            match &step.part {
                Part::Exe(exe) => conditions.exe.push(exe.clone()),
                Part::Host(host) => conditions.host.push(host.clone()),
                Part::Net(net) => conditions.net.push(net.clone()),
                Part::Port(port) => conditions.port.push(port.to_string()),
                Part::Uid(uid) => conditions.uid.push(*uid),
                Part::Any => {}
            }
        }
        conditions
    }

    /// Whether the steps chosen name neither a program nor a destination: a rule for everything, never made from a
    /// prompt.
    #[must_use]
    pub fn everything(&self, scope: Scope) -> bool {
        let [program, destination, ..] = self.steps(scope);
        program.is_none_or(|s| s.part == Part::Any)
            && destination.is_none_or(|s| s.part == Part::Any)
    }
}

/// The time left to answer, from Unix ms.
fn left(prompt: &v1::Prompt, now_ms: u64) -> Duration {
    Duration::from_millis(prompt.expires_ms.saturating_sub(now_ms))
}

/// `0:42`.
fn clock(left: Duration) -> String {
    let seconds = left.as_secs();
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

/// A prompt to answer: its own choices, countdown and keys.
pub struct PromptCard {
    prompt: v1::Prompt,
    /// The node it comes from, when there are several.
    node: Option<SharedString>,
    requests: mpsc::Sender<Request>,
    fields: Fields,
    scope: Scope,
    /// The daemon's suggestion chosen, for a prompt without fields.
    suggestion: usize,
    duration: usize,
    shown: Instant,
    focus: Focus,
    focus_handle: FocusHandle,
    /// Since someone interacts with it: its countdown is held.
    held: bool,
    /// When more time was last asked for.
    asked: Option<Instant>,
    /// Answered: waiting for the node to say so.
    answered: bool,
}

impl PromptCard {
    pub fn new(
        prompt: v1::Prompt,
        node: Option<SharedString>,
        requests: mpsc::Sender<Request>,
        cx: &mut Context<Self>,
    ) -> Self {
        // The countdown ticks while the card exists.
        cx.spawn(async move |card, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(250))
                    .await;
                if card.update(cx, |_, cx| cx.notify()).is_err() {
                    break;
                }
            }
        })
        .detach();
        Self {
            fields: fields(&prompt),
            prompt,
            node,
            requests,
            scope: Scope::default(),
            suggestion: 0,
            duration: 0,
            shown: Instant::now(),
            focus: Focus::default(),
            focus_handle: cx.focus_handle(),
            held: false,
            asked: None,
            answered: false,
        }
    }

    /// In another window than before, with what was chosen: not armed until it has been seen there.
    pub fn moved(&mut self) {
        self.shown = Instant::now();
        self.focus = Focus::default();
    }

    /// Names the node it comes from, when there are several.
    pub fn set_node(&mut self, node: Option<SharedString>) {
        self.node = node;
    }

    /// The prompt as the node sends it again (another version joined, more time given).
    pub fn set_prompt(&mut self, prompt: v1::Prompt, cx: &mut Context<Self>) {
        if prompt != self.prompt {
            let fields = fields(&prompt);
            if fields != self.fields {
                self.fields = fields;
            }
            self.prompt = prompt;
            cx.notify();
        }
    }

    #[must_use]
    pub fn focus_handle(&self) -> &FocusHandle {
        &self.focus_handle
    }

    /// Someone interacts with it: the countdown is held, asking the node for more time when it runs low.
    fn hold(&mut self, cx: &mut Context<Self>) {
        if self.answered {
            return;
        }
        let now = crate::views::rules::now_ms();
        let low = left(&self.prompt, now) < HOLD_AGAIN_UNDER;
        let recently = self
            .asked
            .is_some_and(|at| at.elapsed() < Duration::from_secs(5));
        if (!self.held || low) && !recently {
            let _ = self.requests.send(Request::ExtendPrompt {
                id: self.prompt.id,
                until_ms: now + u64::try_from(HOLD_FOR.as_millis()).unwrap_or(0),
            });
            self.asked = Some(Instant::now());
        }
        if !self.held {
            self.held = true;
            cx.notify();
        }
    }

    fn answer(
        &mut self,
        action: v1::Action,
        rule: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.answered || !self.focus.armed(self.shown, window) {
            return;
        }
        let fields = uses_fields(&self.prompt);
        if rule && fields && self.fields.everything(self.scope) {
            return;
        }
        let duration = if rule {
            DURATIONS
                .get(self.duration)
                .map_or(v1::Duration::Forever, |(d, _)| *d)
        } else {
            v1::Duration::Once
        };
        let _ = self.requests.send(Request::Answer {
            id: self.prompt.id,
            action,
            duration,
            suggestion: u32::try_from(self.suggestion).unwrap_or(0),
            conditions: (rule && fields).then(|| self.fields.conditions(self.scope)),
        });
        self.answered = true;
        cx.notify();
    }

    /// One field of the rule: its name, and a menu of its choices, narrowest first, with the one chosen checked.
    fn field(
        &self,
        key: &'static str,
        name: &'static str,
        steps: &[Step],
        chosen: usize,
        cx: &mut Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let step = steps.get(chosen)?;
        let theme = cx.theme().clone();
        let card = cx.entity();
        let choices: Vec<(String, bool)> =
            steps.iter().map(|s| (s.label.clone(), s.broad)).collect();
        let menu =
            move |mut menu: gpui_component::menu::PopupMenu, _: &mut Window, _: &mut Context<_>| {
                for (index, (label, broad)) in choices.iter().enumerate() {
                    let card = card.clone();
                    let label = if *broad {
                        format!("{label}  (broad)")
                    } else {
                        label.clone()
                    };
                    menu = menu.item(PopupMenuItem::new(label).checked(index == chosen).on_click(
                        move |_, _, cx| {
                            card.update(cx, |card, cx| {
                                let value = match key {
                                    "program" => &mut card.scope.program,
                                    "destination" => &mut card.scope.destination,
                                    "port" => &mut card.scope.port,
                                    _ => &mut card.scope.user,
                                };
                                *value = index;
                                card.hold(cx);
                                cx.notify();
                            });
                        },
                    ));
                }
                menu
            };
        let button = Button::new(SharedString::from(format!(
            "field-{key}-{}",
            self.prompt.id
        )))
        .small()
        .outline()
        .label(step.label.clone())
        .when(step.broad, |b| b.text_color(theme.warning));
        let button = if steps.len() > 1 {
            button
                .dropdown_caret(true)
                .dropdown_menu(menu)
                .into_any_element()
        } else {
            button.disabled(true).into_any_element()
        };
        Some(
            v_flex()
                .gap_0p5()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(name),
                )
                .child(button)
                .into_any_element(),
        )
    }

    /// The daemon's suggestions, for a prompt without fields (a container's, a VM's).
    fn suggestions(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let theme = cx.theme().clone();
        let id = self.prompt.id;
        v_flex()
            .gap_0p5()
            .children(
                self.prompt
                    .suggestions
                    .iter()
                    .enumerate()
                    .map(|(index, suggestion)| {
                        let selected = index == self.suggestion;
                        h_flex()
                            .id(SharedString::from(format!("suggestion-{id}-{index}")))
                            .gap_2()
                            .px_2()
                            .py_1()
                            .rounded(theme.radius)
                            .border_1()
                            .cursor_pointer()
                            .border_color(if selected {
                                theme.table_active_border
                            } else {
                                gpui::transparent_black()
                            })
                            .when(selected, |row| row.bg(theme.table_active))
                            .hover(|row| row.bg(theme.table_hover))
                            .on_click(cx.listener(move |card, _, _, cx| {
                                card.suggestion = index;
                                card.hold(cx);
                                cx.notify();
                            }))
                            .child(
                                Icon::new(if selected {
                                    gpui_kit_assets::IconName::CircleDot
                                } else {
                                    gpui_kit_assets::IconName::Circle
                                })
                                .small(),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .font_family(theme.mono_font_family.clone())
                                    .text_sm()
                                    .child(suggestion.label.clone()),
                            )
                            .when(suggestion.broad, |row| {
                                row.child(Tag::warning().small().child("broad"))
                            })
                    }),
            )
            .into_any_element()
    }

    /// The countdown: a bar and the time left, or that it is held.
    fn countdown(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let now = crate::views::rules::now_ms();
        let left = left(&self.prompt, now);
        let total = self
            .prompt
            .expires_ms
            .saturating_sub(self.prompt.created_ms)
            .max(1);
        #[expect(clippy::cast_precision_loss, reason = "a fraction for a bar")]
        let fraction = (left.as_millis() as f32 / total as f32).clamp(0., 1.);
        let urgent = left < Duration::from_secs(10) && !self.held;
        let theme = cx.theme().clone();
        h_flex()
            .gap_2()
            .child(
                div()
                    .flex_1()
                    .h(px(4.))
                    .rounded_full()
                    .bg(crate::theme::on_signal().opacity(0.25))
                    .child(
                        div()
                            .h_full()
                            .w(relative(fraction))
                            .rounded_full()
                            .bg(if urgent {
                                theme.danger
                            } else {
                                crate::theme::on_signal()
                            }),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .text_sm()
                    .font_family(theme.mono_font_family.clone())
                    .child(if self.held {
                        format!("held · {}", clock(left))
                    } else {
                        clock(left)
                    }),
            )
            .into_any_element()
    }

    /// The fields of the rule, in a row: each a menu.
    fn rule_fields(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let fields = self.fields.clone();
        h_flex()
            .gap_2()
            .flex_wrap()
            .items_end()
            .children(self.field(
                "program",
                "Program",
                &fields.program,
                self.scope.program,
                cx,
            ))
            .children(self.field(
                "destination",
                "To",
                &fields.destination,
                self.scope.destination,
                cx,
            ))
            .children(self.field("port", "Port", &fields.port, self.scope.port, cx))
            .children(self.field("user", "User", &fields.user, self.scope.user, cx))
            .into_any_element()
    }

    /// How long a rule lasts: a menu.
    fn durations(&self, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let card = cx.entity();
        let duration = DURATIONS.get(self.duration).map_or("Forever", |(_, l)| *l);
        Button::new(SharedString::from(format!("duration-{}", self.prompt.id)))
            .small()
            .ghost()
            .label(format!("Rules: {duration}"))
            .dropdown_menu(move |mut menu, _, _| {
                for (index, (_, label)) in DURATIONS.iter().enumerate() {
                    let card = card.clone();
                    menu = menu.item(PopupMenuItem::new(*label).on_click(move |_, _, cx| {
                        card.update(cx, |card, cx| {
                            card.duration = index;
                            card.hold(cx);
                            cx.notify();
                        });
                    }));
                }
                menu
            })
    }

    /// The four answers: a rule allowing or denying, or these connections once.
    fn answers(&self, armed: bool, everything: bool, cx: &mut Context<Self>) -> gpui::AnyElement {
        let id = self.prompt.id;
        let button = |key: &str, label: &'static str, shortcut: &'static str| {
            Button::new(SharedString::from(format!("{key}-{id}")))
                .label(label)
                .tooltip(shortcut)
                .disabled(!armed)
        };
        h_flex()
            .pt_1()
            .gap_2()
            .flex_wrap()
            .child(
                button("allow-rule", "Allow rule", "Alt+A")
                    .primary()
                    .when(everything, |b| b.disabled(true))
                    .on_click(cx.listener(|card, _, window, cx| {
                        card.answer(v1::Action::Allow, true, window, cx);
                    })),
            )
            .child(
                button("deny-rule", "Deny rule", "Alt+D")
                    .danger()
                    .when(everything, |b| b.disabled(true))
                    .on_click(cx.listener(|card, _, window, cx| {
                        card.answer(v1::Action::Deny, true, window, cx);
                    })),
            )
            .child(div().flex_1())
            .child(
                button("allow-once", "Allow once", "Alt+O")
                    .outline()
                    .on_click(cx.listener(|card, _, window, cx| {
                        card.answer(v1::Action::Allow, false, window, cx);
                    })),
            )
            .child(
                button("reject-once", "Reject once", "Alt+R")
                    .outline()
                    .on_click(cx.listener(|card, _, window, cx| {
                        card.answer(v1::Action::Reject, false, window, cx);
                    })),
            )
            .into_any_element()
    }

    fn header(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let theme = cx.theme().clone();
        let (what, _) = crate::views::prompts::summary(&self.prompt);
        let user = if self.prompt.user.is_empty() {
            format!("uid {}", self.prompt.uid)
        } else {
            self.prompt.user.clone()
        };
        let versions = self.prompt.exes.len();
        let detail = if self.prompt.exe.is_empty() {
            format!("an unknown program · {user}")
        } else if versions > 1 {
            format!(
                "{} · {user} · {versions} versions",
                self.prompt.program.trim_start_matches("glob:")
            )
        } else {
            format!("{} · {user}", self.prompt.exe)
        };
        v_flex()
            .gap_1()
            .px_4()
            .py_3()
            .bg(crate::theme::signal())
            .text_color(crate::theme::on_signal())
            .when_some(self.node.clone(), |header, node| {
                header.child(div().text_xs().child(node))
            })
            .child(
                div()
                    .text_lg()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .child(what),
            )
            .child(
                div()
                    .text_sm()
                    .overflow_hidden()
                    .text_ellipsis()
                    .font_family(theme.mono_font_family.clone())
                    .child(detail),
            )
            .when(self.prompt.exe_writable, |info| {
                info.child(
                    Tag::danger().child("Its executable is writable by a user other than root"),
                )
            })
            .when(
                self.prompt.container.as_ref().is_some_and(|c| c.net_admin),
                |info| {
                    info.child(
                        Tag::danger()
                            .child("Its container can change its own network (CAP_NET_ADMIN)"),
                    )
                },
            )
            .child(self.countdown(cx))
            .into_any_element()
    }
}

impl Render for PromptCard {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.focus.update(window);
        let armed = !self.answered && self.focus.armed(self.shown, window);
        let theme = cx.theme().clone();
        let fields = uses_fields(&self.prompt);
        let everything = fields && self.fields.everything(self.scope);
        let id = self.prompt.id;
        let rule = if fields {
            self.rule_fields(cx)
        } else {
            self.suggestions(cx)
        };
        let durations = self.durations(cx);
        v_flex()
            .id(SharedString::from(format!("prompt-card-{id}")))
            .track_focus(&self.focus_handle)
            .key_context(KEYS)
            .on_action(cx.listener(|card, _: &AllowRule, window, cx| {
                card.answer(v1::Action::Allow, true, window, cx);
            }))
            .on_action(cx.listener(|card, _: &DenyRule, window, cx| {
                card.answer(v1::Action::Deny, true, window, cx);
            }))
            .on_action(cx.listener(|card, _: &AllowOnce, window, cx| {
                card.answer(v1::Action::Allow, false, window, cx);
            }))
            .on_action(cx.listener(|card, _: &RejectOnce, window, cx| {
                card.answer(v1::Action::Reject, false, window, cx);
            }))
            .on_mouse_move(cx.listener(|card, _, _, cx| card.hold(cx)))
            .on_click(cx.listener(|card, _, window, cx| {
                window.focus(&card.focus_handle, cx);
            }))
            .flex_none()
            .w_full()
            .max_w(px(880.))
            .border_1()
            .border_color(theme.border)
            .rounded(theme.radius_lg)
            .overflow_hidden()
            .bg(theme.table)
            .child(self.header(cx))
            .child(
                v_flex()
                    .gap_3()
                    .p_4()
                    .when(!self.prompt.agent_note.is_empty(), |body| {
                        body.child(crate::views::proposals::agents_words(
                            "The agent that started it says (not verified):",
                            &self.prompt.agent_note,
                            &theme,
                        ))
                    })
                    .child(
                        h_flex()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.muted_foreground)
                                    .child(if fields {
                                        "Rule (each field from narrowest)"
                                    } else {
                                        "Rule"
                                    }),
                            )
                            .child(durations),
                    )
                    .child(rule)
                    .when(everything, |body| {
                        body.child(
                            div().text_sm().text_color(theme.danger).child(
                                "A rule needs a program or a destination: narrow one of them.",
                            ),
                        )
                    })
                    .child(self.answers(armed, everything, cx))
                    .when(!armed && !self.answered, |body| {
                        body.child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("Answers arm a moment after the window is focused"),
                        )
                    }),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt() -> v1::Prompt {
        v1::Prompt {
            id: 1,
            exe: "/home/ada/.local/share/claude/versions/2.1.332".to_owned(),
            program: "glob:{home}/.local/share/claude/versions/*".to_owned(),
            name: "claude".to_owned(),
            uid: 1000,
            user: "ada".to_owned(),
            hosts: vec!["api.anthropic.com".to_owned()],
            address: vec![203, 0, 113, 9],
            port: 443,
            protocol: 6,
            context: v1::Context::Host.into(),
            ..v1::Prompt::default()
        }
    }

    #[test]
    fn the_first_rule_is_the_narrowest() {
        let fields = fields(&prompt());
        let conditions = fields.conditions(Scope::default());
        assert_eq!(
            conditions.exe,
            vec!["glob:{home}/.local/share/claude/versions/*".to_owned()]
        );
        assert_eq!(conditions.host, vec!["api.anthropic.com".to_owned()]);
        assert_eq!(conditions.port, vec!["443".to_owned()]);
        assert_eq!(conditions.uid, vec![1000]);
        assert_eq!(conditions.protocol, vec!["tcp".to_owned()]);
        let labels: Vec<_> = fields.program.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(
            labels,
            ["claude, any version", "claude 2.1.332 only", "any program"]
        );
        let labels: Vec<_> = fields
            .destination
            .iter()
            .map(|s| s.label.as_str())
            .collect();
        assert_eq!(
            labels,
            [
                "api.anthropic.com",
                "*.anthropic.com",
                "203.0.113.9",
                "203.0.113.0/24",
                "anywhere"
            ]
        );
    }

    #[test]
    fn fields_widen_and_a_rule_for_everything_is_refused() {
        let fields = fields(&prompt());
        let wide = Scope {
            program: 0,
            destination: 1,
            port: 1,
            user: 1,
        };
        let conditions = fields.conditions(wide);
        assert_eq!(conditions.host, vec!["*.anthropic.com".to_owned()]);
        assert!(conditions.port.is_empty() && conditions.uid.is_empty());
        assert!(!fields.everything(wide));
        let everything = Scope {
            program: 2,
            destination: 4,
            port: 1,
            user: 1,
        };
        assert!(fields.everything(everything));
    }

    #[test]
    fn a_program_with_nothing_to_generalise_is_offered_as_itself() {
        let prompt = v1::Prompt {
            exe: "/usr/bin/curl".to_owned(),
            program: "/usr/bin/curl".to_owned(),
            name: "curl".to_owned(),
            ..prompt()
        };
        let labels: Vec<_> = fields(&prompt)
            .program
            .iter()
            .map(|s| s.label.clone())
            .collect();
        assert_eq!(labels, ["curl", "any program"]);
    }

    #[test]
    fn the_countdown_reads_as_a_clock() {
        assert_eq!(clock(Duration::from_secs(42)), "0:42");
        assert_eq!(clock(Duration::from_secs(125)), "2:05");
    }
}
