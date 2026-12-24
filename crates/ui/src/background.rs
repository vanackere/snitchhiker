//! What outlives the window: the nodes (this machine's, and the remote ones paired with this device), the tray icon,
//! which counts the prompts of all of them, and the prompt window. Closing the last window ends the app unless there is
//! a tray icon to open it again from.

use std::collections::HashSet;
use std::time::Duration;

use gpui::{
    AnyWindowHandle, AppContext as _, Bounds, Context, Entity, SharedString, TitlebarOptions,
    WeakEntity, WindowBounds, WindowHandle, WindowOptions, px, size,
};
use gpui_component::{Root, WindowExt as _};

use crate::app::Page;
use crate::backend::Target;
use crate::model::Changed;
use crate::node::Node;
use crate::nodes::{Nodes, RemoteNode};
use crate::shell::Shell;
use crate::tray::{Click, Tray};
use crate::views::prompt_window::{Key, Source};

/// How long the compositor has to raise a window that asks for it.
const RAISE: Duration = Duration::from_millis(300);

/// A node, as the window lists it.
pub struct Entry {
    pub name: SharedString,
    pub node: Entity<Node>,
    /// None: this machine's.
    pub remote: Option<RemoteNode>,
    /// Its count on the tray icon.
    tray: Tray,
}

pub struct Background {
    nodes: Vec<Entry>,
    /// How many nodes there have been: each counts on the tray under a number of its own, which outlives the removal of
    /// others.
    added: usize,
    tray: Tray,
    /// The window, while it is open.
    window: Option<(WindowHandle<Root>, WeakEntity<Shell>)>,
    /// The prompt window, while it is open.
    prompt_window: Option<WindowHandle<Root>>,
    /// The prompts the open prompt window has shown, and those it showed when it was closed by hand ("Later"): those
    /// don't open it again; only a new prompt does.
    windowed: HashSet<Key>,
    dismissed: HashSet<Key>,
}

impl Background {
    /// Connects to the nodes and shows the tray icon. `shows` yields each time the app is started again, and is
    /// told whether the window opened.
    pub fn start(
        local: Target,
        shows: async_channel::Receiver<async_channel::Sender<bool>>,
        cx: &mut gpui::App,
    ) -> Entity<Self> {
        let (tray, clicks) = crate::tray::start();
        let background = cx.new(|cx| {
            let mut background = Self {
                nodes: Vec::new(),
                added: 0,
                tray: tray.clone(),
                window: None,
                prompt_window: None,
                windowed: HashSet::new(),
                dismissed: HashSet::new(),
            };
            background.add("This machine".into(), local, None, cx);
            for remote in Nodes::load().node {
                if let Ok(key) = crate::nodes::device_key() {
                    background.add_remote(remote, key, cx);
                }
            }
            background
        });
        cx.on_window_closed(move |cx, _| {
            if cx.windows().is_empty() && !tray.registered() {
                cx.quit();
            }
        })
        .detach();
        let this = background.clone();
        cx.spawn(async move |cx| {
            while let Ok(click) = clicks.recv().await {
                cx.update(|cx| Self::clicked(&this, click, cx));
            }
        })
        .detach();
        let this = background.clone();
        cx.spawn(async move |cx| {
            while let Ok(opened) = shows.recv().await {
                let _ = opened.try_send(cx.update(|cx| Self::open(&this, None, cx)));
            }
        })
        .detach();
        background
    }

    fn clicked(this: &Entity<Self>, click: Click, cx: &mut gpui::App) {
        match click {
            Click::Open => {
                Self::open(this, None, cx);
            }
            // The prompts waiting, in their window; with none, the app.
            Click::Prompts => {
                if !this.update(cx, Self::open_prompts) {
                    Self::open(this, None, cx);
                }
            }
            Click::Quit => cx.quit(),
        }
    }

    /// Opens the window, or raises it, at a node's page if one is given. Whether there is a window now.
    pub fn open(this: &Entity<Self>, place: Option<(usize, Page)>, cx: &mut gpui::App) -> bool {
        let open = this.read(cx).window.clone();
        let shell = match open {
            Some((window, shell))
                if raise(window, cx, {
                    let this = this.clone();
                    move |cx| Self::reopen(&this, cx)
                }) =>
            {
                shell
            }
            _ => match Self::open_window(this, cx) {
                Some(shell) => shell,
                None => return false,
            },
        };
        if let Some((index, page)) = place {
            let _ = shell.update(cx, |shell, cx| shell.show(index, page, cx));
        }
        true
    }

    /// A new window at the page the one open shows, in its place; not while a form open there would be lost.
    fn reopen(this: &Entity<Self>, cx: &mut gpui::App) {
        let Some((old, shell)) = this.read(cx).window.clone() else {
            return;
        };
        if shell
            .read_with(cx, |shell, _| shell.adding())
            .unwrap_or(false)
        {
            return;
        }
        let place = shell.read_with(cx, Shell::place).ok();
        let Some(shell) = Self::open_window(this, cx) else {
            return;
        };
        if let Some((index, page)) = place.flatten() {
            let _ = shell.update(cx, |shell, cx| shell.show(index, page, cx));
        }
        let _ = old.update(cx, |_, window, _| window.remove_window());
    }

    fn open_window(this: &Entity<Self>, cx: &mut gpui::App) -> Option<WeakEntity<Shell>> {
        let bounds = Bounds::centered(None, size(px(1200.), px(780.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("Snitchhiker".into()),
                ..TitlebarOptions::default()
            }),
            // The desktop entry's name (snitchhiker.desktop): the window manager groups the window under its icon.
            app_id: Some("snitchhiker".to_owned()),
            ..WindowOptions::default()
        };
        let mut opened = None;
        let window = cx
            .open_window(options, |window, cx| {
                let shell = cx.new(|cx| Shell::new(this, window, cx));
                opened = Some(shell.downgrade());
                cx.new(|cx| Root::new(shell, window, cx))
            })
            .ok()?;
        let shell = opened?;
        this.update(cx, |this, _| this.window = Some((window, shell.clone())));
        Some(shell)
    }

    pub fn nodes(&self) -> &[Entry] {
        &self.nodes
    }

    fn add(
        &mut self,
        name: SharedString,
        target: Target,
        remote: Option<RemoteNode>,
        cx: &mut Context<Self>,
    ) {
        let tray = self.tray.for_node(self.added);
        self.added += 1;
        let node = cx.new(|cx| Node::new(target, tray.clone(), cx));
        cx.subscribe(&node, |this, node, changed, cx| {
            this.follow(&node, changed, cx);
        })
        .detach();
        let model = node.read(cx).model().clone();
        cx.observe(&model, |this, _, cx| this.follow_prompts(cx))
            .detach();
        self.nodes.push(Entry {
            name,
            node,
            remote,
            tray,
        });
    }

    /// Connects to a remote node, in place of what was known of it.
    pub fn add_remote(&mut self, remote: RemoteNode, key: [u8; 32], cx: &mut Context<Self>) {
        self.drop_remote(&remote.id);
        let target = Target::Remote {
            node: remote.clone(),
            key,
        };
        self.add(remote.name.clone().into(), target, Some(remote), cx);
        self.renew_prompts(cx);
        cx.notify();
    }

    /// Forgets the remote node with this id.
    pub fn remove(&mut self, id: &str, cx: &mut Context<Self>) {
        self.drop_remote(id);
        self.renew_prompts(cx);
        cx.notify();
    }

    fn drop_remote(&mut self, id: &str) {
        self.nodes.retain(|entry| {
            let keep = entry.remote.as_ref().is_none_or(|r| r.id != id);
            if !keep {
                entry.tray.set(0);
            }
            keep
        });
    }

    /// The prompt window shows the nodes there were when it opened: replaced if it is open and prompts still wait.
    fn renew_prompts(&mut self, cx: &mut Context<Self>) {
        self.note_closed(cx);
        let Some(window) = self.prompt_window else {
            self.follow_prompts(cx);
            return;
        };
        if self.waiting(cx).is_empty() {
            self.prompt_window = None;
            self.windowed.clear();
            let _ = window.update(cx, |_, window, _| window.remove_window());
        } else {
            self.new_prompt_window(cx);
        }
    }

    /// What a node's notifications ask to be shown.
    fn follow(&mut self, node: &Entity<Node>, changed: &Changed, cx: &mut Context<Self>) {
        let page = match changed {
            Changed::ShowPrompts => {
                self.open_prompts(cx);
                return;
            }
            Changed::ShowApprovals => Page::Devices,
            Changed::ShowAlerts => Page::Alerts,
            Changed::ShowProposals => Page::Proposals,
            _ => return,
        };
        if let Some(index) = self.nodes.iter().position(|entry| entry.node == *node) {
            // The window reads this entity as it opens: only once this update is over.
            let this = cx.entity();
            cx.defer(move |cx| {
                Self::open(&this, Some((index, page)), cx);
            });
        }
    }

    fn sources(&self, cx: &gpui::App) -> Vec<Source> {
        self.nodes
            .iter()
            .map(|entry| entry.node.read(cx).source(entry.name.clone()))
            .collect()
    }

    /// The prompts waiting on every node, and whether this client is to be notified of each.
    fn waiting(&self, cx: &gpui::App) -> Vec<(Key, bool)> {
        self.nodes
            .iter()
            .flat_map(|entry| {
                let model = entry.node.read(cx).model();
                let node = model.entity_id();
                model
                    .read(cx)
                    .prompts
                    .iter()
                    .map(move |(id, prompt)| ((node, *id), prompt.notify))
            })
            .collect()
    }

    /// Shows the prompt window when asked to (Prompts in the rail, the tray, a notification): opened again even for
    /// prompts it was closed on, or raised. Whether there is one now.
    pub fn open_prompts(&mut self, cx: &mut Context<Self>) -> bool {
        if self.waiting(cx).is_empty() {
            return false;
        }
        let this = cx.weak_entity();
        if let Some(window) = self.prompt_window
            && raise(window, cx, move |cx| {
                let _ = this.update(cx, Self::new_prompt_window);
            })
        {
            return true;
        }
        self.new_prompt_window(cx)
    }

    /// Opens the prompt window, in place of the one open if any. Whether it opened.
    fn new_prompt_window(&mut self, cx: &mut Context<Self>) -> bool {
        let sources = self.sources(cx);
        let Some(window) = crate::views::prompt_window::open(sources, self.prompt_window, cx)
        else {
            return false;
        };
        if let Some(old) = self.prompt_window.replace(window) {
            let _ = old.update(cx, |_, window, _| window.remove_window());
        }
        self.windowed = self.waiting(cx).into_iter().map(|(key, _)| key).collect();
        self.dismissed.clear();
        true
    }

    /// Notes that the prompt window was closed (by hand, or by itself when nothing waited): what it showed isn't shown
    /// again.
    fn note_closed(&mut self, cx: &mut Context<Self>) {
        if let Some(handle) = self.prompt_window
            && handle.update(cx, |_, _, _| ()).is_err()
        {
            self.prompt_window = None;
            self.dismissed.extend(self.windowed.drain());
        }
    }

    /// Opens the prompt window when a prompt this client is to be notified of arrives, and notes what the window
    /// shows while it is open.
    fn follow_prompts(&mut self, cx: &mut Context<Self>) {
        self.note_closed(cx);
        let waiting = self.waiting(cx);
        self.dismissed
            .retain(|key| waiting.iter().any(|(k, _)| k == key));
        if self.prompt_window.is_some() {
            self.windowed = waiting.into_iter().map(|(key, _)| key).collect();
            return;
        }
        let new = waiting
            .iter()
            .any(|(key, notify)| *notify && !self.dismissed.contains(key));
        if new {
            self.new_prompt_window(cx);
        }
    }
}

/// Asks for a window to be raised; whether it is open. On Wayland the compositor may refuse after a click on the tray or
/// a notification (GNOME only says that the window is ready), but usually puts a new window in front: `replace` is to
/// open one in its place, unless a dialog open in it would be lost.
fn raise(
    window: WindowHandle<Root>,
    cx: &mut gpui::App,
    replace: impl FnOnce(&mut gpui::App) + 'static,
) -> bool {
    if window
        .update(cx, |_, window, _| window.activate_window())
        .is_err()
    {
        return false;
    }
    cx.spawn(async move |cx| {
        cx.background_executor().timer(RAISE).await;
        cx.update(|cx| {
            // By the untyped handle: the typed one holds the root, which knows the dialogs.
            let behind = AnyWindowHandle::from(window).update(cx, |_, window, cx| {
                !window.is_window_active() && !window.has_active_dialog(cx)
            });
            if behind.unwrap_or(false) {
                replace(cx);
            }
        });
    })
    .detach();
    true
}
