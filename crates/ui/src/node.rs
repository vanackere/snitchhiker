//! A node the app is connected to, whether or not a window shows it: its model, kept up to date, the notifications of
//! its prompts and alerts, and its count on the tray icon.

use std::collections::HashMap;
use std::sync::mpsc;

use gpui::{AppContext as _, Context, Entity, SharedString};

use crate::backend::{Request, Target, Update};
use crate::model::{Changed, Model};
use crate::notify::{self, Notice};
use crate::tray::Tray;
use crate::views::prompt_window::Source;

pub struct Node {
    model: Entity<Model>,
    requests: mpsc::Sender<Request>,
    /// How many views show it. With none, the events that come aren't kept: they would pile up for nobody, and a
    /// window loads them again.
    views: usize,
}

/// What each update changed, for whatever shows the node.
impl gpui::EventEmitter<Changed> for Node {}

impl Node {
    pub fn new(target: Target, tray: Tray, cx: &mut Context<Self>) -> Self {
        let (requests, updates, sender) = crate::backend::start(target);
        let notices = notify::start(requests.clone(), sender);
        cx.spawn(async move |this, cx| {
            while let Ok(update) = updates.recv().await {
                let folded = this.update(cx, |node: &mut Self, cx| {
                    node.fold(update, &notices, &tray, cx);
                });
                if folded.is_err() {
                    break;
                }
            }
        })
        .detach();
        Self {
            model: cx.new(|_| Model::default()),
            requests,
            views: 0,
        }
    }

    pub fn model(&self) -> &Entity<Model> {
        &self.model
    }

    pub fn requests(&self) -> &mpsc::Sender<Request> {
        &self.requests
    }

    /// The node's model and where its requests go: for the prompt window.
    pub fn source(&self, name: SharedString) -> Source {
        Source {
            name,
            model: self.model.clone(),
            requests: self.requests.clone(),
        }
    }

    /// How many prompts wait on this node.
    pub fn waiting(&self, cx: &gpui::App) -> usize {
        self.model.read(cx).prompts.len()
    }

    /// A view shows the node from now on, its events from the newest, unfiltered.
    pub fn shown(&mut self, cx: &mut Context<Self>) {
        self.views += 1;
        self.forget_events(cx);
    }

    /// A view that showed the node is gone.
    pub fn hidden(&mut self, cx: &mut Context<Self>) {
        self.views = self.views.saturating_sub(1);
        if self.views == 0 {
            self.forget_events(cx);
        }
    }

    fn forget_events(&self, cx: &mut Context<Self>) {
        self.model
            .update(cx, |model, _| model.events.set_query(String::new(), None));
    }

    /// An update from the backend, folded into the model.
    fn fold(
        &mut self,
        update: Update,
        notices: &async_channel::Sender<Notice>,
        tray: &Tray,
        cx: &mut Context<Self>,
    ) {
        // Each prompt, and whether it was to be notified about.
        let before: HashMap<u64, bool> = self
            .model
            .read(cx)
            .prompts
            .iter()
            .map(|(id, p)| (*id, p.notify))
            .collect();
        let changed = self.model.update(cx, |model, cx| {
            let changed = model.apply(update);
            cx.notify();
            changed
        });
        let model = self.model.read(cx);
        // A notification for every prompt the node's routing says to notify about (when it opens, or when it is
        // escalated to this client), and down with those resolved.
        for (id, prompt) in &model.prompts {
            if prompt.notify && before.get(id) != Some(&true) {
                let _ = notices.try_send(Notice::Show(Box::new(prompt.clone())));
            }
        }
        for id in before.keys().filter(|id| !model.prompts.contains_key(id)) {
            let _ = notices.try_send(Notice::Close(*id));
        }
        tray.set(u32::try_from(model.prompts.len()).unwrap_or(u32::MAX));
        match &changed {
            Changed::Alert => {
                if let Some(alert) = model.alerts.first() {
                    let _ = notices.try_send(Notice::Alert(alert.clone()));
                }
            }
            Changed::Proposal(id) => {
                if let Some(proposal) = model.proposals.get(id) {
                    let _ = notices.try_send(Notice::Proposal(Box::new(proposal.clone())));
                }
            }
            Changed::Events if self.views == 0 => self.forget_events(cx),
            _ => {}
        }
        cx.emit(changed);
    }
}
