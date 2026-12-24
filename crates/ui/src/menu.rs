//! The tray icon's menu (`com.canonical.dbusmenu`): open the app, answer the prompts waiting, quit. GNOME's tray does
//! nothing on a click for an icon without one.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use zbus::object_server::SignalEmitter;
use zbus::{OwnedVariant, Variant};

use crate::tray::Click;

pub const PATH: &str = "/StatusNotifierItem/Menu";

/// The items' ids.
const ROOT: i32 = 0;
const OPEN: i32 = 1;
const PROMPTS: i32 = 2;
const SEPARATOR: i32 = 3;
const QUIT: i32 = 4;
const ITEMS: [i32; 4] = [OPEN, PROMPTS, SEPARATOR, QUIT];

type Properties = HashMap<String, OwnedVariant>;
/// An item: its id, its properties, and those below it, each in a variant.
type Layout = (i32, Properties, Vec<OwnedVariant>);

pub struct Menu {
    prompts: Arc<AtomicU32>,
    clicks: async_channel::Sender<Click>,
    /// Changes with the menu, for trays that keep a copy.
    revision: u32,
}

impl Menu {
    pub fn new(prompts: Arc<AtomicU32>, clicks: async_channel::Sender<Click>) -> Self {
        Self {
            prompts,
            clicks,
            revision: 1,
        }
    }

    /// Announces that the number of prompts changed. GNOME's tray reads the properties of items it knows again only on
    /// the first signal.
    pub async fn changed(&mut self, emitter: &SignalEmitter<'_>) -> zbus::Result<()> {
        self.revision = self.revision.wrapping_add(1);
        let prompts = (PROMPTS, self.properties(PROMPTS, &[]));
        Self::items_properties_updated(emitter, vec![prompts], Vec::new()).await?;
        Self::layout_updated(emitter, self.revision, ROOT).await
    }

    fn known(id: i32) -> zbus::fdo::Result<()> {
        if id == ROOT || ITEMS.contains(&id) {
            Ok(())
        } else {
            Err(zbus::fdo::Error::InvalidArgs(format!("no item {id}")))
        }
    }

    /// An item's properties, those named (all for none).
    fn properties(&self, id: i32, names: &[String]) -> Properties {
        properties(id, self.prompts.load(Ordering::Relaxed))
            .into_iter()
            .filter(|(name, _)| names.is_empty() || names.iter().any(|n| n == name))
            .filter_map(|(name, value)| Some((name.to_owned(), value.try_to_owned().ok()?)))
            .collect()
    }

    async fn clicked(&self, id: i32, event: &str) {
        let click = match id {
            OPEN => Click::Open,
            PROMPTS => Click::Prompts,
            QUIT => Click::Quit,
            _ => return,
        };
        if event == "clicked" {
            let _ = self.clicks.send(click).await;
        }
    }
}

fn properties(id: i32, prompts: u32) -> Vec<(&'static str, Variant<'static>)> {
    match id {
        ROOT => vec![("children-display", "submenu".into())],
        OPEN => vec![("label", "Open Snitchhiker".into())],
        PROMPTS => vec![
            (
                "label",
                match prompts {
                    0 | 1 => "Answer the connection waiting".to_owned(),
                    n => format!("Answer the {n} connections waiting"),
                }
                .into(),
            ),
            ("visible", (prompts > 0).into()),
        ],
        SEPARATOR => vec![("type", "separator".into())],
        QUIT => vec![("label", "Quit".into())],
        _ => Vec::new(),
    }
}

// The protocol's properties and methods are methods of the menu, constant or not.
#[allow(
    clippy::unused_self,
    clippy::unnecessary_literal_bound,
    clippy::needless_pass_by_value
)]
#[zbus::interface(name = "com.canonical.dbusmenu")]
impl Menu {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn text_direction(&self) -> &str {
        "ltr"
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "normal"
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    fn get_layout(
        &self,
        parent: i32,
        depth: i32,
        names: Vec<String>,
    ) -> zbus::fdo::Result<(u32, Layout)> {
        Self::known(parent)?;
        let children = if parent == ROOT && depth != 0 {
            ITEMS
                .iter()
                .map(|id| {
                    let item: Layout = (*id, self.properties(*id, &names), Vec::new());
                    Variant::from(item).try_into()
                })
                .collect::<Result<_, zbus::Error>>()
                .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))?
        } else {
            Vec::new()
        };
        Ok((
            self.revision,
            (parent, self.properties(parent, &names), children),
        ))
    }

    fn get_group_properties(&self, ids: Vec<i32>, names: Vec<String>) -> Vec<(i32, Properties)> {
        let ids = if ids.is_empty() { ITEMS.to_vec() } else { ids };
        ids.into_iter()
            .filter(|id| Self::known(*id).is_ok())
            .map(|id| (id, self.properties(id, &names)))
            .collect()
    }

    fn get_property(&self, id: i32, name: String) -> zbus::fdo::Result<OwnedVariant> {
        self.properties(id, std::slice::from_ref(&name))
            .remove(&name)
            .ok_or_else(|| zbus::fdo::Error::InvalidArgs(format!("no {name} on item {id}")))
    }

    async fn event(
        &self,
        id: i32,
        event: String,
        data: OwnedVariant,
        timestamp: u32,
    ) -> zbus::fdo::Result<()> {
        let _ = (data, timestamp);
        Self::known(id)?;
        self.clicked(id, &event).await;
        Ok(())
    }

    /// Several events at once; the ids there are no items for are returned.
    async fn event_group(&self, events: Vec<(i32, String, OwnedVariant, u32)>) -> Vec<i32> {
        let mut unknown = Vec::new();
        for (id, event, _, _) in events {
            if Self::known(id).is_ok() {
                self.clicked(id, &event).await;
            } else {
                unknown.push(id);
            }
        }
        unknown
    }

    /// Whether the menu is to be read again before it is shown: its changes are announced as they happen.
    fn about_to_show(&self, id: i32) -> bool {
        let _ = id;
        false
    }

    fn about_to_show_group(&self, ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        let unknown = ids
            .into_iter()
            .filter(|id| Self::known(*id).is_err())
            .collect();
        (Vec::new(), unknown)
    }

    #[zbus(signal)]
    async fn items_properties_updated(
        emitter: &SignalEmitter<'_>,
        updated: Vec<(i32, Properties)>,
        removed: Vec<(i32, Vec<String>)>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn layout_updated(
        emitter: &SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn menu(prompts: u32) -> (Menu, async_channel::Receiver<Click>) {
        let (clicks, clicked) = async_channel::unbounded();
        (
            Menu::new(Arc::new(AtomicU32::new(prompts)), clicks),
            clicked,
        )
    }

    fn property(menu: &Menu, id: i32, name: &str) -> Variant<'static> {
        menu.get_property(id, name.to_owned()).unwrap().into()
    }

    #[test]
    fn the_prompts_item_shows_while_some_wait() {
        assert_eq!(property(&menu(0).0, PROMPTS, "visible"), false.into());
        let (waiting, _) = menu(3);
        assert_eq!(property(&waiting, PROMPTS, "visible"), true.into());
        assert_eq!(
            property(&waiting, PROMPTS, "label"),
            "Answer the 3 connections waiting".into()
        );
    }

    #[test]
    fn the_layout_holds_every_item_as_deep_as_asked() {
        let (menu, _) = menu(0);
        let (_, (id, _, items)) = menu.get_layout(ROOT, -1, Vec::new()).unwrap();
        assert_eq!((id, items.len()), (ROOT, ITEMS.len()));
        let (_, (_, _, items)) = menu.get_layout(ROOT, 0, Vec::new()).unwrap();
        assert_eq!(items.len(), 0);
        assert!(menu.get_layout(9, -1, Vec::new()).is_err());
    }

    #[test]
    fn only_clicks_on_an_item_do_something() {
        let (menu, clicked) = menu(1);
        zbus::block_on(async {
            menu.clicked(QUIT, "hovered").await;
            menu.clicked(SEPARATOR, "clicked").await;
            menu.clicked(PROMPTS, "clicked").await;
        });
        assert_eq!(clicked.try_recv(), Ok(Click::Prompts));
        assert!(clicked.try_recv().is_err());
    }
}
