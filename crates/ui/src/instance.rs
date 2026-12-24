//! One app per session bus: started again (from the desktop's menu, while it runs without its window), it has the one
//! running show its window, and ends.

use std::time::Duration;

use zbus::names::OwnedUniqueName;

const NAME: &str = "io.github.nikarh.Snitchhiker";
const PATH: &str = "/io/github/nikarh/Snitchhiker";

/// How long the app running has to open its window: one that hangs doesn't keep another from starting.
const PATIENCE: Duration = Duration::from_secs(3);

struct Running {
    shows: async_channel::Sender<async_channel::Sender<bool>>,
}

#[zbus::interface(name = "io.github.nikarh.Snitchhiker")]
impl Running {
    /// Shows the window; whether there is one.
    async fn show(&self) -> bool {
        let (opened, answer) = async_channel::bounded(1);
        self.shows.send(opened).await.is_ok() && answer.recv().await.unwrap_or(false)
    }
}

#[zbus::proxy(
    interface = "io.github.nikarh.Snitchhiker",
    default_path = "/io/github/nikarh/Snitchhiker"
)]
trait Other {
    fn show(&self) -> zbus::Result<bool>;
}

pub struct Instance {
    /// Yields each time the app is started again, with where to say whether its window opened.
    pub shows: async_channel::Receiver<async_channel::Sender<bool>>,
    /// Holds the name for as long as the app runs. None without a session bus.
    _connection: Option<zbus::Connection>,
}

/// Becomes the session's app; None when another one runs, and has shown its window.
pub fn claim() -> Option<Instance> {
    let (sender, shows) = async_channel::unbounded();
    zbus::block_on(async {
        let connection = zbus::connection::Builder::session()
            .serve_at(PATH, Running { shows: sender })
            .method_timeout(PATIENCE)
            .build()
            .await
            .ok();
        if let Some(connection) = &connection {
            let claimed = connection
                .request_name_with_flags(NAME, zbus::fdo::RequestNameFlags::DO_NOT_QUEUE)
                .await;
            if matches!(claimed, Err(zbus::Error::NameTaken)) {
                if let Some(other) = other(connection).await
                    && shown_by(connection, other).await
                {
                    return None;
                }
                // It hangs, or is ending: this one takes the name once it is free.
                let _ = connection
                    .request_name_with_flags(NAME, zbus::fdo::RequestNameFlags::empty())
                    .await;
            }
        }
        Some(Instance {
            shows,
            _connection: connection,
        })
    })
}

/// The app holding the name, if it is the app: any program of the session could hold it, and prompts would then go
/// unanswered. Only what runs with the client group is taken for it.
async fn other(connection: &zbus::Connection) -> Option<OwnedUniqueName> {
    let bus = zbus::fdo::DBusProxy::new(connection).await.ok()?;
    let owner = bus.get_name_owner(NAME.try_into().ok()?).await.ok()?;
    let pid = bus
        .get_connection_unix_process_id(owner.as_ref().into())
        .await
        .ok()?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    (effective_group(&status)? == nix::unistd::getegid().as_raw()).then_some(owner)
}

/// Has the app on that connection show its window; whether it did.
async fn shown_by(connection: &zbus::Connection, other: OwnedUniqueName) -> bool {
    match OtherProxy::builder(connection)
        .destination(other)
        .build()
        .await
    {
        Ok(other) => other.show().await.unwrap_or(false),
        Err(_) => false,
    }
}

/// The effective group in a process's `/proc/<pid>/status`.
fn effective_group(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Gid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_effective_group_is_the_second_one() {
        let status =
            "Name:\tsnitchhiker-ui\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t988\t988\t988\n";
        assert_eq!(effective_group(status), Some(988));
        assert_eq!(effective_group("Name:\tx\n"), None);
    }
}
