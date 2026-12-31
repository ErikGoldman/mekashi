use std::io;
use std::time::Duration;

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

/// Tells everybody in this process that AWS wants to stop it. Whoever hears of it ends what they do and begins nothing.
#[derive(Clone)]
pub struct Stopping(watch::Receiver<bool>);

impl Stopping {
    pub fn when_asked() -> io::Result<Self> {
        let mut asked = signal(SignalKind::terminate())?;
        let (tell, stopping) = watch::channel(false);
        tokio::spawn(async move {
            asked.recv().await;
            tracing::info!("finishing the work that has begun, and then stopping");
            tell.send_replace(true);
        });
        Ok(Self(stopping))
    }

    pub fn is_wanted(&self) -> bool {
        *self.0.borrow()
    }

    /// Ends early if the process has to stop.
    pub async fn sleep(&mut self, time: Duration) {
        let _ = tokio::time::timeout(time, self.wanted()).await;
    }

    pub async fn wanted(&mut self) {
        // It fails only if nobody can ask any more, which would be the end of the process too.
        let _ = self.0.wait_for(|is_wanted| *is_wanted).await;
    }
}
