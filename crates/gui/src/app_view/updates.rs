use adamantine_app::update_check;
use adamantine_core::text::error_chain;
use gpui::Context;

use super::AppView;
use crate::tokio_bridge;

impl AppView {
    /// Looks for a newer release in the background. A failed lookup is logged and leaves the
    /// window as it was.
    pub(super) fn check_for_update(&mut self, cx: &mut Context<Self>) {
        let check = self.update_check.clone();
        let lookup =
            tokio_bridge::spawn(
                cx,
                async move { update_check::check_for_update(&check).await },
            );
        cx.spawn(async move |this, cx| {
            let found = lookup.await.unwrap_or_else(|error| {
                tracing::warn!(error = %error_chain(&error), "app_view.update_task_failed");
                Ok(None)
            });
            this.update(cx, |view, cx| {
                if let Ok(Some(release)) = found
                    && view.settings.read(cx).window().dismissed_release.as_ref()
                        != Some(&release.version)
                {
                    view.sidebar.update(cx, |sidebar, cx| {
                        sidebar.offer_update(release, view.update_check.version.to_string(), cx);
                    });
                }
                view.update_check_ended = true;
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Whether the lookup for a newer release has ended, with any release it found on offer.
    #[doc(hidden)]
    pub fn update_check_ended(&self) -> bool {
        self.update_check_ended
    }
}
