use xcloom_pack::live_preview::full_ota::FullOtaState;
pub(crate) use xcloom_sim::tunnel_room::reuse::{
    app_baseline_uuid, record_room_baseline, RoomBuild,
};

/// The build to record on the room after a full OTA: the published build once the install
/// tracker reports exactly its baseline installed. Pure.
pub(crate) fn installed_room_build<'a>(
    published: Option<&'a RoomBuild>,
    ota: &FullOtaState,
) -> Option<&'a RoomBuild> {
    let FullOtaState::Installed { baseline_uuid, .. } = ota else {
        return None;
    };
    published.filter(|b| b.baseline_uuid == *baseline_uuid)
}

/// Save `build` on `room_id`; a failure is only a warning, because a later restart will simply
/// create a fresh room instead of reusing this one.
pub(crate) async fn record_for_live_preview(
    paths: &crate::tunnel_cli::TunnelStatePaths,
    room_id: Option<&str>,
    build: Option<&RoomBuild>,
    quiet: bool,
) {
    let (Some(room_id), Some(build)) = (room_id, build) else {
        return;
    };
    if let Err(err) = record_room_baseline(paths, room_id, build).await
        && !quiet
    {
        eprintln!(
            "xcloom preview --live: could not record the build of relay room {room_id}: {err:#}"
        );
    }
}

#[cfg(test)]
#[path = "room_reuse_tests.rs"]
mod tests;
