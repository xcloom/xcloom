//! Modular route families composed by `build_canvas_router`.

pub(crate) mod branching;
pub(crate) mod feel;
pub(crate) mod frames;
pub(crate) mod graph;
pub(crate) mod hosts;
pub(crate) mod live;
pub(crate) mod matrix;
pub(crate) mod review;
pub(crate) mod source;

use super::state::CanvasServerState;
use axum::Router;

/// Compose all `/api/canvas/*` route families.
pub(crate) fn api_canvas_routes() -> Router<CanvasServerState> {
    Router::new()
        .merge(graph::router())
        .merge(branching::router())
        .merge(review::router())
        .merge(frames::router())
        .merge(source::router())
        .merge(feel::router())
        .merge(hosts::router())
        .merge(live::router())
        .merge(matrix::router())
}

/// Short `/api/nodes/:id/{stream,focus,gesture,surfaces,build,feel,matrix-act}` aliases.
pub(crate) fn tier3_alias_routes() -> Router<CanvasServerState> {
    Router::new()
        .merge(live::router())
        .route(
            "/nodes/{id}/build",
            axum::routing::post(source::handle_post_build_node),
        )
        .merge(feel::router())
        .merge(matrix::router())
}
