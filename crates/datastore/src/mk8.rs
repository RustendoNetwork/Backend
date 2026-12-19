//! Mario Kart 8 Deluxe: its ghosts are NEX DataStore objects in `<data>/mk8dx`, moved through the
//! shared transfer routes (`/datastore/mk8dx/...`). MK8's own routes, such as a ghost admin view,
//! belong here.

use axum::Router;

pub(crate) fn routes() -> Router {
    Router::new()
}
