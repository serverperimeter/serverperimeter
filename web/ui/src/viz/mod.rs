//! Drawing without d3: scales, shapes, layouts, and the 2D charts built on them.
//! Charts are written as SVG markup or on a canvas; nothing here keeps a scene graph.
mod axis;
mod brush;
mod colour;
mod common;
mod gauge;
mod genel;
mod genel_range;
mod genel_view;
mod geo;
mod heatmap;
mod hilbert;
mod latency;
mod path;
#[path = "sankey.rs"]
mod sankey_chart;
mod sankey_layout;
mod scale;
mod simulation;
mod sunburst;
mod timeseries;
mod trafik;
mod tree;
#[path = "treemap.rs"]
mod treemap_chart;
mod worldmap;
mod zoom;

pub use axis::{axis, half_pixel, Side};
pub use colour::{color, fade, mix, rgba, status_color, traffic_color, TABLEAU};
pub use common::{empty_err, empty_state, node_name};
pub use gauge::{level_of, ring, sparkline};
pub use geo::{Land, Projection};
pub use heatmap::day_names;
pub(crate) use genel::Genel;
pub use hilbert::Hilbert;
pub use path::{arc, arc_pad, area, line, pie, stack};
pub use sankey_chart::draw_sankey;
pub use sankey_layout::{sankey, SankeyLink, SankeyNode};
pub use scale::{time_ticks, Band, Linear};
pub use simulation::{Body, Force};
pub(crate) use trafik::Trafik;
pub use tree::{partition, treemap, treemap_by, treemap_tree, Node, Pads, Placed, Rect};
pub use worldmap::{flow_kind, land, land_cc, WorldMap};
pub use zoom::{fit_canvas, Zoom};
