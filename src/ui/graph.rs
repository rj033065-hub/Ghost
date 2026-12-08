use std::collections::{HashMap, HashSet};

use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Modifier, Style},
    widgets::Widget,
};
use uuid::Uuid;

use crate::state::{Edge, Node, NodeKind, NodeStatus};

const PARENT_ATTRACTION: f64 = 0.08;
const EDGE_ATTRACTION: f64 = 0.015;

#[derive(Debug, Clone, Copy)]
pub(crate) struct PositionedNode {
    pub(crate) node_index: usize,
    pub(crate) rect: Rect,
}

pub(crate) struct GraphLayout {
    pub(crate) positions: Vec<PositionedNode>,
}

impl GraphLayout {
    pub(crate) fn new(nodes: &[Node], edges: &[Edge], area: Rect) -> Self {
        if nodes.is_empty() || area.width < 5 || area.height < 3 {
            return Self {
                positions: Vec::new(),
            };
        }

        let columns = usize::from((area.width / 18).max(1));
        let rows = usize::from((area.height / 4).max(1));
        let visible_count = nodes.len().min(columns.saturating_mul(rows));
        let points = force_layout(nodes, edges, visible_count);
        let mut free_cells: Vec<_> = (0..rows)
            .flat_map(|row| (0..columns).map(move |column| (column, row)))
            .collect();
        let cell_width = area.width / columns as u16;
        let cell_height = area.height / rows as u16;
        let box_width = cell_width.saturating_sub(1).clamp(5, 22);
        let mut positions = Vec::with_capacity(visible_count);

        for (node_index, point) in points.into_iter().enumerate() {
            let target_column = (point.0 * columns.saturating_sub(1) as f64).round() as usize;
            let target_row = (point.1 * rows.saturating_sub(1) as f64).round() as usize;
            let (cell_index, cell) = free_cells
                .iter()
                .enumerate()
                .min_by_key(|(_, (column, row))| {
                    column.abs_diff(target_column) + row.abs_diff(target_row)
                })
                .map(|(index, cell)| (index, *cell))
                .expect("visible nodes never exceed available graph cells");
            free_cells.remove(cell_index);

            let x = area.x + cell.0 as u16 * cell_width + (cell_width - box_width) / 2;
            let height = 3.min(cell_height);
            let y = area.y + cell.1 as u16 * cell_height + (cell_height - height) / 2;
            positions.push(PositionedNode {
                node_index,
                rect: Rect::new(x, y, box_width, height),
            });
        }

        Self { positions }
    }
}

fn parent_node_id(node: &Node) -> Option<Uuid> {
    node.metadata
        .get("parent")
        .and_then(serde_json::Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw.trim()).ok())
}

fn force_layout(nodes: &[Node], edges: &[Edge], count: usize) -> Vec<(f64, f64)> {
    let mut positions: Vec<_> = (0..count)
        .map(|index| {
            let angle = std::f64::consts::TAU * index as f64 / count.max(1) as f64;
            (0.5 + 0.4 * angle.cos(), 0.5 + 0.4 * angle.sin())
        })
        .collect();
    let node_indices: HashMap<_, _> = nodes
        .iter()
        .take(count)
        .enumerate()
        .map(|(index, node)| (node.id, index))
        .collect();
    let parent_links: Vec<_> = nodes
        .iter()
        .take(count)
        .enumerate()
        .filter_map(|(child_index, node)| {
            let parent_id = parent_node_id(node)?;
            let parent_index = *node_indices.get(&parent_id)?;
            (parent_index != child_index).then_some((parent_index, child_index))
        })
        .collect();

    // Seed children near their parent so tree clusters form naturally around compromised hosts.
    let mut child_counts: HashMap<usize, usize> = HashMap::new();
    for &(parent_index, child_index) in &parent_links {
        let sibling_idx = child_counts.entry(parent_index).or_insert(0);
        let angle = std::f64::consts::TAU * (*sibling_idx as f64) / 12.0;
        let radius = 0.05 + 0.015 * ((*sibling_idx / 12) as f64).min(6.0);
        *sibling_idx += 1;
        let parent_pos = positions[parent_index];
        positions[child_index] = (
            (parent_pos.0 + radius * angle.cos()).clamp(0.05, 0.95),
            (parent_pos.1 + radius * angle.sin()).clamp(0.05, 0.95),
        );
    }

    let parent_pair_set: HashSet<_> = parent_links
        .iter()
        .flat_map(|&(parent, child)| [(parent, child), (child, parent)])
        .collect();
    let links: Vec<_> = edges
        .iter()
        .filter_map(|edge| {
            let source = *node_indices.get(&edge.source)?;
            let target = *node_indices.get(&edge.target)?;
            (source != target && !parent_pair_set.contains(&(source, target)))
                .then_some((source, target))
        })
        .collect();

    for iteration in 0..24 {
        let mut forces = vec![(0.0, 0.0); count];
        for left in 0..count {
            for right in (left + 1)..count {
                let dx = positions[left].0 - positions[right].0;
                let dy = positions[left].1 - positions[right].1;
                let distance_squared = (dx * dx + dy * dy).max(0.0001);
                let force = 0.002 / distance_squared;
                forces[left].0 += dx * force;
                forces[left].1 += dy * force;
                forces[right].0 -= dx * force;
                forces[right].1 -= dy * force;
            }
        }
        for &(source, target) in &links {
            let dx = positions[target].0 - positions[source].0;
            let dy = positions[target].1 - positions[source].1;
            forces[source].0 += dx * EDGE_ATTRACTION;
            forces[source].1 += dy * EDGE_ATTRACTION;
            forces[target].0 -= dx * EDGE_ATTRACTION;
            forces[target].1 -= dy * EDGE_ATTRACTION;
        }
        for &(parent, child) in &parent_links {
            let dx = positions[parent].0 - positions[child].0;
            let dy = positions[parent].1 - positions[child].1;
            forces[child].0 += dx * PARENT_ATTRACTION;
            forces[child].1 += dy * PARENT_ATTRACTION;
            forces[parent].0 -= dx * (PARENT_ATTRACTION * 0.15);
            forces[parent].1 -= dy * (PARENT_ATTRACTION * 0.15);
        }
        let cooling = 1.0 - iteration as f64 / 30.0;
        for (position, force) in positions.iter_mut().zip(forces) {
            position.0 = (position.0 + force.0 * cooling).clamp(0.05, 0.95);
            position.1 = (position.1 + force.1 * cooling).clamp(0.05, 0.95);
        }
    }

    positions
}

pub struct SimpleGraph<'a> {
    nodes: &'a [Node],
    edges: &'a [Edge],
    layout: Option<GraphLayout>,
    hovered_node: Option<Uuid>,
}

impl<'a> SimpleGraph<'a> {
    pub fn new(nodes: &'a [Node], edges: &'a [Edge]) -> Self {
        Self {
            nodes,
            edges,
            layout: None,
            hovered_node: None,
        }
    }

    pub fn with_hovered_node(mut self, node_id: Option<Uuid>) -> Self {
        self.hovered_node = node_id;
        self
    }

    pub(crate) fn with_layout(mut self, layout: GraphLayout) -> Self {
        self.layout = Some(layout);
        self
    }
}

impl Widget for SimpleGraph<'_> {
    fn render(self, area: Rect, buffer: &mut Buffer) {
        let layout = self
            .layout
            .unwrap_or_else(|| GraphLayout::new(self.nodes, self.edges, area));
        let positions_by_id: HashMap<_, _> = layout
            .positions
            .iter()
            .map(|position| (self.nodes[position.node_index].id, position))
            .collect();
        let mut drawn_edges = HashSet::new();

        for edge in self.edges {
            let (Some(source), Some(target)) = (
                positions_by_id.get(&edge.source),
                positions_by_id.get(&edge.target),
            ) else {
                continue;
            };
            drawn_edges.insert((edge.source, edge.target));
            drawn_edges.insert((edge.target, edge.source));
            draw_edge(buffer, source.rect, target.rect);
        }

        // Ensure nodes with `parent` metadata are connected by an edge even if no explicit Edge exists.
        for position in &layout.positions {
            let node = &self.nodes[position.node_index];
            let Some(parent_id) = parent_node_id(node) else {
                continue;
            };
            if parent_id == node.id || drawn_edges.contains(&(parent_id, node.id)) {
                continue;
            }
            if let Some(parent_pos) = positions_by_id.get(&parent_id) {
                drawn_edges.insert((parent_id, node.id));
                drawn_edges.insert((node.id, parent_id));
                draw_edge(buffer, parent_pos.rect, position.rect);
            }
        }

        for position in &layout.positions {
            let node = &self.nodes[position.node_index];
            draw_node(
                buffer,
                position.rect,
                node,
                Some(node.id) == self.hovered_node,
            );
        }
    }
}

pub(crate) fn node_kind(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Domain => "Domain",
        NodeKind::Ip => "IP",
        NodeKind::Port => "Port",
        NodeKind::Service => "Service",
        NodeKind::Vuln => "Vulnerability",
        NodeKind::Credential => "Credential",
        NodeKind::InternalNet => "Internal network",
    }
}

pub(crate) fn node_status(status: NodeStatus) -> &'static str {
    match status {
        NodeStatus::Discovered => "Discovered",
        NodeStatus::Scanning => "Scanning",
        NodeStatus::Exploited => "Exploited",
        NodeStatus::Compromised => "Compromised",
    }
}

fn node_color(node: &Node) -> Color {
    if node.kind == NodeKind::Vuln {
        return Color::Red;
    }
    match node.status {
        NodeStatus::Discovered => Color::Gray,
        NodeStatus::Scanning => Color::Yellow,
        NodeStatus::Exploited => Color::Magenta,
        NodeStatus::Compromised => Color::Green,
    }
}

fn draw_node(buffer: &mut Buffer, rect: Rect, node: &Node, hovered: bool) {
    if rect.width < 3 || rect.height < 2 {
        return;
    }
    let color = if hovered {
        Color::Yellow
    } else {
        node_color(node)
    };
    let style = Style::default()
        .fg(color)
        .add_modifier(if hovered {
            Modifier::BOLD
        } else {
            Modifier::empty()
        });
    let horizontal = "-".repeat(rect.width.saturating_sub(2) as usize);
    buffer.set_string(rect.x, rect.y, format!("+{horizontal}+"), style);

    if rect.height > 2 {
        let label_width = rect.width.saturating_sub(2) as usize;
        let label: String = node.label.chars().take(label_width).collect();
        let interior = format!("|{label:<label_width$}|");
        buffer.set_string(rect.x, rect.y + 1, interior, style);
        buffer.set_string(rect.x, rect.y + 2, format!("+{horizontal}+"), style);
    }
}

fn draw_edge(buffer: &mut Buffer, source: Rect, target: Rect) {
    let mut x = i32::from(source.x + source.width / 2);
    let mut y = i32::from(source.y + source.height / 2);
    let target_x = i32::from(target.x + target.width / 2);
    let target_y = i32::from(target.y + target.height / 2);
    let dx = (target_x - x).abs();
    let sx = if x < target_x { 1 } else { -1 };
    let dy = -(target_y - y).abs();
    let sy = if y < target_y { 1 } else { -1 };
    let mut error = dx + dy;

    loop {
        if let Some(cell) = buffer.cell_mut((x as u16, y as u16)) {
            if cell.symbol() == " " {
                cell.set_char('.');
                cell.set_style(Style::default().fg(Color::DarkGray));
            }
        }
        if x == target_x && y == target_y {
            break;
        }
        let doubled_error = 2 * error;
        if doubled_error >= dy {
            error += dy;
            x += sx;
        }
        if doubled_error <= dx {
            error += dx;
            y += sy;
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::state::{AppState, Node, NodeKind};

    fn center(rect: Rect) -> (f64, f64) {
        (
            f64::from(rect.x) + f64::from(rect.width) / 2.0,
            f64::from(rect.y) + f64::from(rect.height) / 2.0,
        )
    }

    fn squared_distance(left: Rect, right: Rect) -> f64 {
        let (lx, ly) = center(left);
        let (rx, ry) = center(right);
        let dx = lx - rx;
        let dy = ly - ry;
        dx * dx + dy * dy
    }

    #[test]
    fn graph_layout_places_nodes_without_overlapping_boxes() {
        let mut state = AppState::default();
        state.add_node(Node::new("one.example", NodeKind::Domain));
        state.add_node(Node::new("two.example", NodeKind::Ip));
        let layout = GraphLayout::new(&state.nodes, &state.edges, Rect::new(0, 0, 80, 20));

        assert_eq!(layout.positions.len(), 2);
        let first = layout.positions[0].rect;
        let second = layout.positions[1].rect;
        let overlap = first.x < second.right()
            && second.x < first.right()
            && first.y < second.bottom()
            && second.y < first.bottom();
        assert!(!overlap);
    }

    #[test]
    fn nodes_with_parent_metadata_are_drawn_closer_to_parent() {
        let mut state = AppState::default();
        let mut parent_a = Node::new("10.0.0.1", NodeKind::Ip);
        parent_a.status = NodeStatus::Compromised;
        let parent_a_id = state.add_node(parent_a);
        let parent_b_id = state.add_node(Node::new("10.0.0.2", NodeKind::Ip));

        let mut child = Node::new("192.168.1.1", NodeKind::Ip);
        child
            .metadata
            .insert("parent".to_owned(), json!(parent_a_id.to_string()));
        let child_id = state.add_node(child);

        let layout = GraphLayout::new(&state.nodes, &state.edges, Rect::new(0, 0, 120, 40));
        let rect_for = |id: Uuid| {
            layout
                .positions
                .iter()
                .find(|pos| state.nodes[pos.node_index].id == id)
                .expect("node should be placed")
                .rect
        };

        let dist_to_parent_a = squared_distance(rect_for(child_id), rect_for(parent_a_id));
        let dist_to_parent_b = squared_distance(rect_for(child_id), rect_for(parent_b_id));
        assert!(dist_to_parent_a < dist_to_parent_b);
    }

    #[test]
    fn simple_graph_draws_edge_for_parent_metadata_without_explicit_edge() {
        let mut state = AppState::default();
        let mut parent = Node::new("parent", NodeKind::Ip);
        parent.status = NodeStatus::Compromised;
        let parent_id = state.add_node(parent);

        let mut child = Node::new("child", NodeKind::Ip);
        child
            .metadata
            .insert("parent".to_owned(), json!(parent_id.to_string()));
        state.add_node(child);

        let area = Rect::new(0, 0, 60, 20);
        let mut buffer = Buffer::empty(area);
        SimpleGraph::new(&state.nodes, &state.edges).render(area, &mut buffer);

        let has_edge_dots = buffer
            .content
            .iter()
            .any(|cell| cell.symbol() == ".");
        assert!(has_edge_dots);
    }
}
