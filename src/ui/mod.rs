use ratatui::{
    layout::{Constraint, Flex, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
    Frame,
};
use uuid::Uuid;

use crate::state::{
    AppState, LogEntry, LogLevel, Node, NodeKind, QueuedTask, TaskKind, TaskStatus,
};

pub mod graph;

pub use graph::SimpleGraph;
use graph::{node_kind, node_status, GraphLayout};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    Logs,
    Graph,
    Intel,
}

#[derive(Debug, Default)]
pub struct Ui {
    focus: Option<Focus>,
    hovered_node: Option<Uuid>,
    mouse_position: Option<(u16, u16)>,
    graph_node_rects: Vec<(Uuid, Rect)>,
    ghost_mode: bool,
}

impl Ui {
    pub fn with_ghost_mode(mut self, enabled: bool) -> Self {
        self.ghost_mode = enabled;
        self
    }

    pub fn is_ghost_mode(&self) -> bool {
        self.ghost_mode
    }
    pub fn handle_key(&mut self, key: crossterm::event::KeyCode) -> bool {
        match key {
            crossterm::event::KeyCode::Char('q') | crossterm::event::KeyCode::Esc => true,
            crossterm::event::KeyCode::Char('g') => {
                self.focus = Some(Focus::Graph);
                false
            }
            crossterm::event::KeyCode::Char('l') => {
                self.focus = Some(Focus::Logs);
                false
            }
            crossterm::event::KeyCode::Char('i') => {
                self.focus = Some(Focus::Intel);
                false
            }
            _ => false,
        }
    }

    pub fn handle_mouse(&mut self, x: u16, y: u16) {
        self.mouse_position = Some((x, y));
        self.hovered_node = self
            .graph_node_rects
            .iter()
            .find(|(_, rect)| contains(*rect, x, y))
            .map(|(node_id, _)| *node_id);
    }

    pub fn draw(&mut self, frame: &mut Frame<'_>, state: &AppState) {
        if self.ghost_mode {
            self.graph_node_rects.clear();
            self.hovered_node = None;
            draw_ghost_status_bar(frame, state);
            return;
        }

        let panels = Layout::horizontal([
            Constraint::Percentage(30),
            Constraint::Percentage(40),
            Constraint::Percentage(30),
        ])
        .flex(Flex::Start)
        .split(frame.area());

        draw_logs(
            frame,
            panels[0],
            &state.logs,
            self.focus == Some(Focus::Logs),
        );

        let graph_block = panel("Graph [g]", self.focus == Some(Focus::Graph));
        let graph_area = graph_block.inner(panels[1]);
        frame.render_widget(graph_block, panels[1]);
        let graph_layout = GraphLayout::new(&state.nodes, &state.edges, graph_area);
        self.graph_node_rects = graph_layout
            .positions
            .iter()
            .map(|position| (state.nodes[position.node_index].id, position.rect))
            .collect();
        if !self
            .graph_node_rects
            .iter()
            .any(|(node_id, _)| Some(*node_id) == self.hovered_node)
        {
            self.hovered_node = None;
        }
        frame.render_widget(
            SimpleGraph::new(&state.nodes, &state.edges)
                .with_hovered_node(self.hovered_node)
                .with_layout(graph_layout),
            graph_area,
        );
        self.draw_tooltip(frame, graph_area, &state.nodes);

        draw_intel(
            frame,
            panels[2],
            &state.tasks,
            self.focus == Some(Focus::Intel),
        );
    }

    fn draw_tooltip(&self, frame: &mut Frame<'_>, graph_area: Rect, nodes: &[Node]) {
        let Some(node_id) = self.hovered_node else {
            return;
        };
        let Some(node) = nodes.iter().find(|node| node.id == node_id) else {
            return;
        };
        let Some((mouse_x, mouse_y)) = self.mouse_position else {
            return;
        };
        if graph_area.width < 8 || graph_area.height < 3 {
            return;
        }

        let width = graph_area.width.min(40);
        let mut lines = vec![
            Line::from(node.label.clone()),
            Line::from(format!(
                "Kind: {}  Status: {}",
                node_kind(node.kind),
                node_status(node.status)
            )),
        ];
        lines.extend(tooltip_details(node).into_iter().map(Line::from));
        let height = graph_area
            .height
            .min(lines.len().saturating_add(2).min(usize::from(u16::MAX)) as u16);
        let x = mouse_x
            .saturating_add(1)
            .min(graph_area.right().saturating_sub(width))
            .max(graph_area.x);
        let y = mouse_y
            .saturating_add(1)
            .min(graph_area.bottom().saturating_sub(height))
            .max(graph_area.y);
        let tooltip_area = Rect::new(x, y, width, height);

        frame.render_widget(Clear, tooltip_area);
        frame.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: true }).block(
                Block::default()
                    .title("Node details")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Yellow)),
            ),
            tooltip_area,
        );
    }
}

fn tooltip_details(node: &Node) -> Vec<String> {
    if node.kind == NodeKind::Credential
        && node
            .metadata
            .get("redacted")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
    {
        let mut details = node
            .metadata
            .get("variables")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .map(|name| format!("Variable: {name}"))
            .collect::<Vec<_>>();
        details.push("Secret values: redacted".to_owned());
        return details;
    }

    let mut metadata: Vec<_> = node.metadata.iter().collect();
    metadata.sort_by(|left, right| left.0.cmp(right.0));
    metadata
        .into_iter()
        .take(3)
        .map(|(key, value)| format!("{key}: {value}"))
        .collect()
}

fn draw_ghost_status_bar(frame: &mut Frame<'_>, state: &AppState) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }
    let bar_height = area.height.min(3);
    let bar_area = Rect::new(area.x, area.y, area.width, bar_height);
    let text = ghost_status_line(state);

    let line = Line::from(vec![
        Span::styled(
            " GHOST ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(" {text}  ")),
        Span::styled(
            "[d / Ctrl+Z: detach | q: quit]",
            Style::default().fg(Color::DarkGray),
        ),
    ]);

    if bar_height >= 3 {
        frame.render_widget(
            Paragraph::new(line).block(
                Block::default()
                    .title("Ghost Mode")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Cyan)),
            ),
            bar_area,
        );
    } else {
        frame.render_widget(Paragraph::new(line), bar_area);
    }
}

pub(crate) fn ghost_status_line(state: &AppState) -> String {
    let target = state
        .nodes
        .iter()
        .find(|node| {
            matches!(
                node.kind,
                NodeKind::Domain | NodeKind::Ip | NodeKind::Service
            )
        })
        .map_or("none", |node| node.label.as_str());

    let mut active_tools: Vec<&'static str> = state
        .tasks
        .iter()
        .filter(|task| matches!(task.status, TaskStatus::Running | TaskStatus::Queued))
        .map(|task| task_kind(task.kind))
        .collect();
    active_tools.dedup();
    let tools_str = if active_tools.is_empty() {
        "idle".to_owned()
    } else {
        active_tools.join(", ")
    };

    let last_finding = state
        .nodes
        .iter()
        .rev()
        .find(|node| matches!(node.kind, NodeKind::Vuln | NodeKind::Credential))
        .map_or("none", |node| node.label.as_str());

    format!("Target: {target} | Active tools: {tools_str} | Last finding: {last_finding}")
}

fn draw_logs(frame: &mut Frame<'_>, area: Rect, logs: &[LogEntry], focused: bool) {
    let mut entries: Vec<_> = logs.iter().rev().take(100).collect();
    entries.reverse();

    let lines: Vec<Line<'_>> = if entries.is_empty() {
        vec![Line::from(Span::styled(
            "Waiting for activity...",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        entries
            .into_iter()
            .map(|entry| {
                Line::from(vec![
                    Span::styled(
                        format!("[{}] ", log_label(entry.level)),
                        Style::default().fg(log_color(entry.level)),
                    ),
                    Span::raw(entry.message.as_str()),
                ])
            })
            .collect()
    };
    let visible_height = area.height.saturating_sub(2);
    let scroll = lines.len().saturating_sub(visible_height as usize) as u16;
    frame.render_widget(
        Paragraph::new(lines)
            .scroll((scroll, 0))
            .block(panel("Logs [l]", focused)),
        area,
    );
}

fn draw_intel(frame: &mut Frame<'_>, area: Rect, tasks: &[QueuedTask], focused: bool) {
    let mut prioritized: Vec<_> = tasks.iter().collect();
    prioritized.sort_by_key(|task| task_priority(task.status));
    let lines: Vec<Line<'_>> = if prioritized.is_empty() {
        vec![Line::from(Span::styled(
            "No prioritized tasks or findings.",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        prioritized
            .into_iter()
            .take(5)
            .enumerate()
            .map(|(index, task)| {
                let style = if index == 0 {
                    Style::default()
                        .fg(Color::Yellow)
                        .bg(Color::DarkGray)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                Line::from(Span::styled(
                    format!(
                        "{} {} - {}{}",
                        if index == 0 { ">" } else { " " },
                        task_kind(task.kind),
                        task_status(task.status),
                        task.description
                            .as_deref()
                            .map(|description| format!(": {description}"))
                            .unwrap_or_default()
                    ),
                    style,
                ))
            })
            .collect()
    };
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(panel("Actionable Intel [i]", focused)),
        area,
    );
}

fn panel(title: &'static str, focused: bool) -> Block<'static> {
    let border_color = if focused {
        Color::Cyan
    } else {
        Color::DarkGray
    };
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
}

fn log_label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Info => "INFO",
        LogLevel::Warn => "WARN",
        LogLevel::Error => "ERROR",
        LogLevel::Critical => "CRIT",
    }
}

fn log_color(level: LogLevel) -> Color {
    match level {
        LogLevel::Info => Color::Gray,
        LogLevel::Warn => Color::Yellow,
        LogLevel::Error | LogLevel::Critical => Color::Red,
    }
}

fn task_priority(status: TaskStatus) -> u8 {
    match status {
        TaskStatus::Running => 0,
        TaskStatus::Queued => 1,
        TaskStatus::Failed => 2,
        TaskStatus::Completed => 3,
    }
}

fn task_kind(kind: TaskKind) -> &'static str {
    match kind {
        TaskKind::RunNmap => "Run Nmap",
        TaskKind::RunNuclei => "Run Nuclei",
        TaskKind::ReviewMitigation => "Review mitigation",
    }
}

fn task_status(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Queued => "queued",
        TaskStatus::Running => "running",
        TaskStatus::Completed => "completed",
        TaskStatus::Failed => "failed",
    }
}

fn contains(rect: Rect, x: u16, y: u16) -> bool {
    x >= rect.x && x < rect.right() && y >= rect.y && y < rect.bottom()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keyboard_shortcuts_switch_focus_and_quit() {
        let mut ui = Ui::default();

        assert!(!ui.handle_key(crossterm::event::KeyCode::Char('g')));
        assert_eq!(ui.focus, Some(Focus::Graph));
        assert!(!ui.handle_key(crossterm::event::KeyCode::Char('l')));
        assert_eq!(ui.focus, Some(Focus::Logs));
        assert!(ui.handle_key(crossterm::event::KeyCode::Char('q')));
    }

    #[test]
    fn ghost_status_line_shows_target_active_tools_and_last_finding() {
        let mut state = AppState::default();
        state.add_node(Node::new("10.0.0.5", NodeKind::Ip));
        state.add_node(Node::new("CVE-2025-1234", NodeKind::Vuln));
        state.queue_task(QueuedTask::new(TaskKind::RunNmap, None));

        let status = ghost_status_line(&state);
        assert!(status.contains("Target: 10.0.0.5"));
        assert!(status.contains("Active tools: Run Nmap"));
        assert!(status.contains("Last finding: CVE-2025-1234"));
    }

    #[test]
    fn redacted_credential_tooltip_shows_names_without_secret_values() {
        let mut credential = Node::new("redacted:.env", NodeKind::Credential);
        credential
            .metadata
            .insert("variables".to_owned(), json!(["DB_PASSWORD"]));
        credential
            .metadata
            .insert("redacted".to_owned(), json!(true));
        credential
            .metadata
            .insert("source".to_owned(), json!("mock_http/.env"));
        credential
            .metadata
            .insert("value".to_owned(), json!("hunter2"));

        let details = tooltip_details(&credential).join("\n");

        assert!(details.contains("DB_PASSWORD"));
        assert!(details.contains("Secret values: redacted"));
        assert!(!details.contains("hunter2"));
        assert!(!details.contains("mock_http/.env"));
    }
}
