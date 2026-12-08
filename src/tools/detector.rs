use crate::state::AppState;

pub use crate::strategy::{detect_strategy, Strategy};

/// Inspects [`AppState`] nodes and metadata to determine the active [`Strategy`].
#[derive(Debug, Default, Clone, Copy)]
pub struct EnvironmentDetector;

impl EnvironmentDetector {
    pub fn new() -> Self {
        Self
    }

    /// Detects the appropriate [`Strategy`] from the current [`AppState`].
    pub fn detect(state: &AppState) -> Strategy {
        detect_strategy(state)
    }

    /// Detects the strategy from `state` and updates `state.strategy` in place.
    pub fn detect_and_set(state: &mut AppState) -> Strategy {
        let strategy = detect_strategy(state);
        state.strategy = strategy;
        strategy
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::state::{Node, NodeKind};

    #[test]
    fn detector_delegates_to_detect_strategy() {
        let mut state = AppState::default();
        let mut node = Node::new("10.0.0.10", NodeKind::Service);
        node.metadata.insert("port".to_owned(), json!(445));
        state.add_node(node);

        assert_eq!(EnvironmentDetector::detect(&state), Strategy::Windows);
        assert_eq!(
            EnvironmentDetector::detect_and_set(&mut state),
            Strategy::Windows
        );
        assert_eq!(state.strategy, Strategy::Windows);
    }
}
