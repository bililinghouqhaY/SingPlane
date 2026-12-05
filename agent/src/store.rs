use crate::{activity::FileId, storage::Store};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ActivityState {
    pub path: Option<PathBuf>,
    pub file_id: Option<FileId>,
    pub offset: u64,
    pub skip_line: bool,
    pub desired_tracking: Option<bool>,
}

impl Store {
    pub fn activity_state(&self) -> Result<ActivityState> {
        let data = self.text("activity_cursor.json")?;
        if data.is_empty() {
            return Ok(ActivityState::default());
        }
        Ok(serde_json::from_str(&data)?)
    }

    pub fn save_activity_state(&self, state: &ActivityState) -> Result<()> {
        self.set_text("activity_cursor.json", &serde_json::to_string(state)?)
    }
}
