use crate::models::EasmState;
use chrono::Utc;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs;
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct JsonStore {
    pub file_path: PathBuf,
    pub state: Arc<RwLock<EasmState>>,
}

impl JsonStore {
    pub async fn load_or_init(path: impl AsRef<Path>) -> Result<Self, String> {
        let file_path = path.as_ref().to_path_buf();
        if let Some(parent) = file_path.parent() {
            fs::create_dir_all(parent)
                .await
                .map_err(|e| format!("Failed to create data directory: {e}"))?;
        }

        let state = if file_path.exists() {
            let raw = fs::read_to_string(&file_path)
                .await
                .map_err(|e| format!("Failed to read JSON file: {e}"))?;
            serde_json::from_str::<EasmState>(&raw)
                .map_err(|e| format!("Invalid JSON in state file: {e}"))?
        } else {
            let initial = EasmState::default();
            let serialized = serde_json::to_string_pretty(&initial)
                .map_err(|e| format!("Failed to serialize initial state: {e}"))?;
            fs::write(&file_path, serialized)
                .await
                .map_err(|e| format!("Failed to write initial JSON file: {e}"))?;
            initial
        };

        Ok(Self {
            file_path,
            state: Arc::new(RwLock::new(state)),
        })
    }

    pub async fn save(&self) -> Result<(), String> {
        let mut guard = self.state.write().await;
        guard.last_updated = Utc::now();
        let serialized = serde_json::to_string_pretty(&*guard)
            .map_err(|e| format!("Failed to serialize state: {e}"))?;
        drop(guard);

        let tmp_path = self.file_path.with_extension("json.tmp");
        fs::write(&tmp_path, serialized)
            .await
            .map_err(|e| format!("Failed to write temp JSON file: {e}"))?;
        fs::rename(&tmp_path, &self.file_path)
            .await
            .map_err(|e| format!("Failed to replace JSON state file: {e}"))?;

        Ok(())
    }

    pub async fn reload(&self) -> Result<EasmState, String> {
        let raw = fs::read_to_string(&self.file_path)
            .await
            .map_err(|e| format!("Failed to read JSON file: {e}"))?;
        let parsed = serde_json::from_str::<EasmState>(&raw)
            .map_err(|e| format!("Invalid JSON in state file: {e}"))?;
        let mut guard = self.state.write().await;
        *guard = parsed.clone();
        Ok(parsed)
    }

    pub async fn replace_state(&self, mut new_state: EasmState) -> Result<EasmState, String> {
        new_state.last_updated = Utc::now();
        {
            let mut guard = self.state.write().await;
            *guard = new_state.clone();
        }
        self.save().await?;
        Ok(new_state)
    }
}
