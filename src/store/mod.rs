use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crate::analyzer::{BlockedEntry, Config, TelegramNotifyPolicy};

/// On-disk JSON state of the standalone attack analyzer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistentState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Config>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_ips: Vec<BlockedEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub telegram_bot_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub telegram_chat_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub telegram_api_base: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram_policy: Option<TelegramNotifyPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_mode_until: Option<chrono::DateTime<chrono::Utc>>,
}

/// Thread-safe atomic JSON file persistence (`state.json.tmp` -> `rename`).
pub struct StateStore {
    path: Option<PathBuf>,
    state: RwLock<PersistentState>,
}

impl StateStore {
    /// Opens existing state from `path`, or initializes empty state if missing.
    /// An empty path disables disk persistence (memory-only mode).
    pub fn open(path: &str) -> io::Result<Self> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Ok(Self {
                path: None,
                state: RwLock::new(PersistentState::default()),
            });
        }
        let pb = PathBuf::from(trimmed);
        let state = match fs::read(&pb) {
            Ok(raw) if raw.is_empty() => PersistentState::default(),
            Ok(raw) => serde_json::from_slice(&raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => PersistentState::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path: Some(pb),
            state: RwLock::new(state),
        })
    }

    pub fn snapshot(&self) -> PersistentState {
        self.state.read().unwrap().clone()
    }

    pub fn save_config(&self, cfg: Config) -> io::Result<()> {
        let mut st = self.state.write().unwrap();
        st.config = Some(cfg);
        self.flush_locked(&st)
    }

    pub fn save_blocked(&self, list: Vec<BlockedEntry>) -> io::Result<()> {
        let mut st = self.state.write().unwrap();
        st.blocked_ips = list;
        self.flush_locked(&st)
    }

    pub fn save_trusted_ips(&self, ips: Vec<String>) -> io::Result<()> {
        let mut st = self.state.write().unwrap();
        st.trusted_ips = ips;
        self.flush_locked(&st)
    }

    pub fn save_telegram(&self, bot_token: Option<String>, chat_id: Option<String>) -> io::Result<()> {
        let mut st = self.state.write().unwrap();
        if let Some(tok) = bot_token {
            st.telegram_bot_token = tok;
        }
        if let Some(chat) = chat_id {
            st.telegram_chat_id = chat;
        }
        self.flush_locked(&st)
    }

    pub fn save_telegram_api_base(&self, api_base: String) -> io::Result<()> {
        let mut st = self.state.write().unwrap();
        st.telegram_api_base = api_base.trim().trim_end_matches('/').to_string();
        self.flush_locked(&st)
    }

    pub fn telegram_api_base(&self) -> String {
        self.state.read().unwrap().telegram_api_base.clone()
    }

    pub fn save_telegram_policy(&self, policy: TelegramNotifyPolicy) -> io::Result<()> {
        let mut st = self.state.write().unwrap();
        st.telegram_policy = Some(policy.normalized());
        self.flush_locked(&st)
    }

    pub fn telegram_policy(&self) -> TelegramNotifyPolicy {
        self.state
            .read()
            .unwrap()
            .telegram_policy
            .clone()
            .unwrap_or_default()
            .normalized()
    }

    pub fn save_learning_mode_until(
        &self,
        until: Option<chrono::DateTime<chrono::Utc>>,
    ) -> io::Result<()> {
        let mut st = self.state.write().unwrap();
        st.learning_mode_until = until;
        self.flush_locked(&st)
    }

    pub fn learning_mode_until(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        self.state.read().unwrap().learning_mode_until
    }

    pub fn telegram_settings(&self) -> (String, String) {
        let st = self.state.read().unwrap();
        (st.telegram_bot_token.clone(), st.telegram_chat_id.clone())
    }

    fn flush_locked(&self, state: &PersistentState) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() && dir != Path::new(".") {
                fs::create_dir_all(dir)?;
            }
        }
        let data = serde_json::to_vec_pretty(state)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        fs::write(&tmp, &data)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path)
    }
}
