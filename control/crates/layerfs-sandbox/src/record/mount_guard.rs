//! In-flight mount placeholder records (`workspace/<id>.mounting`):
//! written under a short Sandbox guard so concurrent mounts serialize on
//! name uniqueness and capacity without holding `serve.lock` across
//! daemon bind or kernel mount. Dead-owner placeholders are reaped by
//! the next mount or non-forced remove.

use layerfs_home::disk::{private_dir, read_record, write_entity};
use layerfs_home::record::process::{identity, recorded_alive};
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, SdkRefusal>;

const VERSION: i64 = 1;
const EXTENSION: &str = "mounting";

/// One in-flight Workspace mount reservation (`<sandbox>/workspace/<id>.mounting`).
#[derive(Clone, Debug, PartialEq)]
pub struct MountingRecord {
    /// 64-hex Workspace id reserved for the in-flight mount.
    pub id: String,
    /// Store name the mount targets.
    pub store: String,
    /// Requested Workspace name inside the Sandbox, if named.
    pub name: Option<String>,
    /// Project name within the Store.
    pub project: String,
    /// Requested Branch name, if known.
    pub branch: Option<String>,
    /// Whether this mount passed the Sandbox capacity check and is binding/attaching.
    pub admitted: bool,
    /// Process identity (`pid`, `pid_start`, `pid_boot`) of the reserving mount caller.
    pub owner: SdkValue,
    /// Creation timestamp (seconds since UNIX epoch).
    pub created: i64,
}

impl MountingRecord {
    /// New placeholder owned by this process for an in-flight mount.
    pub fn new(
        id: String,
        store: String,
        name: Option<String>,
        project: String,
        branch: Option<String>,
    ) -> Self {
        let created = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        Self {
            id,
            store,
            name,
            project,
            branch,
            admitted: false,
            owner: SdkValue::Map(
                identity()
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v))
                    .collect(),
            ),
            created,
        }
    }

    /// Encodes this placeholder record as an [`SdkValue`] map.
    pub fn encode(&self) -> SdkValue {
        let mut fields = vec![
            ("v".to_owned(), SdkValue::Int(VERSION)),
            ("id".to_owned(), SdkValue::text(&self.id)),
            ("store".to_owned(), SdkValue::text(&self.store)),
            ("project".to_owned(), SdkValue::text(&self.project)),
            ("admitted".to_owned(), SdkValue::Bool(self.admitted)),
            ("owner".to_owned(), self.owner.clone()),
            ("created".to_owned(), SdkValue::Int(self.created)),
        ];
        if let Some(name) = &self.name {
            fields.push(("name".to_owned(), SdkValue::text(name)));
        }
        if let Some(branch) = &self.branch {
            fields.push(("branch".to_owned(), SdkValue::text(branch)));
        }
        SdkValue::Map(fields)
    }

    /// Decodes a [`MountingRecord`] from persistence JSON, if well-formed.
    pub fn decode(value: &SdkValue) -> Option<Self> {
        let id = value.get_text("id")?.to_owned();
        let store = value.get_text("store")?.to_owned();
        let project = value.get_text("project").unwrap_or_default().to_owned();
        let branch = value.get_text("branch").map(str::to_owned);
        let name = value.get_text("name").map(str::to_owned);
        let admitted = value.get_bool("admitted");
        let owner = value.get("owner").cloned().unwrap_or(SdkValue::Null);
        let created = value.get_int("created").unwrap_or(0);
        Some(Self {
            id,
            store,
            name,
            project,
            branch,
            admitted,
            owner,
            created,
        })
    }

    /// Whether the process recorded as owning this placeholder still runs.
    pub fn owner_alive(&self) -> bool {
        recorded_alive(&self.owner)
    }
}

/// Path to `<directory>/workspace/<id>.mounting`.
pub fn path(directory: &Path, id: &str) -> PathBuf {
    directory
        .join("workspace")
        .join(format!("{id}.{EXTENSION}"))
}

/// RAII handle owning one `<directory>/workspace/<id>.mounting` file;
/// deletes it on failure/abort unless explicitly finalized via [`Guard::remove`].
pub struct Guard {
    path: Option<PathBuf>,
}

impl Guard {
    /// Marks `record` admitted for capacity accounting and updates its placeholder.
    pub fn mark_admitted(&self, record: &mut MountingRecord) -> Result<()> {
        record.admitted = true;
        if let Some(file) = &self.path {
            write_entity(file, &record.encode())?;
        }
        Ok(())
    }

    /// Removes the placeholder file explicitly (called after saving the final Workspace record).
    pub fn remove(mut self) {
        if let Some(file) = self.path.take() {
            let _ = std::fs::remove_file(file);
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(file) = self.path.take() {
            let _ = std::fs::remove_file(file);
        }
    }
}

/// Writes `record` under `<directory>/workspace/<id>.mounting` and returns its cleanup guard.
pub fn write_new(directory: &Path, record: &MountingRecord) -> Result<Guard> {
    let folder = directory.join("workspace");
    private_dir(&folder)?;
    let file = path(directory, &record.id);
    write_entity(&file, &record.encode())?;
    Ok(Guard { path: Some(file) })
}

/// Reads `<directory>/workspace/*.mounting`, deleting any placeholder whose owner
/// process has died, and returns the surviving live placeholders.
pub fn reap_and_list(directory: &Path) -> Result<Vec<MountingRecord>> {
    let folder = directory.join("workspace");
    let entries = match std::fs::read_dir(&folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(layerfs_home::reply::outcome::failed(error)),
    };
    let mut live = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let entry_path = entry.path();
        if entry_path.extension().and_then(|s| s.to_str()) != Some(EXTENSION) {
            continue;
        }
        let Ok(Some(value)) = read_record(&entry_path) else {
            continue;
        };
        let Some(record) = MountingRecord::decode(&value) else {
            continue;
        };
        if record.owner_alive() {
            live.push(record);
        } else {
            let _ = std::fs::remove_file(&entry_path);
        }
    }
    Ok(live)
}
