use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use tokio::fs;
use tokio_rusqlite::{
    Connection, params,
    rusqlite::{self, OptionalExtension, Row, Transaction, types::Type},
};

use crate::crypto::StorageKey;

const DATABASE_FILE_NAME: &str = "messages-v2.sqlite3";
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS messages (
    peer TEXT NOT NULL,
    id TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
    body TEXT NOT NULL,
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    status TEXT NOT NULL CHECK (status IN ('pending', 'delivered')),
    PRIMARY KEY (peer, id)
);
CREATE INDEX IF NOT EXISTS messages_peer_created_at
    ON messages (peer, created_at, id);
CREATE VIRTUAL TABLE IF NOT EXISTS message_search
    USING fts5(peer UNINDEXED, id UNINDEXED, body, tokenize = 'unicode61');
";

const SCHEMA_VERSION: i64 = 1;
#[cfg(test)]
static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageDirection {
    Incoming,
    Outgoing,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageStatus {
    Pending,
    Delivered,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatMessage {
    pub id: String,
    pub peer: EndpointId,
    pub direction: MessageDirection,
    pub body: String,
    pub created_at: u64,
    pub status: MessageStatus,
}

pub(crate) struct MessageStore {
    db: Connection,
}

impl MessageStore {
    pub(crate) async fn open(root: PathBuf, key: StorageKey) -> Result<std::sync::Arc<Self>> {
        fs::create_dir_all(&root)
            .await
            .with_context(|| format!("failed to create chat history folder {}", root.display()))?;
        let database_path = root.join(DATABASE_FILE_NAME);
        let db = Connection::open(&database_path).await.with_context(|| {
            format!(
                "failed to open chat history database {}",
                database_path.display()
            )
        })?;
        let key_hex = hex::encode(key.as_bytes());
        let key_statement = format!("PRAGMA key = \"x'{key_hex}'\"");
        db.call(move |connection| -> Result<()> {
            connection
                .execute_batch(&key_statement)
                .context("failed to set chat history database key")?;
            let _: String = connection
                .query_row("SELECT sqlite3mc_version()", [], |row| row.get(0))
                .context("SQLite3MC version function is unavailable")?;
            let cipher: String = connection
                .query_row("PRAGMA cipher", [], |row| row.get(0))
                .context("failed to query active SQLite3MC cipher")?;
            let legacy: i64 = connection.query_row(
                "SELECT sqlite3mc_config('chacha20', 'legacy')",
                [],
                |row| row.get(0),
            )?;
            if cipher != "chacha20" || legacy != 0 {
                bail!("SQLite3MC native ChaCha20 mode is unavailable");
            }
            let _: i64 = connection
                .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
                .context("failed to verify chat history database key")?;
            let _: String =
                connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
            connection.pragma_update(None, "synchronous", "FULL")?;
            let schema_version: i64 =
                connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
            if schema_version > SCHEMA_VERSION {
                bail!("chat history database schema is newer than this version of Pal2Pal");
            }
            connection.execute_batch(SCHEMA)?;
            connection.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            Ok(())
        })
        .await
        .map_err(|error| {
            anyhow!("failed to initialize encrypted chat history database: {error}")
        })?;

        Ok(std::sync::Arc::new(Self { db }))
    }

    pub(crate) async fn insert_outgoing(
        &self,
        peer: EndpointId,
        id: [u8; 16],
        body: String,
    ) -> Result<ChatMessage> {
        let peer_text = peer.to_string();
        let id = hex::encode(id);
        let now = now_millis()?;
        Ok(self
            .db
            .call(move |connection| -> Result<ChatMessage> {
                let exists: bool = connection.query_row(
                    "SELECT EXISTS(SELECT 1 FROM messages WHERE peer = ?1 AND id = ?2)",
                    params![peer_text, id],
                    |row| row.get(0),
                )?;
                if exists {
                    bail!("duplicate message id in chat history");
                }
                let latest: Option<i64> = connection.query_row(
                    "SELECT MAX(created_at) FROM messages WHERE peer = ?1",
                    [&peer_text],
                    |row| row.get(0),
                )?;
                let message = ChatMessage {
                    id,
                    peer,
                    direction: MessageDirection::Outgoing,
                    body,
                    created_at: next_created_at(latest, now)?,
                    status: MessageStatus::Pending,
                };
                let transaction = connection.transaction()?;
                write_message(&transaction, &message)?;
                transaction.commit()?;
                Ok(message)
            })
            .await
            .map_err(|error| anyhow!("failed to save outgoing chat message: {error}"))?)
    }

    pub(crate) async fn insert_incoming(
        &self,
        peer: EndpointId,
        id: [u8; 16],
        body: String,
    ) -> Result<(ChatMessage, bool)> {
        let peer_text = peer.to_string();
        let id = hex::encode(id);
        let now = now_millis()?;
        Ok(self
            .db
            .call(move |connection| -> Result<(ChatMessage, bool)> {
                if let Some(message) = connection
                    .query_row(
                        "SELECT peer, id, direction, body, created_at, status
                         FROM messages WHERE peer = ?1 AND id = ?2",
                        params![peer_text, id],
                        row_to_message,
                    )
                    .optional()?
                {
                    return Ok((message, false));
                }

                let latest: Option<i64> = connection.query_row(
                    "SELECT MAX(created_at) FROM messages WHERE peer = ?1",
                    [&peer_text],
                    |row| row.get(0),
                )?;
                let message = ChatMessage {
                    id,
                    peer,
                    direction: MessageDirection::Incoming,
                    body,
                    created_at: next_created_at(latest, now)?,
                    status: MessageStatus::Delivered,
                };
                let transaction = connection.transaction()?;
                write_message(&transaction, &message)?;
                transaction.commit()?;
                Ok((message, true))
            })
            .await
            .map_err(|error| anyhow!("failed to save incoming chat message: {error}"))?)
    }

    pub(crate) async fn mark_delivered(
        &self,
        peer: EndpointId,
        id: &str,
    ) -> Result<Option<ChatMessage>> {
        let peer_text = peer.to_string();
        let id = id.to_owned();
        Ok(self
            .db
            .call(move |connection| -> Result<Option<ChatMessage>> {
                let transaction = connection.transaction()?;
                let changed = transaction.execute(
                    "UPDATE messages SET status = 'delivered'
                     WHERE peer = ?1 AND id = ?2
                       AND direction = 'outgoing' AND status = 'pending'",
                    params![peer_text, id],
                )?;
                if changed == 0 {
                    return Ok(None);
                }
                let message = transaction.query_row(
                    "SELECT peer, id, direction, body, created_at, status
                     FROM messages WHERE peer = ?1 AND id = ?2",
                    params![peer_text, id],
                    row_to_message,
                )?;
                transaction.commit()?;
                Ok(Some(message))
            })
            .await
            .map_err(|error| anyhow!("failed to update chat delivery status: {error}"))?)
    }

    pub(crate) async fn pending(&self, peer: EndpointId) -> Result<Vec<ChatMessage>> {
        let peer_text = peer.to_string();
        self.db
            .call(move |connection| {
                let mut statement = connection.prepare(
                    "SELECT peer, id, direction, body, created_at, status
                     FROM messages
                     WHERE peer = ?1 AND direction = 'outgoing' AND status = 'pending'
                     ORDER BY created_at, id",
                )?;
                let rows = statement.query_map([peer_text], row_to_message)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .await
            .context("failed to load pending chat messages")
    }

    pub(crate) async fn history(&self, peer: EndpointId, limit: usize) -> Result<Vec<ChatMessage>> {
        let limit = i64::try_from(limit).context("chat history limit is too large")?;
        let peer_text = peer.to_string();
        self.db
            .call(move |connection| {
                let mut statement = connection.prepare(
                    "SELECT peer, id, direction, body, created_at, status FROM (
                         SELECT peer, id, direction, body, created_at, status
                         FROM messages WHERE peer = ?1
                         ORDER BY created_at DESC, id DESC LIMIT ?2
                     )
                     ORDER BY created_at, id",
                )?;
                let rows = statement.query_map(params![peer_text, limit], row_to_message)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .await
            .context("failed to load chat history")
    }

    pub(crate) async fn pending_peers(&self) -> Result<Vec<EndpointId>> {
        let peers = self
            .db
            .call(|connection| {
                let mut statement = connection.prepare(
                    "SELECT DISTINCT peer FROM messages
                     WHERE direction = 'outgoing' AND status = 'pending'",
                )?;
                let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .await
            .context("failed to load pending chat conversations")?;

        peers
            .into_iter()
            .map(|peer| {
                peer.parse()
                    .with_context(|| format!("invalid peer id in chat history: {peer}"))
            })
            .collect()
    }
}

fn write_message(transaction: &Transaction<'_>, message: &ChatMessage) -> rusqlite::Result<()> {
    let created_at = i64::try_from(message.created_at).map_err(|error| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            error,
        )))
    })?;
    transaction.execute(
        "INSERT INTO messages (peer, id, direction, body, created_at, status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            message.peer.to_string(),
            message.id,
            direction_name(message.direction),
            message.body,
            created_at,
            status_name(message.status),
        ],
    )?;
    transaction.execute(
        "INSERT INTO message_search (peer, id, body) VALUES (?1, ?2, ?3)",
        params![message.peer.to_string(), message.id, message.body],
    )?;
    Ok(())
}

fn row_to_message(row: &Row<'_>) -> rusqlite::Result<ChatMessage> {
    let peer_text: String = row.get(0)?;
    let peer = peer_text.parse::<EndpointId>().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error.to_string(),
            )),
        )
    })?;
    let direction_text: String = row.get(2)?;
    let direction = match direction_text.as_str() {
        "incoming" => MessageDirection::Incoming,
        "outgoing" => MessageDirection::Outgoing,
        _ => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                2,
                Type::Text,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid chat message direction",
                )),
            ));
        }
    };
    let created_at: i64 = row.get(4)?;
    let created_at = u64::try_from(created_at).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            Type::Integer,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
        )
    })?;
    let status_text: String = row.get(5)?;
    let status = match status_text.as_str() {
        "pending" => MessageStatus::Pending,
        "delivered" => MessageStatus::Delivered,
        _ => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                5,
                Type::Text,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid chat message status",
                )),
            ));
        }
    };

    Ok(ChatMessage {
        id: row.get(1)?,
        peer,
        direction,
        body: row.get(3)?,
        created_at,
        status,
    })
}

fn direction_name(direction: MessageDirection) -> &'static str {
    match direction {
        MessageDirection::Incoming => "incoming",
        MessageDirection::Outgoing => "outgoing",
    }
}

fn status_name(status: MessageStatus) -> &'static str {
    match status {
        MessageStatus::Pending => "pending",
        MessageStatus::Delivered => "delivered",
    }
}

pub(crate) fn default_storage_dir(app_data_dir: &Path, identity: EndpointId) -> PathBuf {
    app_data_dir.join("chat-history").join(identity.to_string())
}

fn now_millis() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_millis() as u64)
}

fn next_created_at(latest: Option<i64>, now: u64) -> Result<u64> {
    let Some(latest) = latest else {
        return Ok(now);
    };
    let latest = u64::try_from(latest).context("chat history timestamp is invalid")?;
    let next = latest
        .checked_add(1)
        .ok_or_else(|| anyhow!("chat history timestamp is out of range"))?;
    Ok(now.max(next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::derive_storage_key;
    use iroh::SecretKey;

    fn test_directory() -> PathBuf {
        std::env::temp_dir().join(format!(
            "pal2pal-message-store-test-{}-{}",
            std::process::id(),
            NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[tokio::test]
    async fn encrypted_history_survives_reopen_and_preserves_delivery_state() {
        let root = test_directory();
        let key = derive_storage_key(&SecretKey::generate()).unwrap();
        let peer = SecretKey::generate().public();

        let store = MessageStore::open(root.clone(), key.clone()).await.unwrap();
        let synchronous: i64 = store
            .db
            .call(|connection| connection.query_row("PRAGMA synchronous", [], |row| row.get(0)))
            .await
            .unwrap();
        assert_eq!(synchronous, 2);
        let outgoing = store
            .insert_outgoing(peer, [1; 16], "offline message".to_owned())
            .await
            .unwrap();
        let (incoming, inserted) = store
            .insert_incoming(peer, [2; 16], "reply".to_owned())
            .await
            .unwrap();
        assert!(inserted);
        assert!(incoming.created_at > outgoing.created_at);

        let (duplicate, inserted) = store
            .insert_incoming(peer, [2; 16], "different body".to_owned())
            .await
            .unwrap();
        assert!(!inserted);
        assert_eq!(duplicate.body, "reply");

        let search_hits: i64 = store
            .db
            .call(|connection| {
                connection.query_row(
                    "SELECT count(*) FROM message_search WHERE message_search MATCH 'offline'",
                    [],
                    |row| row.get(0),
                )
            })
            .await
            .unwrap();
        assert_eq!(search_hits, 1);
        store.db.clone().close().await.unwrap();
        drop(store);

        let store = MessageStore::open(root.clone(), key.clone()).await.unwrap();
        assert_eq!(store.pending(peer).await.unwrap().len(), 1);
        let history = store.history(peer, 10).await.unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].id, outgoing.id);
        assert_eq!(history[1].id, incoming.id);

        let delivered = store
            .mark_delivered(peer, &outgoing.id)
            .await
            .unwrap()
            .expect("pending outgoing message should be marked delivered");
        assert!(matches!(delivered.status, MessageStatus::Delivered));
        assert!(store.pending(peer).await.unwrap().is_empty());
        store.db.clone().close().await.unwrap();
        drop(store);

        let store = MessageStore::open(root.clone(), key).await.unwrap();
        assert!(matches!(
            store.history(peer, 10).await.unwrap()[0].status,
            MessageStatus::Delivered
        ));
        store.db.clone().close().await.unwrap();
        drop(store);
        fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn an_incorrect_database_key_is_rejected() {
        let root = test_directory();
        let first_key = derive_storage_key(&SecretKey::generate()).unwrap();
        let wrong_key = derive_storage_key(&SecretKey::generate()).unwrap();
        let store = MessageStore::open(root.clone(), first_key).await.unwrap();
        store.db.clone().close().await.unwrap();
        drop(store);

        assert!(MessageStore::open(root.clone(), wrong_key).await.is_err());
        fs::remove_dir_all(root).await.unwrap();
    }
}
