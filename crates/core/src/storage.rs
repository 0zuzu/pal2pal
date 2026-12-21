use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use iroh::{EndpointAddr, EndpointId};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::fs;
use tokio_rusqlite::{
    Connection, params,
    rusqlite::{self, OptionalExtension, Row, Transaction, types::Type},
};

use crate::{
    crypto::StorageKey,
    offers::{ChatAttachment, Offer},
    pal_id::PalId,
    pals::PalProfile,
};

const DATABASE_FILE_NAME: &str = "messages-v2.sqlite3";
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS messages (
    local_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    peer TEXT NOT NULL,
    id TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
    body TEXT NOT NULL,
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'failed')),
    failure_reason TEXT,
    attachment BLOB,
    UNIQUE (peer, id)
);
CREATE INDEX IF NOT EXISTS messages_peer_local_seq
    ON messages (peer, local_seq);
CREATE TABLE IF NOT EXISTS chat_read_markers (
    peer TEXT PRIMARY KEY,
    last_read_seq INTEGER NOT NULL CHECK (last_read_seq >= 0)
);
CREATE VIRTUAL TABLE IF NOT EXISTS message_search
    USING fts5(peer UNINDEXED, id UNINDEXED, body, tokenize = 'unicode61');
CREATE TABLE IF NOT EXISTS meeting_key (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    secret_key BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS meeting_tickets (
    ticket_id TEXT PRIMARY KEY,
    secret BLOB NOT NULL UNIQUE CHECK (length(secret) = 4),
    label TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    uses_total INTEGER NOT NULL DEFAULT 1,
    uses_consumed INTEGER NOT NULL DEFAULT 0,
    closed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS meeting_requests (
    request_id TEXT PRIMARY KEY,
    ticket_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'accepted', 'declined')),
    invitee_pal_id TEXT NOT NULL,
    invitee_profile TEXT NOT NULL,
    invitee_main_addr TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    decided_at INTEGER,
    acked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS meeting_requests_ticket_state
    ON meeting_requests (ticket_id, state);
CREATE TABLE IF NOT EXISTS file_grants (
    grant_id TEXT NOT NULL,
    pal_id TEXT NOT NULL,
    PRIMARY KEY (grant_id, pal_id)
);
CREATE TABLE IF NOT EXISTS outgoing_invites (
    request_id TEXT PRIMARY KEY,
    ticket TEXT NOT NULL,
    issuer_profile TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state = 'awaiting_issuer'),
    created_at INTEGER NOT NULL,
    give_up_at INTEGER NOT NULL
);
";

const SCHEMA_VERSION: i64 = 7;
pub(crate) const MEETING_REQUEST_TTL_SECS: u64 = 24 * 60 * 60;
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
    Sending,
    Retrying,
    Delivered,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatMessage {
    pub id: String,
    pub peer: EndpointId,
    pub local_seq: i64,
    pub direction: MessageDirection,
    pub body: String,
    pub attachment: Option<ChatAttachment>,
    /// Unix timestamp in milliseconds.
    pub created_at: u64,
    pub status: MessageStatus,
    pub failure_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSummary {
    pub peer: EndpointId,
    pub last_message_preview: String,
    pub last_message_direction: MessageDirection,
    /// Unix timestamp in milliseconds.
    pub last_message_at: u64,
    pub latest_local_seq: i64,
    pub unread_count: u64,
}

pub(crate) struct MessageStore {
    db: Connection,
}

#[derive(Clone, Debug)]
pub(crate) struct StoredTicket {
    pub ticket_id: [u8; 16],
    pub secret: [u8; 4],
    pub label: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub uses_total: u64,
    pub uses_consumed: u64,
    pub closed: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct StoredRequest {
    pub request_id: [u8; 16],
    pub ticket_id: [u8; 16],
    pub state: String,
    pub invitee_pal_id: crate::pal_id::PalId,
    pub invitee_profile: PalProfile,
    pub invitee_main_addr: EndpointAddr,
    pub created_at: u64,
    pub ticket_label: String,
}

#[derive(Clone, Debug)]
pub(crate) struct OutgoingInvite {
    pub request_id: [u8; 16],
    pub ticket: String,
    pub issuer_profile: PalProfile,
    pub created_at: u64,
    pub give_up_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StoredFileGrant {
    pub grant_id: crate::offers::GrantId,
    pub pal_id: PalId,
}

#[derive(Clone)]
pub(crate) struct MeetingStore {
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
            if schema_version < 3 {
                connection.execute_batch(
                    "DROP TABLE IF EXISTS outgoing_invites;
                     DROP TABLE IF EXISTS meeting_requests;
                     DROP TABLE IF EXISTS meeting_tickets;
                     DROP TABLE IF EXISTS meeting_key;",
                )?;
            }
            if schema_version < 5 {
                connection.execute_batch(
                    "DROP TABLE IF EXISTS outgoing_invites;
                     DROP TABLE IF EXISTS meeting_requests;
                     DROP TABLE IF EXISTS meeting_tickets;",
                )?;
            }
            if schema_version < 4 {
                let transaction = connection.transaction()?;
                let has_messages: bool = transaction.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'messages')",
                    [],
                    |row| row.get(0),
                )?;
                if has_messages {
                    transaction.execute_batch(
                        "CREATE TABLE messages_v4 (
                             local_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                             peer TEXT NOT NULL,
                             id TEXT NOT NULL,
                             direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
                             body TEXT NOT NULL,
                             created_at INTEGER NOT NULL CHECK (created_at >= 0),
                             status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'failed')),
                             failure_reason TEXT,
                             attachment BLOB,
                             UNIQUE (peer, id)
                         );
                         INSERT INTO messages_v4 (peer, id, direction, body, created_at, status, attachment)
                             SELECT peer, id, direction, body, created_at, status, NULL
                             FROM messages ORDER BY peer, created_at, id;
                         DROP TABLE messages;
                         ALTER TABLE messages_v4 RENAME TO messages;",
                    )?;
                }
                transaction.execute_batch(SCHEMA)?;
                transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                transaction.commit()?;
            } else {
                let transaction = connection.transaction()?;
                if schema_version < 6 {
                    transaction.execute("ALTER TABLE messages ADD COLUMN attachment BLOB", [])?;
                }
                if schema_version == 6 {
                    transaction.execute(
                        "ALTER TABLE file_grants RENAME COLUMN offer_id TO grant_id",
                        [],
                    )?;
                }
                transaction.execute_batch(SCHEMA)?;
                transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                transaction.commit()?;
            }
            Ok(())
        })
        .await
        .map_err(|error| {
            anyhow!("failed to initialize encrypted chat history database: {error}")
        })?;

        Ok(std::sync::Arc::new(Self { db }))
    }

    #[cfg(test)]
    pub(crate) async fn close(&self) -> Result<()> {
        self.db
            .clone()
            .close()
            .await
            .context("failed to close chat history database")
    }

    pub(crate) fn meeting_store(&self) -> MeetingStore {
        MeetingStore {
            db: self.db.clone(),
        }
    }

    pub(crate) async fn add_file_grant(
        &self,
        grant_id: crate::offers::GrantId,
        pal_id: PalId,
    ) -> Result<()> {
        self.db
            .call(move |connection| -> rusqlite::Result<()> {
                connection.execute(
                    "INSERT OR IGNORE INTO file_grants (grant_id, pal_id) VALUES (?1, ?2)",
                    params![hex::encode(grant_id), pal_id.to_string()],
                )?;
                Ok(())
            })
            .await
            .context("failed to persist file grant")
    }

    pub(crate) async fn remove_file_grant(&self, grant_id: crate::offers::GrantId) -> Result<()> {
        self.db
            .call(move |connection| -> rusqlite::Result<()> {
                connection.execute(
                    "DELETE FROM file_grants WHERE grant_id = ?1",
                    [hex::encode(grant_id)],
                )?;
                Ok(())
            })
            .await
            .context("failed to revoke file grant")
    }

    pub(crate) async fn file_grants(&self) -> Result<Vec<StoredFileGrant>> {
        self.db
            .call(|connection| {
                let mut statement = connection.prepare(
                    "SELECT grant_id, pal_id FROM file_grants ORDER BY grant_id, pal_id",
                )?;
                let rows = statement.query_map([], |row| {
                    let grant_id: String = row.get(0)?;
                    let pal_id: String = row.get(1)?;
                    Ok(StoredFileGrant {
                        grant_id: parse_id_text(&grant_id)?,
                        pal_id: pal_id.parse::<PalId>().map_err(|error| {
                            rusqlite::Error::FromSqlConversionFailure(
                                1,
                                Type::Text,
                                Box::new(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    error.to_string(),
                                )),
                            )
                        })?,
                    })
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .await
            .context("failed to load file grants")
    }

    pub(crate) async fn incoming_attachment(
        &self,
        peer: EndpointId,
        message_id: &str,
    ) -> Result<Option<ChatAttachment>> {
        self.attachment_for_direction(peer, message_id, "incoming")
            .await
    }

    pub(crate) async fn outgoing_attachment(
        &self,
        peer: EndpointId,
        message_id: &str,
    ) -> Result<Option<ChatAttachment>> {
        self.attachment_for_direction(peer, message_id, "outgoing")
            .await
    }

    async fn attachment_for_direction(
        &self,
        peer: EndpointId,
        message_id: &str,
        expected_direction: &'static str,
    ) -> Result<Option<ChatAttachment>> {
        let peer = peer.to_string();
        let message_id = message_id.to_owned();
        self.db
            .call(
                move |connection| -> rusqlite::Result<Option<ChatAttachment>> {
                    let stored = connection
                        .query_row(
                            "SELECT direction, attachment FROM messages WHERE peer = ?1 AND id = ?2",
                            params![peer, message_id],
                            |row| {
                                Ok((row.get::<_, String>(0)?, row.get::<_, Option<Vec<u8>>>(1)?))
                            },
                        )
                        .optional()?;
                    let Some((direction, attachment)) = stored else {
                        return Ok(None);
                    };
                    if direction != expected_direction {
                        return Ok(None);
                    }
                    attachment
                        .map(|bytes| decode_chat_attachment(&bytes, 1))
                        .transpose()
                },
            )
            .await
            .context("failed to load chat attachment")
    }

    pub(crate) async fn insert_outgoing(
        &self,
        peer: EndpointId,
        id: [u8; 16],
        body: String,
    ) -> Result<ChatMessage> {
        self.insert_outgoing_with_attachment(peer, id, body, None)
            .await
    }

    pub(crate) async fn insert_outgoing_with_attachment(
        &self,
        peer: EndpointId,
        id: [u8; 16],
        body: String,
        attachment: Option<ChatAttachment>,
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
                    local_seq: 0,
                    direction: MessageDirection::Outgoing,
                    body,
                    attachment,
                    created_at: next_created_at(latest, now)?,
                    status: MessageStatus::Pending,
                    failure_reason: None,
                };
                let transaction = connection.transaction()?;
                write_message(&transaction, &message)?;
                let mut message = message;
                message.local_seq = transaction.last_insert_rowid();
                transaction.commit()?;
                Ok(message)
            })
            .await
            .map_err(|error| anyhow!("failed to save outgoing chat message: {error}"))?)
    }

    pub(crate) async fn insert_incoming_with_attachment(
        &self,
        peer: EndpointId,
        id: [u8; 16],
        body: String,
        attachment: Option<ChatAttachment>,
    ) -> Result<(ChatMessage, bool)> {
        let peer_text = peer.to_string();
        let id = hex::encode(id);
        let now = now_millis()?;
        Ok(self
            .db
            .call(move |connection| -> Result<(ChatMessage, bool)> {
                if let Some(message) = connection
                    .query_row(
                        "SELECT peer, id, direction, body, created_at, status, local_seq, failure_reason, attachment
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
                    local_seq: 0,
                    direction: MessageDirection::Incoming,
                    body,
                    attachment,
                    created_at: next_created_at(latest, now)?,
                    status: MessageStatus::Delivered,
                    failure_reason: None,
                };
                let transaction = connection.transaction()?;
                write_message(&transaction, &message)?;
                let mut message = message;
                message.local_seq = transaction.last_insert_rowid();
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
                    "SELECT peer, id, direction, body, created_at, status, local_seq, failure_reason, attachment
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

    pub(crate) async fn mark_failed(
        &self,
        peer: EndpointId,
        id: &str,
        reason: String,
    ) -> Result<Option<ChatMessage>> {
        let peer_text = peer.to_string();
        let id = id.to_owned();
        Ok(self
            .db
            .call(move |connection| -> Result<Option<ChatMessage>> {
                let transaction = connection.transaction()?;
                let changed = transaction.execute(
                    "UPDATE messages SET status = 'failed', failure_reason = ?3
                     WHERE peer = ?1 AND id = ?2
                       AND direction = 'outgoing' AND status = 'pending'",
                    params![peer_text, id, reason],
                )?;
                if changed == 0 {
                    return Ok(None);
                }
                let message = transaction.query_row(
                    "SELECT peer, id, direction, body, created_at, status, local_seq, failure_reason, attachment
                     FROM messages WHERE peer = ?1 AND id = ?2",
                    params![peer_text, id],
                    row_to_message,
                )?;
                transaction.commit()?;
                Ok(Some(message))
            })
            .await
            .map_err(|error| anyhow!("failed to mark chat message as failed: {error}"))?)
    }

    pub(crate) async fn retry_failed(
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
                    "UPDATE messages SET status = 'pending', failure_reason = NULL
                         WHERE peer = ?1 AND id = ?2 AND status = 'failed'",
                    params![peer_text, id],
                )?;
                if changed == 0 {
                    return Ok(None);
                }
                let message = transaction.query_row(
                    "SELECT peer, id, direction, body, created_at, status, local_seq, failure_reason, attachment
                     FROM messages WHERE peer = ?1 AND id = ?2",
                    params![peer_text, id],
                    row_to_message,
                )?;
                transaction.commit()?;
                Ok(Some(message))
            })
            .await
            .map_err(|error| anyhow!("failed to retry chat message: {error}"))?)
    }

    pub(crate) async fn pending(&self, peer: EndpointId) -> Result<Vec<ChatMessage>> {
        let peer_text = peer.to_string();
        self.db
            .call(move |connection| {
                let mut statement = connection.prepare(
                    "SELECT peer, id, direction, body, created_at, status, local_seq, failure_reason, attachment
                     FROM messages
                     WHERE peer = ?1 AND direction = 'outgoing' AND status = 'pending'
                     ORDER BY local_seq",
                )?;
                let rows = statement.query_map([peer_text], row_to_message)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .await
            .context("failed to load pending chat messages")
    }

    pub(crate) async fn history(
        &self,
        peer: EndpointId,
        before_local_seq: Option<i64>,
        limit: usize,
    ) -> Result<Vec<ChatMessage>> {
        let limit = i64::try_from(limit).context("chat history limit is too large")?;
        let peer_text = peer.to_string();
        self.db
            .call(move |connection| {
                let sql = if before_local_seq.is_some() {
                    "SELECT peer, id, direction, body, created_at, status, local_seq, failure_reason, attachment
                     FROM (
                         SELECT peer, id, direction, body, created_at, status, local_seq, failure_reason, attachment
                         FROM messages WHERE peer = ?1 AND local_seq < ?2
                         ORDER BY local_seq DESC LIMIT ?3
                     ) ORDER BY local_seq"
                } else {
                    "SELECT peer, id, direction, body, created_at, status, local_seq, failure_reason, attachment
                     FROM (
                         SELECT peer, id, direction, body, created_at, status, local_seq, failure_reason, attachment
                         FROM messages WHERE peer = ?1
                         ORDER BY local_seq DESC LIMIT ?2
                     ) ORDER BY local_seq"
                };
                let mut statement = connection.prepare(sql)?;
                let rows = if let Some(before_local_seq) = before_local_seq {
                    statement.query_map(
                        params![peer_text, before_local_seq, limit],
                        row_to_message,
                    )?
                } else {
                    statement.query_map(params![peer_text, limit], row_to_message)?
                };
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .await
            .context("failed to load chat history")
    }

    pub(crate) async fn summaries(
        &self,
        peers: Vec<EndpointId>,
    ) -> Result<HashMap<EndpointId, ChatSummary>> {
        Ok(self.db
            .call(move |connection| -> Result<HashMap<EndpointId, ChatSummary>> {
                let mut statement = connection.prepare(
                    "WITH ranked AS (
                         SELECT peer, body, direction, created_at, local_seq,
                                ROW_NUMBER() OVER (PARTITION BY peer ORDER BY local_seq DESC) AS position
                         FROM messages
                     ),
                     unread AS (
                         SELECT m.peer, COUNT(*) AS unread_count
                         FROM messages m
                         LEFT JOIN chat_read_markers r ON r.peer = m.peer
                         WHERE m.direction = 'incoming'
                           AND m.local_seq > COALESCE(r.last_read_seq, 0)
                         GROUP BY m.peer
                     )
                     SELECT ranked.peer, ranked.body, ranked.direction, ranked.created_at, ranked.local_seq,
                            COALESCE(unread.unread_count, 0)
                     FROM ranked
                     LEFT JOIN unread ON unread.peer = ranked.peer
                     WHERE ranked.position = 1",
                )?;
                let rows = statement.query_map([], |row| {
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
                    Ok(ChatSummary {
                        peer,
                        last_message_preview: row.get(1)?,
                        last_message_direction: match row.get::<_, String>(2)?.as_str() {
                            "incoming" => MessageDirection::Incoming,
                            "outgoing" => MessageDirection::Outgoing,
                            _ => {
                                return Err(rusqlite::Error::FromSqlConversionFailure(
                                    2,
                                    Type::Text,
                                    Box::new(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        "invalid message direction",
                                    )),
                                ));
                            }
                        },
                        last_message_at: from_db_u64(row.get(3)?, 3)?,
                        latest_local_seq: row.get(4)?,
                        unread_count: from_db_u64(row.get(5)?, 5)?,
                    })
                })?;
                let summaries: HashMap<EndpointId, ChatSummary> = rows
                    .collect::<rusqlite::Result<Vec<_>>>()?
                    .into_iter()
                    .map(|summary| (summary.peer, summary))
                    .collect();
                Ok(peers
                    .into_iter()
                    .filter_map(|peer| summaries.get(&peer).cloned().map(|value| (peer, value)))
                    .collect())
            })
            .await
            .map_err(|error| anyhow!("failed to load Pal chat summaries: {error}"))?)
    }

    pub(crate) async fn mark_read(&self, peer: EndpointId, through_local_seq: i64) -> Result<i64> {
        let peer_text = peer.to_string();
        self.db
            .call(move |connection| -> Result<i64> {
                let transaction = connection.unchecked_transaction()?;
                let latest: i64 = transaction.query_row(
                    "SELECT COALESCE(MAX(local_seq), 0) FROM messages WHERE peer = ?1",
                    [&peer_text],
                    |row| row.get(0),
                )?;
                let read_through = through_local_seq.clamp(0, latest);
                transaction.execute(
                    "INSERT INTO chat_read_markers (peer, last_read_seq) VALUES (?1, ?2)
                     ON CONFLICT(peer) DO UPDATE SET
                         last_read_seq = MAX(chat_read_markers.last_read_seq, excluded.last_read_seq)",
                    params![peer_text, read_through],
                )?;
                transaction.commit()?;
                Ok(read_through)
            })
            .await
            .map_err(|error| anyhow!("failed to update chat read marker: {error}"))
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

impl MeetingStore {
    #[cfg(test)]
    pub(crate) async fn open_in_memory() -> Result<Self> {
        let db = Connection::open_in_memory().await?;
        db.call(|connection| -> Result<()> {
            connection.execute_batch(SCHEMA)?;
            Ok(())
        })
        .await
        .map_err(|error| anyhow!("failed to initialize in-memory meeting store: {error}"))?;
        Ok(Self { db })
    }

    pub(crate) async fn get_or_create_meeting_key(&self, generated: [u8; 32]) -> Result<[u8; 32]> {
        Ok(self
            .db
            .call(move |connection| -> Result<[u8; 32]> {
                let transaction = connection.unchecked_transaction()?;
                let existing: Option<Vec<u8>> = transaction
                    .query_row(
                        "SELECT secret_key FROM meeting_key WHERE singleton = 1",
                        [],
                        |row| row.get(0),
                    )
                    .optional()?;
                let key = if let Some(existing) = existing {
                    existing.try_into().map_err(|value: Vec<u8>| {
                        anyhow!("meeting key has an invalid length: {}", value.len())
                    })?
                } else {
                    transaction.execute(
                        "INSERT INTO meeting_key (singleton, secret_key) VALUES (1, ?1)",
                        [generated.as_slice()],
                    )?;
                    generated
                };
                transaction.commit()?;
                Ok(key)
            })
            .await
            .map_err(|error| anyhow!("failed to load meeting endpoint key: {error}"))?)
    }

    pub(crate) async fn meeting_key(&self) -> Result<Option<[u8; 32]>> {
        let key = self
            .db
            .call(|connection| {
                connection
                    .query_row(
                        "SELECT secret_key FROM meeting_key WHERE singleton = 1",
                        [],
                        |row| row.get::<_, Vec<u8>>(0),
                    )
                    .optional()
            })
            .await
            .map_err(|error| anyhow!("failed to load meeting endpoint key: {error}"))?;
        key.map(|key| {
            key.try_into().map_err(|value: Vec<u8>| {
                anyhow!("meeting key has an invalid length: {}", value.len())
            })
        })
        .transpose()
    }

    pub(crate) async fn delete_meeting_key(&self) -> Result<()> {
        self.db
            .call(|connection| -> rusqlite::Result<()> {
                connection.execute("DELETE FROM meeting_key WHERE singleton = 1", [])?;
                Ok(())
            })
            .await
            .map_err(|error| anyhow!("failed to remove meeting endpoint key: {error}"))
    }

    pub(crate) async fn meeting_secret_exists(&self, secret: [u8; 4]) -> Result<bool> {
        self.db
            .call(move |connection| {
                connection.query_row(
                    "SELECT EXISTS(SELECT 1 FROM meeting_tickets WHERE secret = ?1)",
                    [secret.as_slice()],
                    |row| row.get(0),
                )
            })
            .await
            .context("failed to check meeting ticket secret")
    }

    pub(crate) async fn create_ticket(&self, ticket: StoredTicket) -> Result<()> {
        self.db
            .call(move |connection| -> rusqlite::Result<()> {
                connection.execute(
                    "INSERT INTO meeting_tickets
                     (ticket_id, secret, label, created_at, expires_at, uses_total, uses_consumed, closed)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0)",
                    params![
                        hex::encode(ticket.ticket_id),
                        ticket.secret.as_slice(),
                        ticket.label,
                        to_db_i64(ticket.created_at)?,
                        to_db_i64(ticket.expires_at)?,
                        to_db_i64(ticket.uses_total)?,
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(|error| anyhow!("failed to save meeting ticket: {error}"))
    }

    pub(crate) async fn get_ticket(&self, ticket_id: [u8; 16]) -> Result<Option<StoredTicket>> {
        self.db
            .call(move |connection| {
                connection
                    .query_row(
                        "SELECT ticket_id, secret, label, created_at, expires_at, uses_total,
                                uses_consumed, closed
                         FROM meeting_tickets WHERE ticket_id = ?1",
                        [hex::encode(ticket_id)],
                        row_to_ticket,
                    )
                    .optional()
            })
            .await
            .context("failed to load meeting ticket")
    }

    pub(crate) async fn get_ticket_by_secret(
        &self,
        secret: [u8; 4],
    ) -> Result<Option<StoredTicket>> {
        self.db
            .call(move |connection| {
                connection
                    .query_row(
                        "SELECT ticket_id, secret, label, created_at, expires_at, uses_total,
                                uses_consumed, closed
                         FROM meeting_tickets WHERE secret = ?1",
                        [secret.as_slice()],
                        row_to_ticket,
                    )
                    .optional()
            })
            .await
            .context("failed to load meeting ticket by secret")
    }

    pub(crate) async fn list_tickets(&self) -> Result<Vec<StoredTicket>> {
        let (tickets, invalid) = self
            .db
            .call(|connection| -> rusqlite::Result<_> {
                let invalid = remove_invalid_meeting_tickets(connection)?
                    .into_iter()
                    .next();
                if invalid.is_some() {
                    return Ok((Vec::new(), invalid));
                }
                let mut statement = connection.prepare(
                    "SELECT ticket_id, secret, label, created_at, expires_at, uses_total,
                            uses_consumed, closed
                     FROM meeting_tickets ORDER BY created_at DESC, ticket_id",
                )?;
                let rows = statement.query_map([], row_to_ticket)?;
                Ok((rows.collect::<rusqlite::Result<Vec<_>>>()?, None))
            })
            .await
            .context("failed to list meeting tickets")?;
        if let Some((ticket_id, secret_length)) = invalid {
            bail!(
                "failed to list meeting tickets: invalid meeting secret length: {secret_length}; removed persisted ticket {ticket_id}"
            );
        }
        Ok(tickets)
    }

    pub(crate) async fn remove_inactive_tickets(&self, now: u64) -> Result<Vec<StoredTicket>> {
        let (inactive, invalid) = self
            .db
            .call(move |connection| -> rusqlite::Result<_> {
                let invalid = remove_invalid_meeting_tickets(connection)?
                    .into_iter()
                    .next();
                if invalid.is_some() {
                    return Ok((Vec::new(), invalid));
                }
                let transaction = connection.unchecked_transaction()?;
                let inactive = {
                    let mut statement = transaction.prepare(
                        "SELECT t.ticket_id, t.secret, t.label, t.created_at, t.expires_at,
                                t.uses_total, t.uses_consumed, t.closed
                         FROM meeting_tickets t
                         WHERE (t.expires_at <= ?1 OR t.closed != 0
                                OR t.uses_consumed >= t.uses_total)
                           AND NOT EXISTS (
                               SELECT 1 FROM meeting_requests r WHERE r.ticket_id = t.ticket_id
                           )",
                    )?;
                    let rows = statement.query_map([to_db_i64(now)?], row_to_ticket)?;
                    rows.collect::<rusqlite::Result<Vec<_>>>()?
                };
                for ticket in &inactive {
                    transaction.execute(
                        "DELETE FROM meeting_tickets WHERE ticket_id = ?1",
                        [hex::encode(ticket.ticket_id)],
                    )?;
                }
                transaction.commit()?;
                Ok((inactive, None))
            })
            .await
            .map_err(|error| anyhow!("failed to remove inactive meeting tickets: {error}"))?;
        if let Some((ticket_id, secret_length)) = invalid {
            bail!(
                "failed to remove inactive meeting tickets: invalid meeting secret length: {secret_length}; removed persisted ticket {ticket_id}"
            );
        }
        Ok(inactive)
    }

    pub(crate) async fn get_request(&self, request_id: [u8; 16]) -> Result<Option<StoredRequest>> {
        self.db
            .call(move |connection| {
                connection
                    .query_row(
                        "SELECT r.request_id, r.ticket_id, r.state, r.invitee_pal_id,
                                r.invitee_profile, r.invitee_main_addr, r.created_at, t.label
                         FROM meeting_requests r
                         JOIN meeting_tickets t ON t.ticket_id = r.ticket_id
                         WHERE r.request_id = ?1",
                        [hex::encode(request_id)],
                        row_to_request,
                    )
                    .optional()
            })
            .await
            .context("failed to load meeting request")
    }

    pub(crate) async fn insert_request(
        &self,
        request_id: [u8; 16],
        pal_id: crate::pal_id::PalId,
        profile: PalProfile,
        main_addr: EndpointAddr,
        created_at: u64,
        secret: [u8; 4],
    ) -> Result<InsertRequestResult> {
        let profile_json = serde_json::to_string(&profile)?;
        let addr_json = serde_json::to_string(&main_addr)?;
        let pal_id = pal_id.to_string();
        Ok(self
            .db
            .call(move |connection| -> rusqlite::Result<InsertRequestResult> {
                let transaction = connection.unchecked_transaction()?;
                let ticket: Option<(String, Vec<u8>, i64, i64, i64, i64)> = transaction
                    .query_row(
                        "SELECT ticket_id, secret, expires_at, uses_total, uses_consumed, closed
                         FROM meeting_tickets WHERE secret = ?1",
                        [secret.as_slice()],
                        |row| {
                            Ok((
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                                row.get(5)?,
                            ))
                        },
                    )
                    .optional()?;
                let Some((
                    ticket_id_text,
                    stored_secret,
                    expires_at,
                    uses_total,
                    uses_consumed,
                    closed,
                )) = ticket
                else {
                    let _ = secret.ct_eq(&[0; 4]);
                    return Ok(InsertRequestResult::Rejected);
                };
                let secret_matches = match <[u8; 4]>::try_from(stored_secret.as_slice()) {
                    Ok(stored_secret) => bool::from(stored_secret.ct_eq(&secret)),
                    Err(_) => false,
                };
                if !secret_matches {
                    return Ok(InsertRequestResult::Rejected);
                }
                let ticket_id = parse_id_text(&ticket_id_text)?;
                let ticket_id_text = hex::encode(ticket_id);
                let existing: Option<String> = transaction
                    .query_row(
                        "SELECT ticket_id FROM meeting_requests WHERE request_id = ?1",
                        [hex::encode(request_id)],
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(existing_ticket_id) = existing {
                    transaction.commit()?;
                    return Ok(if existing_ticket_id == ticket_id_text {
                        InsertRequestResult::Exists
                    } else {
                        InsertRequestResult::Rejected
                    });
                }
                let pending_count: i64 = transaction.query_row(
                    "SELECT count(*) FROM meeting_requests
                     WHERE ticket_id = ?1 AND state = 'pending'",
                    [ticket_id_text.clone()],
                    |row| row.get(0),
                )?;
                let now = to_db_i64(created_at)?;
                if closed != 0 || expires_at <= now || uses_consumed >= uses_total {
                    return Ok(InsertRequestResult::Rejected);
                }
                if pending_count >= 3 {
                    return Ok(InsertRequestResult::Capped);
                }

                transaction.execute(
                    "INSERT OR IGNORE INTO meeting_requests
                     (request_id, ticket_id, state, invitee_pal_id, invitee_profile, invitee_main_addr,
                      created_at, decided_at, acked)
                     VALUES (?1, ?2, 'pending', ?3, ?4, ?5, ?6, NULL, 0)",
                    params![
                        hex::encode(request_id),
                        ticket_id_text,
                        pal_id,
                        profile_json,
                        addr_json,
                        now,
                    ],
                )?;
                let inserted = transaction.changes() == 1;
                transaction.commit()?;
                Ok(if inserted {
                    InsertRequestResult::Inserted
                } else {
                    InsertRequestResult::Exists
                })
            })
            .await
            .map_err(|error| anyhow!("failed to store meeting request: {error}"))?)
    }

    pub(crate) async fn pending_requests(&self) -> Result<Vec<StoredRequest>> {
        self.db
            .call(|connection| {
                let mut statement = connection.prepare(
                    "SELECT r.request_id, r.ticket_id, r.state, r.invitee_pal_id,
                            r.invitee_profile, r.invitee_main_addr, r.created_at, t.label
                     FROM meeting_requests r
                     JOIN meeting_tickets t ON t.ticket_id = r.ticket_id
                     WHERE r.state = 'pending' ORDER BY r.created_at, r.request_id",
                )?;
                let rows = statement.query_map([], row_to_request)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .await
            .context("failed to load pending meeting requests")
    }

    pub(crate) async fn decide_request(
        &self,
        request_id: [u8; 16],
        accept: bool,
        decided_at: u64,
    ) -> Result<DecisionResult> {
        Ok(self.db
            .call(move |connection| -> Result<DecisionResult> {
                let transaction = connection.unchecked_transaction()?;
                let request_state: Option<String> = transaction
                    .query_row(
                        "SELECT state FROM meeting_requests WHERE request_id = ?1",
                        [hex::encode(request_id)],
                        |row| row.get(0),
                    )
                    .optional()?;
                let Some(state) = request_state else {
                    bail!("meeting request does not exist");
                };
                if state != "pending" {
                    transaction.commit()?;
                    return Ok(DecisionResult::AlreadyDecided);
                }
                if accept {
                    let ticket_id: String = transaction.query_row(
                        "SELECT ticket_id FROM meeting_requests WHERE request_id = ?1",
                        [hex::encode(request_id)],
                        |row| row.get(0),
                    )?;
                    let changed = transaction.execute(
                        "UPDATE meeting_tickets
                         SET uses_consumed = uses_consumed + 1
                         WHERE ticket_id = ?1 AND closed = 0 AND uses_consumed < uses_total",
                        [&ticket_id],
                    )?;
                    if changed == 0 {
                        transaction.execute(
                            "UPDATE meeting_requests SET state = 'declined', decided_at = ?2
                             WHERE request_id = ?1 AND state = 'pending'",
                            params![hex::encode(request_id), to_db_i64(decided_at)?],
                        )?;
                        transaction.commit()?;
                        return Ok(DecisionResult::Unavailable);
                    }
                    transaction.execute(
                        "UPDATE meeting_requests SET state = 'accepted', decided_at = ?2
                         WHERE request_id = ?1 AND state = 'pending'",
                        params![hex::encode(request_id), to_db_i64(decided_at)?],
                    )?;
                    let exhausted: bool = transaction.query_row(
                        "SELECT uses_consumed >= uses_total FROM meeting_tickets WHERE ticket_id = ?1",
                        [&ticket_id],
                        |row| row.get(0),
                    )?;
                    if exhausted {
                        transaction.execute(
                            "UPDATE meeting_tickets SET closed = 1 WHERE ticket_id = ?1",
                            [&ticket_id],
                        )?;
                        transaction.execute(
                            "UPDATE meeting_requests SET state = 'declined', decided_at = ?2
                             WHERE ticket_id = ?1 AND state = 'pending'",
                            params![ticket_id, to_db_i64(decided_at)?],
                        )?;
                    }
                    transaction.commit()?;
                    Ok(DecisionResult::Decided)
                } else {
                    transaction.execute(
                        "UPDATE meeting_requests SET state = 'declined', decided_at = ?2
                         WHERE request_id = ?1 AND state = 'pending'",
                        params![hex::encode(request_id), to_db_i64(decided_at)?],
                    )?;
                    transaction.commit()?;
                    Ok(DecisionResult::Decided)
                }
            })
            .await
            .map_err(|error| anyhow!("failed to decide meeting request: {error}"))?)
    }

    pub(crate) async fn cancel_ticket(&self, ticket_id: [u8; 16], decided_at: u64) -> Result<()> {
        self.db
            .call(move |connection| -> rusqlite::Result<()> {
                let transaction = connection.unchecked_transaction()?;
                let now = to_db_i64(decided_at)?;
                transaction.execute(
                    "UPDATE meeting_tickets SET closed = 1 WHERE ticket_id = ?1",
                    [hex::encode(ticket_id)],
                )?;
                transaction.execute(
                    "UPDATE meeting_requests SET state = 'declined', decided_at = ?2
                     WHERE ticket_id = ?1 AND state = 'pending'",
                    params![hex::encode(ticket_id), now],
                )?;
                transaction.commit()?;
                Ok(())
            })
            .await
            .map_err(|error| anyhow!("failed to revoke meeting ticket: {error}"))
    }

    pub(crate) async fn ack_request(&self, request_id: [u8; 16]) -> Result<()> {
        self.db
            .call(move |connection| -> rusqlite::Result<()> {
                connection.execute(
                    "UPDATE meeting_requests SET acked = 1 WHERE request_id = ?1",
                    [hex::encode(request_id)],
                )?;
                Ok(())
            })
            .await
            .map_err(|error| anyhow!("failed to acknowledge meeting request: {error}"))
    }

    pub(crate) async fn save_outgoing_invite(&self, invite: OutgoingInvite) -> Result<()> {
        let profile = serde_json::to_string(&invite.issuer_profile)?;
        self.db
            .call(move |connection| -> rusqlite::Result<()> {
                connection.execute(
                    "INSERT INTO outgoing_invites
                     (request_id, ticket, issuer_profile, state, created_at, give_up_at)
                     VALUES (?1, ?2, ?3, 'awaiting_issuer', ?4, ?5)",
                    params![
                        hex::encode(invite.request_id),
                        invite.ticket,
                        profile,
                        to_db_i64(invite.created_at)?,
                        to_db_i64(invite.give_up_at)?,
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(|error| anyhow!("failed to save outgoing invite: {error}"))
    }

    pub(crate) async fn outgoing_invites(&self) -> Result<Vec<OutgoingInvite>> {
        self.db
            .call(|connection| {
                let mut statement = connection.prepare(
                    "SELECT request_id, ticket, issuer_profile, created_at, give_up_at
                     FROM outgoing_invites WHERE state = 'awaiting_issuer'
                     ORDER BY created_at, request_id",
                )?;
                let rows = statement.query_map([], |row| {
                    let request_id: String = row.get(0)?;
                    let issuer_profile: String = row.get(2)?;
                    Ok(OutgoingInvite {
                        request_id: parse_id_text(&request_id)?,
                        ticket: row.get(1)?,
                        issuer_profile: serde_json::from_str(&issuer_profile).map_err(|error| {
                            rusqlite::Error::FromSqlConversionFailure(
                                2,
                                Type::Text,
                                Box::new(error),
                            )
                        })?,
                        created_at: from_db_u64(row.get(3)?, 3)?,
                        give_up_at: from_db_u64(row.get(4)?, 4)?,
                    })
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .await
            .context("failed to load outgoing invites")
    }

    pub(crate) async fn delete_outgoing_invite(&self, request_id: [u8; 16]) -> Result<()> {
        self.db
            .call(move |connection| -> rusqlite::Result<()> {
                connection.execute(
                    "DELETE FROM outgoing_invites WHERE request_id = ?1",
                    [hex::encode(request_id)],
                )?;
                Ok(())
            })
            .await
            .context("failed to remove outgoing invite")
    }

    pub(crate) async fn cleanup(&self, now: u64) -> Result<Vec<[u8; 16]>> {
        self.db
            .call(move |connection| -> rusqlite::Result<Vec<[u8; 16]>> {
                let transaction = connection.unchecked_transaction()?;
                let request_cutoff = to_db_i64(now.saturating_sub(MEETING_REQUEST_TTL_SECS))?;
                let now = to_db_i64(now)?;
                let expired_requests = {
                    let mut statement = transaction.prepare(
                        "SELECT request_id FROM meeting_requests
                         WHERE state = 'pending' AND created_at <= ?1",
                    )?;
                    let rows = statement.query_map([request_cutoff], |row| {
                        parse_id_text(&row.get::<_, String>(0)?)
                    })?;
                    rows.collect::<rusqlite::Result<Vec<_>>>()?
                };
                transaction.execute(
                    "UPDATE meeting_requests SET state = 'declined', decided_at = ?1
                     WHERE state = 'pending' AND created_at <= ?2",
                    params![now, request_cutoff],
                )?;
                transaction.execute(
                    "DELETE FROM meeting_requests WHERE acked = 1
                     OR (decided_at IS NOT NULL AND decided_at < ?1)",
                    [now.saturating_sub(48 * 60 * 60)],
                )?;
                transaction.commit()?;
                Ok(expired_requests)
            })
            .await
            .map_err(|error| anyhow!("failed to clean up meeting records: {error}"))
    }

    pub(crate) async fn should_serve(&self, now: u64) -> Result<bool> {
        self.db
            .call(move |connection| {
                connection.query_row(
                    "SELECT
                       EXISTS(SELECT 1 FROM meeting_tickets
                              WHERE closed = 0 AND expires_at > ?1
                                AND uses_consumed < uses_total)
                       OR EXISTS(SELECT 1 FROM meeting_requests WHERE state = 'pending')
                       OR EXISTS(SELECT 1 FROM meeting_requests
                                 WHERE state != 'pending' AND acked = 0
                                   AND decided_at >= ?2)",
                    params![
                        to_db_i64(now)?,
                        to_db_i64(now.saturating_sub(MEETING_REQUEST_TTL_SECS))?
                    ],
                    |row| row.get(0),
                )
            })
            .await
            .context("failed to inspect meeting lifecycle")
    }
}

pub(crate) enum InsertRequestResult {
    Inserted,
    Exists,
    Capped,
    Rejected,
}

pub(crate) enum DecisionResult {
    Decided,
    AlreadyDecided,
    Unavailable,
}

fn remove_invalid_meeting_tickets(
    connection: &rusqlite::Connection,
) -> rusqlite::Result<Vec<(String, i64)>> {
    let invalid = {
        let mut statement = connection.prepare(
            "SELECT ticket_id, length(secret) FROM meeting_tickets WHERE length(secret) != 4",
        )?;
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    if invalid.is_empty() {
        return Ok(invalid);
    }

    let transaction = connection.unchecked_transaction()?;
    for (ticket_id, _) in &invalid {
        transaction.execute(
            "DELETE FROM meeting_requests WHERE ticket_id = ?1",
            [ticket_id],
        )?;
        transaction.execute(
            "DELETE FROM meeting_tickets WHERE ticket_id = ?1",
            [ticket_id],
        )?;
    }
    transaction.commit()?;
    Ok(invalid)
}

fn row_to_ticket(row: &Row<'_>) -> rusqlite::Result<StoredTicket> {
    let ticket_id: String = row.get(0)?;
    let secret: Vec<u8> = row.get(1)?;
    let secret = secret.try_into().map_err(|value: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            Type::Blob,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid meeting secret length: {}", value.len()),
            )),
        )
    })?;
    Ok(StoredTicket {
        ticket_id: parse_id_text(&ticket_id)?,
        secret,
        label: row.get(2)?,
        created_at: from_db_u64(row.get(3)?, 3)?,
        expires_at: from_db_u64(row.get(4)?, 4)?,
        uses_total: from_db_u64(row.get(5)?, 5)?,
        uses_consumed: from_db_u64(row.get(6)?, 6)?,
        closed: row.get(7)?,
    })
}

fn row_to_request(row: &Row<'_>) -> rusqlite::Result<StoredRequest> {
    let request_id: String = row.get(0)?;
    let ticket_id: String = row.get(1)?;
    let pal_id: String = row.get(3)?;
    let profile: String = row.get(4)?;
    let addr: String = row.get(5)?;
    Ok(StoredRequest {
        request_id: parse_id_text(&request_id)?,
        ticket_id: parse_id_text(&ticket_id)?,
        state: row.get(2)?,
        invitee_pal_id: pal_id.parse().map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(3, Type::Text, Box::new(error))
        })?,
        invitee_profile: serde_json::from_str(&profile).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(4, Type::Text, Box::new(error))
        })?,
        invitee_main_addr: serde_json::from_str(&addr).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(5, Type::Text, Box::new(error))
        })?,
        created_at: from_db_u64(row.get(6)?, 6)?,
        ticket_label: row.get(7)?,
    })
}

fn parse_id_text(value: &str) -> rusqlite::Result<[u8; 16]> {
    let mut id = [0; 16];
    hex::decode_to_slice(value, &mut id).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(error))
    })?;
    Ok(id)
}

fn from_db_u64(value: i64, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            Type::Integer,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
        )
    })
}

fn to_db_i64(value: u64) -> rusqlite::Result<i64> {
    i64::try_from(value).map_err(|error| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            error,
        )))
    })
}

fn write_message(transaction: &Transaction<'_>, message: &ChatMessage) -> rusqlite::Result<()> {
    let created_at = i64::try_from(message.created_at).map_err(|error| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            error,
        )))
    })?;
    let attachment = message
        .attachment
        .as_ref()
        .map(postcard::to_allocvec)
        .transpose()
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    transaction.execute(
        "INSERT INTO messages
         (peer, id, direction, body, created_at, status, failure_reason, attachment)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            message.peer.to_string(),
            message.id,
            direction_name(message.direction),
            message.body,
            created_at,
            status_name(message.status),
            message.failure_reason,
            attachment,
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
        "failed" => MessageStatus::Failed,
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

    let local_seq: i64 = row.get(6)?;
    let attachment = row
        .get::<_, Option<Vec<u8>>>(8)?
        .map(|bytes| decode_chat_attachment(&bytes, 8))
        .transpose()?;
    Ok(ChatMessage {
        id: row.get(1)?,
        peer,
        local_seq,
        direction,
        body: row.get(3)?,
        attachment,
        created_at,
        status,
        failure_reason: row.get(7)?,
    })
}

fn decode_chat_attachment(bytes: &[u8], column: usize) -> rusqlite::Result<ChatAttachment> {
    match postcard::from_bytes(bytes) {
        Ok(attachment) => Ok(attachment),
        Err(attachment_error) => postcard::from_bytes::<Offer>(bytes)
            .map(|offer| {
                ChatAttachment::from_offer(offer, "application/octet-stream", None, None, None)
            })
            .map_err(|_| {
                rusqlite::Error::FromSqlConversionFailure(
                    column,
                    Type::Blob,
                    Box::new(attachment_error),
                )
            }),
    }
}

fn direction_name(direction: MessageDirection) -> &'static str {
    match direction {
        MessageDirection::Incoming => "incoming",
        MessageDirection::Outgoing => "outgoing",
    }
}

fn status_name(status: MessageStatus) -> &'static str {
    match status {
        MessageStatus::Pending | MessageStatus::Sending | MessageStatus::Retrying => "pending",
        MessageStatus::Delivered => "delivered",
        MessageStatus::Failed => "failed",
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
    use iroh_blobs::Hash;

    fn test_directory() -> PathBuf {
        std::env::temp_dir().join(format!(
            "pal2pal-message-store-test-{}-{}",
            std::process::id(),
            NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[tokio::test]
    async fn permanent_message_failure_and_retry_survive_reopen() {
        let root = test_directory();
        let key = derive_storage_key(&SecretKey::generate()).unwrap();
        let peer = SecretKey::generate().public();
        let store = MessageStore::open(root.clone(), key.clone()).await.unwrap();
        let queued = store
            .insert_outgoing(peer, [3; 16], "retry me".to_owned())
            .await
            .unwrap();
        let failed = store
            .mark_failed(
                peer,
                &queued.id,
                "Pal rejected this conversation".to_owned(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(failed.status, MessageStatus::Failed);
        assert_eq!(
            failed.failure_reason.as_deref(),
            Some("Pal rejected this conversation")
        );
        store.db.clone().close().await.unwrap();
        drop(store);

        let store = MessageStore::open(root.clone(), key).await.unwrap();
        let persisted = store.history(peer, None, 10).await.unwrap().remove(0);
        assert_eq!(persisted.status, MessageStatus::Failed);
        assert_eq!(
            persisted.failure_reason.as_deref(),
            Some("Pal rejected this conversation")
        );
        let retried = store.retry_failed(peer, &queued.id).await.unwrap().unwrap();
        assert_eq!(retried.status, MessageStatus::Pending);
        assert_eq!(retried.failure_reason, None);
        assert_eq!(store.pending(peer).await.unwrap().len(), 1);
        store.db.clone().close().await.unwrap();
        drop(store);
        fs::remove_dir_all(root).await.unwrap();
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
            .insert_incoming_with_attachment(peer, [2; 16], "reply".to_owned(), None)
            .await
            .unwrap();
        assert!(inserted);
        assert!(incoming.created_at > outgoing.created_at);

        let (duplicate, inserted) = store
            .insert_incoming_with_attachment(peer, [2; 16], "different body".to_owned(), None)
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
        let history = store.history(peer, None, 10).await.unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].id, outgoing.id);
        assert_eq!(history[1].id, incoming.id);
        assert!(history[0].local_seq < history[1].local_seq);
        assert_eq!(
            store
                .history(peer, Some(incoming.local_seq), 1)
                .await
                .unwrap()[0]
                .id,
            outgoing.id
        );
        assert_eq!(
            store
                .summaries(vec![peer])
                .await
                .unwrap()
                .get(&peer)
                .unwrap()
                .unread_count,
            1
        );
        assert_eq!(
            store
                .summaries(vec![peer])
                .await
                .unwrap()
                .get(&peer)
                .unwrap()
                .last_message_direction,
            MessageDirection::Incoming
        );
        store.mark_read(peer, incoming.local_seq).await.unwrap();
        assert_eq!(
            store
                .summaries(vec![peer])
                .await
                .unwrap()
                .get(&peer)
                .unwrap()
                .unread_count,
            0
        );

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
            store.history(peer, None, 10).await.unwrap()[0].status,
            MessageStatus::Delivered
        ));
        store.db.clone().close().await.unwrap();
        drop(store);
        fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn attachment_messages_and_pal_grants_survive_reopen() {
        let root = test_directory();
        let key = derive_storage_key(&SecretKey::generate()).unwrap();
        let peer = SecretKey::generate().public();
        let recipient = PalId::new();
        let offer = Offer {
            id: [4; 16],
            hash: Hash::new(b"chat attachment"),
            size: 15,
            name: "attachment.txt".to_owned(),
        };
        let attachment = ChatAttachment::from_offer(
            offer.clone(),
            "image/png",
            Some(640),
            Some(480),
            Some(b"RIFF\0\0\0\0WEBP".to_vec()),
        );
        let store = MessageStore::open(root.clone(), key.clone()).await.unwrap();

        store.add_file_grant(offer.id, recipient).await.unwrap();
        let outgoing = store
            .insert_outgoing_with_attachment(peer, [1; 16], String::new(), Some(attachment.clone()))
            .await
            .unwrap();
        let (incoming, inserted) = store
            .insert_incoming_with_attachment(peer, [2; 16], String::new(), Some(attachment.clone()))
            .await
            .unwrap();
        assert!(inserted);
        assert_eq!(outgoing.attachment, Some(attachment.clone()));
        assert_eq!(incoming.attachment, Some(attachment.clone()));
        assert_eq!(
            store.incoming_attachment(peer, &incoming.id).await.unwrap(),
            Some(attachment.clone())
        );
        assert_eq!(
            store.outgoing_attachment(peer, &outgoing.id).await.unwrap(),
            Some(attachment.clone())
        );
        assert!(
            store
                .outgoing_attachment(peer, &incoming.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .incoming_attachment(peer, &outgoing.id)
                .await
                .unwrap()
                .is_none()
        );
        store
            .db
            .call(|connection| -> rusqlite::Result<()> {
                connection.execute_batch(
                    "ALTER TABLE file_grants RENAME COLUMN grant_id TO offer_id;
                     PRAGMA user_version = 6;",
                )
            })
            .await
            .unwrap();
        store.db.clone().close().await.unwrap();
        drop(store);

        let store = MessageStore::open(root.clone(), key).await.unwrap();
        assert_eq!(
            store.history(peer, None, 10).await.unwrap()[0].attachment,
            Some(attachment)
        );
        assert_eq!(
            store.file_grants().await.unwrap(),
            vec![StoredFileGrant {
                grant_id: offer.id,
                pal_id: recipient,
            }]
        );
        store.remove_file_grant(offer.id).await.unwrap();
        assert!(store.file_grants().await.unwrap().is_empty());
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

    #[tokio::test]
    async fn schema_v5_migration_adds_attachment_storage_without_losing_messages() {
        let root = test_directory();
        let key = derive_storage_key(&SecretKey::generate()).unwrap();
        let peer = SecretKey::generate().public();
        let store = MessageStore::open(root.clone(), key.clone()).await.unwrap();
        store
            .insert_outgoing(peer, [3; 16], "preserved".to_owned())
            .await
            .unwrap();
        store
            .db
            .call(|connection| -> rusqlite::Result<()> {
                connection.execute_batch(
                    "ALTER TABLE messages RENAME TO messages_with_attachment;
                     CREATE TABLE messages (
                         local_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                         peer TEXT NOT NULL,
                         id TEXT NOT NULL,
                         direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
                         body TEXT NOT NULL,
                         created_at INTEGER NOT NULL CHECK (created_at >= 0),
                         status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'failed')),
                         failure_reason TEXT,
                         UNIQUE (peer, id)
                     );
                     INSERT INTO messages
                         (local_seq, peer, id, direction, body, created_at, status, failure_reason)
                     SELECT local_seq, peer, id, direction, body, created_at, status, failure_reason
                     FROM messages_with_attachment;
                     DROP TABLE messages_with_attachment;
                     PRAGMA user_version = 5;",
                )
            })
            .await
            .unwrap();
        store.db.clone().close().await.unwrap();
        drop(store);

        let store = MessageStore::open(root.clone(), key).await.unwrap();
        let messages = store.history(peer, None, 10).await.unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].body, "preserved");
        assert!(messages[0].attachment.is_none());
        store.db.clone().close().await.unwrap();
        drop(store);
        fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn schema_v2_migration_discards_incompatible_invites_and_preserves_chat_history() {
        let root = test_directory();
        let key = derive_storage_key(&SecretKey::generate()).unwrap();
        let peer = SecretKey::generate().public();
        let store = MessageStore::open(root.clone(), key.clone()).await.unwrap();
        store
            .insert_outgoing(peer, [1; 16], "preserved".to_owned())
            .await
            .unwrap();
        store
            .db
            .call(|connection| -> rusqlite::Result<()> {
                connection.execute_batch(
                    "DROP TABLE meeting_requests;
                     DROP TABLE outgoing_invites;
                     DROP TABLE meeting_tickets;
                     DROP TABLE meeting_key;
                     CREATE TABLE meeting_key (
                         singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                         secret_key BLOB NOT NULL
                     );
                     CREATE TABLE meeting_tickets (
                         ticket_id TEXT PRIMARY KEY,
                         secret BLOB NOT NULL,
                         relay_url TEXT NOT NULL,
                         label TEXT NOT NULL,
                         created_at INTEGER NOT NULL,
                         expires_at INTEGER NOT NULL,
                         uses_total INTEGER NOT NULL DEFAULT 1,
                         uses_consumed INTEGER NOT NULL DEFAULT 0,
                         closed INTEGER NOT NULL DEFAULT 0
                     );
                     CREATE TABLE meeting_requests (request_id TEXT PRIMARY KEY);
                     CREATE TABLE outgoing_invites (request_id TEXT PRIMARY KEY);
                     INSERT INTO meeting_tickets
                         (ticket_id, secret, relay_url, label, created_at, expires_at)
                         VALUES ('01010101010101010101010101010101', zeroblob(32),
                                 'https://relay.example', 'legacy', 1, 2);
                     PRAGMA user_version = 2;",
                )
            })
            .await
            .unwrap();
        store.db.clone().close().await.unwrap();
        drop(store);

        let reopened = MessageStore::open(root.clone(), key).await.unwrap();
        assert_eq!(reopened.history(peer, None, 10).await.unwrap().len(), 1);
        let legacy_ticket_count: i64 = reopened
            .db
            .call(|connection| {
                connection.query_row("SELECT count(*) FROM meeting_tickets", [], |row| row.get(0))
            })
            .await
            .unwrap();
        assert_eq!(legacy_ticket_count, 0);
        let has_relay_column: bool = reopened
            .db
            .call(|connection| -> rusqlite::Result<bool> {
                let mut statement = connection.prepare("PRAGMA table_info(meeting_tickets)")?;
                let names = statement.query_map([], |row| row.get::<_, String>(1))?;
                Ok(names
                    .collect::<rusqlite::Result<Vec<_>>>()?
                    .contains(&"relay_url".to_owned()))
            })
            .await
            .unwrap();
        assert!(!has_relay_column);
        reopened.db.clone().close().await.unwrap();
        drop(reopened);
        fs::remove_dir_all(root).await.unwrap();
    }

    fn test_profile(name: &str) -> PalProfile {
        PalProfile {
            display_name: name.to_owned(),
            about_me: String::new(),
            created_at: 1,
        }
    }

    async fn test_meeting_store() -> (
        PathBuf,
        crate::crypto::StorageKey,
        std::sync::Arc<MessageStore>,
        MeetingStore,
    ) {
        let root = test_directory();
        let key = derive_storage_key(&SecretKey::generate()).unwrap();
        let messages = MessageStore::open(root.clone(), key.clone()).await.unwrap();
        let meeting = messages.meeting_store();
        (root, key, messages, meeting)
    }

    #[tokio::test]
    async fn listing_legacy_meeting_ticket_removes_it_and_reports_error_once() {
        let (_root, _key, messages, meeting) = test_meeting_store().await;
        messages
            .db
            .call(|connection| -> rusqlite::Result<()> {
                connection.pragma_update(None, "ignore_check_constraints", true)?;
                connection.execute(
                    "INSERT INTO meeting_tickets
                     (ticket_id, secret, label, created_at, expires_at, uses_total, uses_consumed, closed)
                     VALUES (?1, zeroblob(32), 'legacy', 1, 2, 1, 0, 0)",
                    ["01010101010101010101010101010101"],
                )?;
                connection.pragma_update(None, "ignore_check_constraints", false)?;
                Ok(())
            })
            .await
            .unwrap();

        let error = meeting.list_tickets().await.unwrap_err();
        assert!(format!("{error:#}").contains("invalid meeting secret length: 32"));
        assert!(meeting.list_tickets().await.unwrap().is_empty());
        let remaining: i64 = messages
            .db
            .call(|connection| {
                connection.query_row("SELECT count(*) FROM meeting_tickets", [], |row| row.get(0))
            })
            .await
            .unwrap();
        assert_eq!(remaining, 0);
    }

    #[tokio::test]
    async fn meeting_retries_are_idempotent_and_use_count_is_atomic() {
        let (root, _key, messages, store) = test_meeting_store().await;
        store
            .create_ticket(StoredTicket {
                ticket_id: [1; 16],
                secret: [2; 4],
                label: "friends".to_owned(),
                created_at: 1,
                expires_at: 1_000,
                uses_total: 1,
                uses_consumed: 0,
                closed: false,
            })
            .await
            .unwrap();
        let addr = EndpointAddr::new(SecretKey::generate().public());
        for id in [[3; 16], [4; 16]] {
            assert!(matches!(
                store
                    .insert_request(
                        id,
                        crate::pal_id::PalId::new(),
                        test_profile("Invitee"),
                        addr.clone(),
                        100,
                        [2; 4],
                    )
                    .await
                    .unwrap(),
                InsertRequestResult::Inserted
            ));
        }
        assert!(matches!(
            store
                .insert_request(
                    [3; 16],
                    crate::pal_id::PalId::new(),
                    test_profile("Retry"),
                    addr.clone(),
                    2_000,
                    [2; 4],
                )
                .await
                .unwrap(),
            InsertRequestResult::Exists
        ));

        let (first, second) = tokio::join!(
            store.decide_request([3; 16], true, 200),
            store.decide_request([4; 16], true, 200)
        );
        first.unwrap();
        second.unwrap();
        let ticket = store.get_ticket([1; 16]).await.unwrap().unwrap();
        assert_eq!(ticket.uses_consumed, 1);
        assert!(ticket.closed);
        let first = store.get_request([3; 16]).await.unwrap().unwrap();
        let second = store.get_request([4; 16]).await.unwrap().unwrap();
        assert_ne!(first.state, second.state);

        drop(store);
        messages.db.clone().close().await.unwrap();
        drop(messages);
        fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn meeting_pending_cap_and_lifecycle_cleanup_are_enforced() {
        let (root, _key, messages, store) = test_meeting_store().await;
        store
            .create_ticket(StoredTicket {
                ticket_id: [11; 16],
                secret: [12; 4],
                label: "group".to_owned(),
                created_at: 1,
                expires_at: 100_000,
                uses_total: 10,
                uses_consumed: 0,
                closed: false,
            })
            .await
            .unwrap();
        let addr = EndpointAddr::new(SecretKey::generate().public());
        for byte in 1..=3 {
            assert!(matches!(
                store
                    .insert_request(
                        [byte; 16],
                        crate::pal_id::PalId::new(),
                        test_profile("Invitee"),
                        addr.clone(),
                        10,
                        [12; 4],
                    )
                    .await
                    .unwrap(),
                InsertRequestResult::Inserted
            ));
        }
        assert!(matches!(
            store
                .insert_request(
                    [4; 16],
                    crate::pal_id::PalId::new(),
                    test_profile("Invitee"),
                    addr,
                    10,
                    [12; 4],
                )
                .await
                .unwrap(),
            InsertRequestResult::Capped
        ));
        let decided_at = 10 + 24 * 60 * 60;
        store.cleanup(decided_at).await.unwrap();
        assert!(store.pending_requests().await.unwrap().is_empty());
        assert!(store.should_serve(decided_at).await.unwrap());
        let expired_at = decided_at + 48 * 60 * 60 + 1;
        store.cleanup(expired_at).await.unwrap();
        assert!(!store.should_serve(expired_at).await.unwrap());

        drop(store);
        messages.db.clone().close().await.unwrap();
        drop(messages);
        fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn inactive_tickets_are_kept_until_their_requests_are_cleaned_up() {
        let store = MeetingStore::open_in_memory().await.unwrap();
        for (ticket_id, secret) in [([31; 16], [33; 4]), ([32; 16], [34; 4])] {
            store
                .create_ticket(StoredTicket {
                    ticket_id,
                    secret,
                    label: "expired".to_owned(),
                    created_at: 1,
                    expires_at: 100,
                    uses_total: 1,
                    uses_consumed: 0,
                    closed: false,
                })
                .await
                .unwrap();
        }
        store
            .insert_request(
                [34; 16],
                crate::pal_id::PalId::new(),
                test_profile("Invitee"),
                EndpointAddr::new(SecretKey::generate().public()),
                10,
                [34; 4],
            )
            .await
            .unwrap();

        let first_purge = store.remove_inactive_tickets(101).await.unwrap();
        assert_eq!(first_purge.len(), 1);
        assert_eq!(first_purge[0].ticket_id, [31; 16]);
        assert!(store.get_ticket([31; 16]).await.unwrap().is_none());
        assert!(store.get_ticket([32; 16]).await.unwrap().is_some());

        let decided_at = 10 + 24 * 60 * 60;
        store.cleanup(decided_at).await.unwrap();
        store.cleanup(decided_at + 48 * 60 * 60 + 1).await.unwrap();
        let second_purge = store
            .remove_inactive_tickets(decided_at + 48 * 60 * 60 + 1)
            .await
            .unwrap();
        assert_eq!(second_purge.len(), 1);
        assert_eq!(second_purge[0].ticket_id, [32; 16]);
        assert!(store.get_ticket([32; 16]).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn exhausted_tickets_are_removed_after_their_requests_are_cleaned_up() {
        let store = MeetingStore::open_in_memory().await.unwrap();
        store
            .create_ticket(StoredTicket {
                ticket_id: [36; 16],
                secret: [37; 4],
                label: "used up".to_owned(),
                created_at: 1,
                expires_at: 1_000_000,
                uses_total: 1,
                uses_consumed: 0,
                closed: false,
            })
            .await
            .unwrap();
        store
            .insert_request(
                [38; 16],
                crate::pal_id::PalId::new(),
                test_profile("Invitee"),
                EndpointAddr::new(SecretKey::generate().public()),
                10,
                [37; 4],
            )
            .await
            .unwrap();
        store.decide_request([38; 16], true, 20).await.unwrap();
        store.ack_request([38; 16]).await.unwrap();
        store.cleanup(20).await.unwrap();

        let removed = store.remove_inactive_tickets(20).await.unwrap();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].ticket_id, [36; 16]);
        assert!(removed[0].closed);
        assert_eq!(removed[0].uses_consumed, 1);
        assert!(store.get_ticket([36; 16]).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn outgoing_invites_and_ticket_secrets_survive_reopen() {
        let (root, key, messages, store) = test_meeting_store().await;
        store
            .create_ticket(StoredTicket {
                ticket_id: [21; 16],
                secret: [22; 4],
                label: "reopen".to_owned(),
                created_at: 1,
                expires_at: 5_000,
                uses_total: 1,
                uses_consumed: 0,
                closed: false,
            })
            .await
            .unwrap();
        let invite = OutgoingInvite {
            request_id: [23; 16],
            ticket: "compact-ticket".to_owned(),
            issuer_profile: test_profile("Issuer"),
            created_at: 2,
            give_up_at: 3_000,
        };
        store.save_outgoing_invite(invite.clone()).await.unwrap();
        drop(store);
        messages.db.clone().close().await.unwrap();
        drop(messages);

        let reopened = MessageStore::open(root.clone(), key).await.unwrap();
        let meeting = reopened.meeting_store();
        assert_eq!(
            meeting.get_ticket([21; 16]).await.unwrap().unwrap().secret,
            [22; 4]
        );
        let saved = meeting.outgoing_invites().await.unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].request_id, invite.request_id);
        drop(meeting);
        reopened.db.clone().close().await.unwrap();
        drop(reopened);
        fs::remove_dir_all(root).await.unwrap();
    }
}
