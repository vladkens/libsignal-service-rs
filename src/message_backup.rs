//! Reads a message backup, such as the one a primary device uploads for a new
//! linked device (link-and-sync).
//!
//! The legacy format: IV, AES-256-CBC of gzipped varint-delimited protobufs
//! (a `BackupInfo`, then `Frame`s), HMAC-SHA256. See
//! <https://github.com/signalapp/libsignal/blob/v0.108.2/rust/message-backup/src/frame.rs>.

use std::io::{self, Read};

use flate2::read::GzDecoder;
use hkdf::Hkdf;
use libsignal_account_keys::BackupKey;
use libsignal_core::Aci;
use prost::Message;
use sha2::Sha256;

use crate::{
    attachment_cipher::{decrypt_in_place, AttachmentCipherError},
    proto::backups::{BackupInfo, Frame},
};

#[derive(Debug, thiserror::Error)]
pub enum MessageBackupError {
    #[error("failed to decrypt the backup: {0}")]
    Cipher(#[from] AttachmentCipherError),
    #[error("failed to read the backup: {0}")]
    Io(#[from] io::Error),
    #[error("failed to decode a backup frame: {0}")]
    Decode(#[from] prost::DecodeError),
}

/// The frames of a backup, after its [`BackupInfo`].
pub struct MessageBackupReader {
    pub info: BackupInfo,
    reader: GzDecoder<io::Cursor<Vec<u8>>>,
}

impl MessageBackupReader {
    /// Checks and decrypts `data`, the backup of `aci` under `key` (for
    /// link-and-sync, the ephemeral backup key of the provisioning message).
    pub fn new(
        key: &BackupKey,
        aci: &Aci,
        mut data: Vec<u8>,
    ) -> Result<Self, MessageBackupError> {
        let id = key.derive_backup_id(aci);
        let mut keys = [0; 64];
        Hkdf::<Sha256>::new(None, &key.0)
            .expand_multi_info(
                &[b"20241007_SIGNAL_BACKUP_ENCRYPT_MESSAGE_BACKUP:", &id.0],
                &mut keys,
            )
            .expect("valid length");

        // HMAC key first here, the AES key first for an attachment.
        keys.rotate_left(32);
        decrypt_in_place(keys, &mut data)?;

        let mut reader = GzDecoder::new(io::Cursor::new(data));
        let info = read(&mut reader)?
            .ok_or(io::Error::from(io::ErrorKind::UnexpectedEof))?;
        Ok(Self { info, reader })
    }
}

impl Iterator for MessageBackupReader {
    type Item = Result<Frame, MessageBackupError>;

    fn next(&mut self) -> Option<Self::Item> {
        read(&mut self.reader).transpose()
    }
}

/// One varint-delimited message, or `None` at the end.
fn read<M: Message + Default>(
    reader: &mut impl Read,
) -> Result<Option<M>, MessageBackupError> {
    let mut len = 0;
    for shift in (0..64).step_by(7) {
        let mut byte = [0];
        if reader.read(&mut byte)? == 0 {
            if shift == 0 {
                return Ok(None);
            }

            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }

        len |= u64::from(byte[0] & 0x7f) << shift;
        if byte[0] < 0x80 {
            break;
        }
    }

    let mut buf = vec![0; len.try_into().map_err(io::Error::other)?];
    reader.read_exact(&mut buf)?;
    Ok(Some(M::decode(buf.as_slice())?))
}

#[cfg(test)]
mod tests {
    use libsignal_account_keys::AccountEntropyPool;

    use super::*;
    use crate::proto::backups::{frame::Item, recipient::Destination};

    // https://github.com/signalapp/libsignal/blob/v0.108.2/rust/message-backup/tests/test_cases.rs
    const ACI: Aci = Aci::from_uuid_bytes([0x11; 16]);
    const POOL: &str =
        "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm";
    const LEGACY: &[u8] =
        include_bytes!("../tests/res/legacy-account.binproto.encrypted");

    fn key() -> BackupKey {
        let pool: AccountEntropyPool = POOL.parse().unwrap();
        BackupKey::derive_from_account_entropy_pool(&pool)
    }

    #[test]
    fn reads_a_legacy_backup() {
        let backup =
            MessageBackupReader::new(&key(), &ACI, LEGACY.to_vec()).unwrap();
        assert_eq!(backup.info.version, 1);
        assert_eq!(backup.info.backup_time_ms, 1705692409729);

        let frames: Vec<_> = backup.map(|f| f.unwrap().item.unwrap()).collect();
        assert_eq!(frames.len(), 3);
        assert!(matches!(&frames[0], Item::Account(_)));
        assert!(matches!(
            &frames[1],
            Item::Recipient(r) if r.id == 2
                && matches!(r.destination, Some(Destination::Self_(_)))
        ));
        assert!(matches!(&frames[2], Item::Chat(c) if c.recipient_id == 2));
    }

    #[test]
    fn rejects_a_wrong_key() {
        let mut key = key();
        key.0[0] ^= 1;
        let backup = MessageBackupReader::new(&key, &ACI, LEGACY.to_vec());
        assert!(matches!(
            backup,
            Err(MessageBackupError::Cipher(AttachmentCipherError::MacError))
        ));
    }
}
