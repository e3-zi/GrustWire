//! Enrichment helpers backed by `storage.db`:
//! IEEE OUI vendor lookup, protocol/port resolution, and Recog-style fingerprinting.

use ra_models::Transport;
use ra_storage::{SqliteDb, StorageError};

pub struct Enricher<'a> {
    db: &'a SqliteDb,
}

impl<'a> Enricher<'a> {
    pub fn new(db: &'a SqliteDb) -> Self {
        Self { db }
    }

    /// Parses a MAC address string (e.g. `"00:11:22:33:44:55"` or `"00-11-22-33-44-55"`)
    /// into a 24-bit OUI prefix and looks up its vendor in `device_vendor_info`.
    pub fn lookup_vendor_by_mac(&self, mac: &str) -> Result<Option<String>, StorageError> {
        let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if hex.len() < 6 {
            return Ok(None);
        }
        let oui = u32::from_str_radix(&hex[..6], 16)
            .map_err(|e| StorageError(format!("invalid MAC prefix: {e}")))?;
        self.db.lookup_vendor_by_oui(oui)
    }

    /// Looks up a human-readable protocol name from `proto_port_info` + `proto_description`.
    pub fn lookup_port(&self, transport: Transport, port: u16) -> Result<Option<String>, StorageError> {
        let proto_num: i64 = match transport {
            Transport::Tcp => 6,
            Transport::Udp => 17,
            Transport::Other(n) => i64::from(n),
        };
        self.db.lookup_port_description(proto_num, i64::from(port))
    }

    /// Performs simple substring/case-insensitive matching against a `fingerprint_*` table.
    /// (Clean-room lightweight matcher; full regex parity can plug in the `regex` crate.)
    pub fn match_fingerprint(
        &self,
        table: &str,
        sample: &str,
    ) -> Result<Option<String>, StorageError> {
        let lower = sample.to_ascii_lowercase();
        let rows = self.db.load_fingerprints(table)?;
        for (pattern, description, _) in rows {
            let needle = pattern
                .trim_matches(|c| c == '^' || c == '$')
                .to_ascii_lowercase();
            if !needle.is_empty()
                && !needle.contains('(')
                && !needle.contains('[')
                && lower.contains(&needle)
            {
                return Ok(Some(description));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORAGE_DB_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../extracted/$APPDATA/GlassWire/share/storage.db"
    );

    #[test]
    fn resolves_real_port_and_fingerprint_tables() {
        if !std::path::Path::new(STORAGE_DB_PATH).exists() {
            eprintln!("skipping optional reference storage.db test (not present in clone)");
            return;
        }
        let db = SqliteDb::open_read_only(STORAGE_DB_PATH).unwrap();
        let enricher = Enricher::new(&db);
        // Verify lookup query succeeds without SQL error.
        let _ = enricher.lookup_port(Transport::Tcp, 443).unwrap();
        let _ = enricher.lookup_vendor_by_mac("00:50:56:AA:BB:CC").unwrap();
        let fps = db.load_fingerprints("fingerprint_http_servers").unwrap();
        assert_eq!(fps.len(), 361);
    }
}
