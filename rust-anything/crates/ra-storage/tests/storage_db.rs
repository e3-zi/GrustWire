use ra_storage::{SqliteDb, STORAGE_DB_TABLES};
use std::path::Path;

const STORAGE_DB_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../extracted/$APPDATA/GlassWire/share/storage.db"
);

#[test]
fn opens_reference_storage_db_and_verifies_all_14_tables() {
    if !Path::new(STORAGE_DB_PATH).exists() {
        eprintln!("skipping optional reference storage.db test (not present in clone)");
        return;
    }
    let db = SqliteDb::open_read_only(STORAGE_DB_PATH).expect("open reference storage.db");
    let tables = db.list_tables().expect("list tables");
    assert_eq!(tables.len(), 14, "expected 14 tables in storage.db");
    for expected in STORAGE_DB_TABLES {
        assert!(
            tables.iter().any(|t| t == expected),
            "missing table: {expected}"
        );
    }
    assert_eq!(db.table_row_count("device_vendor_info").unwrap(), 27_947);
    assert_eq!(db.table_row_count("proto_description").unwrap(), 466);
    assert_eq!(db.table_row_count("proto_port_info").unwrap(), 499);
}

#[test]
fn initializes_clean_room_runtime_history_schema() {
    let db = SqliteDb::open_in_memory().expect("open in-memory db");
    db.init_runtime_schema().expect("init runtime schema");
    db.record_alert(1, "First network activity: curl.exe", 1_700_000_000)
        .expect("insert alert");
    assert_eq!(db.table_row_count("alerts").unwrap(), 1);
}
