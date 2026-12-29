use climax_broker::{migration, sqlite::SqliteStore};
use climax_contracts::{Result, canonical::canonical, schema::Record};
use serde_json::Value;
use std::{env, fs, path::Path};

fn read(path: &str) -> Result<Vec<u8>> {
    fs::read(path).map_err(|_| "quarantined")
}
fn value(path: &str) -> Result<Value> {
    climax_contracts::canonical::committed(&read(path)?)
}
fn record(path: &str, def: &str) -> Result<Record> {
    Record::decode(&read(path)?, def, false)
}
fn write(path: &str, v: &Value) -> Result<()> {
    fs::write(path, canonical(v)?).map_err(|_| "quarantined")
}
fn emit(v: &Value) -> Result<()> {
    println!("{}", migration::canonical_output(v)?);
    Ok(())
}
fn run() -> Result<()> {
    let a: Vec<String> = env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("ledger-init") if a.len() == 4 => {
            emit(&migration::init_import_ledger(Path::new(&a[2]), &a[3])?)
        }
        Some("inventory") if a.len() == 4 => {
            emit(&migration::inventory(Path::new(&a[2]), &read(&a[3])?)?)
        }
        Some("export") if a.len() == 5 => {
            let prepared = migration::export(Path::new(&a[2]), &read(&a[3])?)?;
            write(&a[4], &prepared.bundle)?;
            emit(
                &serde_json::json!({"schema":"climax.m14-export-result/1","bundle_digest":prepared.digest()?,"output":a[4],"secrets_included":false}),
            )
        }
        Some("dry-run") if a.len() == 4 => {
            emit(&migration::dry_run(Path::new(&a[2]), &read(&a[3])?)?)
        }
        Some("import") if a.len() == 6 => {
            let broker = record(&a[3], "component")?;
            let (store, result) =
                migration::import_fresh(&read(&a[2])?, Path::new(&a[4]), broker, &a[5])?;
            let verified = migration::verify_import(&read(&a[2])?, Path::new(&a[4]), &store)?;
            emit(&serde_json::json!({"result":result,"verification":verified}))
        }
        Some("verify") if a.len() == 6 => {
            let broker = record(&a[3], "component")?;
            let floor = migration::floor_from_value(&value(&a[5])?)?;
            let store = SqliteStore::open(Path::new(&a[4]), &broker, &floor.store)?;
            emit(&migration::verify_import(
                &read(&a[2])?,
                Path::new(&a[4]),
                &store,
            )?)
        }
        Some("route") if a.len() == 4 => {
            emit(&migration::owner_route(&read(&a[2])?, &read(&a[3])?)?)
        }
        Some("backup") if a.len() == 6 => {
            let broker = record(&a[2], "component")?;
            let floor = migration::floor_from_value(&value(&a[4])?)?;
            let store = SqliteStore::open(Path::new(&a[3]), &broker, &floor.store)?;
            let backup = migration::backup_imported(&store, Path::new(&a[3]), Path::new(&a[5]))?;
            backup.meets_floor(&floor.store)?;
            emit(
                &serde_json::json!({"schema":"climax.m14-backup-result/1","destination":a[5],"container_id":backup.container_id,"meets_floor":true,"quarantined":true,"admission_enabled":false}),
            )
        }
        Some("restore") if a.len() == 6 => {
            let floor = migration::floor_from_value(&value(&a[5])?)?;
            let restored =
                migration::restore_imported_quarantined(Path::new(&a[2]), Path::new(&a[3]), &a[4])?;
            emit(&migration::verify_restored_floor(
                Path::new(&a[3]),
                &restored,
                &floor,
            )?)
        }
        _ => Err("schema_invalid"),
    }
}
fn main() {
    if let Err(e) = run() {
        eprintln!("M14 migration: {e}");
        std::process::exit(1);
    }
}
