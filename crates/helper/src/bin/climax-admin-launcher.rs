//! Explicitly installed, root-policy-bound one-shot helper. Packaging this binary
//! neither sets a privilege bit nor enables a root execution grant.
fn diagnostic(error: &(dyn std::error::Error + 'static)) -> String {
    let message = error.to_string();
    if message.len() <= 96 && !message.is_empty() && message.bytes().all(|c|
        c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_') {
        message
    } else if let Some(code) = error.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error) {
        format!("admin_launcher_errno_{code}")
    } else {
        "admin_launcher_failed".into()
    }
}
fn main() {
    if let Err(error) = climax_helper::admin::launcher::entry() {
        // The private host diagnostic contains a native code or numeric errno,
        // never arbitrary OS text, paths, credentials or command output.
        // Original possible-start/unknown evidence stays with its helper owner.
        eprintln!("{}", diagnostic(error.as_ref()));
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_diagnostic_preserves_reason_without_private_text() {
        let code: Box<dyn std::error::Error> = "capacity_refused".into();
        assert_eq!(diagnostic(code.as_ref()), "capacity_refused");
        assert_eq!(diagnostic(&std::io::Error::from_raw_os_error(13)), "admin_launcher_errno_13");
        assert_eq!(diagnostic(&std::io::Error::other("secret /private/path")), "admin_launcher_failed");
        let empty: Box<dyn std::error::Error> = "".into();
        assert_eq!(diagnostic(empty.as_ref()), "admin_launcher_failed");
    }
}
