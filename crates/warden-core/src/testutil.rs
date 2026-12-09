//! Test helpers.

use std::path::Path;

/// Write the EICAR antivirus test file. The string is stored reversed so this
/// source file is not itself detected by antivirus software.
///
/// Returns false (and the calling test should stop) if another antivirus, such
/// as Windows Defender, blocked or removed the file. That is expected on
/// machines with real-time protection and is not a Warden failure.
pub fn write_eicar(path: &Path) -> bool {
    let reversed = r"*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X";
    let data: Vec<u8> = reversed.bytes().rev().collect();
    if std::fs::write(path, &data).is_err() {
        eprintln!("skipping: another antivirus blocked writing the EICAR test file");
        return false;
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    match std::fs::read(path) {
        Ok(read) if read == data => true,
        _ => {
            eprintln!("skipping: another antivirus removed the EICAR test file");
            false
        }
    }
}
