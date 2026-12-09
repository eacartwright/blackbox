//! Encrypted bundles (age, X25519). A technician runs `bbx keygen` once and
//! puts the public key (`age1...`) in each client's config.json
//! (`export_recipients`) or passes `--recipient`; bundles leave the client
//! machine encrypted and only the technician's key file opens them
//! (`bbx decrypt`, or the standard `age` tool).

use anyhow::{anyhow, bail, Context, Result};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Where `bbx keygen` saves the technician key and where the viewer looks
/// for it when none is given: %APPDATA%\Blackbox\blackbox-tech.key.
pub fn default_key_path() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    base.join("Blackbox").join("blackbox-tech.key")
}

/// The public key (`age1...`) of an existing key file.
pub fn public_key_of(path: &Path) -> Result<String> {
    Ok(read_identities(path)?[0].to_public().to_string())
}

pub fn keygen(out: &Path) -> Result<String> {
    use age::secrecy::ExposeSecret;
    if out.exists() {
        bail!("{} already exists; refusing to overwrite a key", out.display());
    }
    if let Some(dir) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let id = age::x25519::Identity::generate();
    let public = id.to_public().to_string();
    let body = format!(
        "# Blackbox technician key. Keep this file private.\n# public key: {public}\n{}\n",
        id.to_string().expose_secret()
    );
    std::fs::write(out, body).with_context(|| format!("write {}", out.display()))?;
    Ok(public)
}

pub fn parse_recipients(list: &[String]) -> Result<Vec<age::x25519::Recipient>> {
    list.iter()
        .map(|r| age::x25519::Recipient::from_str(r.trim()).map_err(|e| anyhow!("invalid recipient '{r}': {e}")))
        .collect()
}

pub fn encrypt_file(src: &Path, dst: &Path, recipients: &[age::x25519::Recipient]) -> Result<()> {
    if recipients.is_empty() {
        bail!("no recipients");
    }
    let enc = age::Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn age::Recipient))
        .map_err(|e| anyhow!("encrypt: {e}"))?;
    let mut w = enc.wrap_output(BufWriter::new(File::create(dst)?))?;
    std::io::copy(&mut File::open(src)?, &mut w)?;
    w.finish()?.flush()?;
    Ok(())
}

pub fn read_identities(path: &Path) -> Result<Vec<age::x25519::Identity>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let ids: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("AGE-SECRET-KEY-"))
        .map(|l| age::x25519::Identity::from_str(l).map_err(|e| anyhow!("bad key in {}: {e}", path.display())))
        .collect::<Result<_>>()?;
    if ids.is_empty() {
        bail!("no AGE-SECRET-KEY found in {}", path.display());
    }
    Ok(ids)
}

/// Make the technician key if there isn't one yet. Returns its public key
/// and whether it was just created.
pub fn ensure_key(path: &Path) -> Result<(String, bool)> {
    if path.exists() {
        return Ok((public_key_of(path)?, false));
    }
    Ok((keygen(path)?, true))
}

/// Add the keys in `src` (a key file the technician already has) to the key
/// file at `dst`, creating its folder if needed. Keys already there are kept,
/// so nothing that opened before stops opening; the imported key comes first
/// and becomes the one whose public key is shown. Returns that public key.
pub fn import_key(src: &Path, dst: &Path) -> Result<String> {
    use age::secrecy::ExposeSecret;
    let imported = read_identities(src)?;
    let existing = if dst.exists() { read_identities(dst)? } else { Vec::new() };
    let secret = |i: &age::x25519::Identity| i.to_string().expose_secret().to_string();
    let mut lines: Vec<String> = Vec::new();
    for s in imported.iter().chain(existing.iter()).map(secret) {
        if !lines.contains(&s) {
            lines.push(s);
        }
    }
    let public = imported[0].to_public().to_string();
    let body = format!("# Blackbox technician key. Keep this file private.\n# public key: {public}\n{}\n", lines.join("\n"));
    if let Some(dir) = dst.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    // Write next to it, then swap, so a failure never leaves half a key file.
    let tmp = dst.with_extension("key.tmp");
    std::fs::write(&tmp, body).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, dst).with_context(|| format!("write {}", dst.display()))?;
    Ok(public)
}

/// A bundle that none of the given keys can open (it was made for another
/// technician key).
#[derive(Debug)]
pub struct WrongKey;

impl std::fmt::Display for WrongKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this key can't open it (the bundle was encrypted for a different technician key)")
    }
}

impl std::error::Error for WrongKey {}

pub fn decrypt_file(src: &Path, dst: &Path, ids: &[age::x25519::Identity]) -> Result<()> {
    let dec = age::Decryptor::new(BufReader::new(File::open(src)?)).map_err(|e| anyhow!("{}: {e}", src.display()))?;
    let mut r = dec.decrypt(ids.iter().map(|i| i as &dyn age::Identity)).map_err(|e| match e {
        age::DecryptError::NoMatchingKeys => anyhow::Error::new(WrongKey).context(format!("cannot decrypt {}", src.display())),
        e => anyhow!("cannot decrypt {} with this key: {e}", src.display()),
    })?;
    let mut out = BufWriter::new(File::create(dst)?);
    std::io::copy(&mut r, &mut out)?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let key = d.path().join("tech.key");
        let public = keygen(&key).unwrap();
        assert!(public.starts_with("age1"));
        assert!(keygen(&key).is_err(), "never overwrite a key");
        let plain = d.path().join("b.zip");
        std::fs::write(&plain, b"PK\x03\x04 secret bundle").unwrap();
        let enc = d.path().join("b.zip.age");
        encrypt_file(&plain, &enc, &parse_recipients(&[public]).unwrap()).unwrap();
        assert!(!std::fs::read(&enc).unwrap().windows(6).any(|w| w == b"secret"));
        let out = d.path().join("out.zip");
        decrypt_file(&enc, &out, &read_identities(&key).unwrap()).unwrap();
        assert_eq!(std::fs::read(out).unwrap(), b"PK\x03\x04 secret bundle");

        let other = d.path().join("other.key");
        keygen(&other).unwrap();
        let err = decrypt_file(&enc, &d.path().join("x"), &read_identities(&other).unwrap()).unwrap_err();
        assert!(err.downcast_ref::<WrongKey>().is_some());
    }

    #[test]
    fn import_creates_the_folder_and_keeps_existing_keys() {
        let d = tempfile::tempdir().unwrap();
        let mine = d.path().join("mine.key");
        let mine_pub = keygen(&mine).unwrap();
        let dst = d.path().join("appdata").join("Blackbox").join("blackbox-tech.key");

        // Into a folder that doesn't exist yet.
        assert_eq!(import_key(&mine, &dst).unwrap(), mine_pub);
        assert_eq!(ensure_key(&dst).unwrap(), (mine_pub.clone(), false));

        // A second key: both open bundles, the imported one is shown.
        let other = d.path().join("other.key");
        let other_pub = keygen(&other).unwrap();
        assert_eq!(import_key(&other, &dst).unwrap(), other_pub);
        assert_eq!(read_identities(&dst).unwrap().len(), 2);
        assert_eq!(public_key_of(&dst).unwrap(), other_pub);

        // Importing the same key again adds nothing.
        import_key(&mine, &dst).unwrap();
        assert_eq!(read_identities(&dst).unwrap().len(), 2);

        // Not a key file: refused, and the existing file is untouched.
        let junk = d.path().join("junk.txt");
        std::fs::write(&junk, "hello").unwrap();
        assert!(import_key(&junk, &dst).is_err());
        assert_eq!(read_identities(&dst).unwrap().len(), 2);

        let fresh = d.path().join("new").join("tech.key");
        let (p, created) = ensure_key(&fresh).unwrap();
        assert!(created && p.starts_with("age1"));
    }
}
