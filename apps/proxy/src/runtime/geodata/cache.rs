use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use proxy_core::routing::geodata::{Database, MAX_DATABASE_BYTES};
use reqwest::header::HeaderValue;
use tempfile::NamedTempFile;
use uuid::Uuid;

const MAGIC: &[u8; 8] = b"OXRGEOD\x01";
pub(super) const MAX_ETAG: usize = 4096;

pub(super) struct Cache {
    pub database: Database,
    pub etag: Option<HeaderValue>,
}

pub(super) struct Candidate {
    pub cache: Cache,
    pub temporary: NamedTempFile,
}

pub(super) fn open(path: &Path) -> Result<Option<Cache>> {
    let lock = lock_manifest(path)?;
    let Some(version) = read_version(path)? else {
        return Ok(None);
    };
    let mut file = File::open(revision(path, version))?;
    drop(lock);
    let mut header = [0; MAGIC.len() + 2];
    file.read_exact(&mut header)?;
    ensure!(&header[..MAGIC.len()] == MAGIC, "invalid Geo cache header");
    let size = u16::from_be_bytes([header[MAGIC.len()], header[MAGIC.len() + 1]]) as usize;
    ensure!(size <= MAX_ETAG, "invalid Geo cache ETag length");
    let mut etag = vec![0; size];
    file.read_exact(&mut etag)?;
    let etag = (size != 0)
        .then(|| HeaderValue::from_bytes(&etag))
        .transpose()?;
    let database = Database::open(file, (header.len() + size) as u64)?;
    Ok(Some(Cache { database, etag }))
}

pub(super) fn prepare(
    raw: NamedTempFile,
    directory: PathBuf,
    etag: Option<HeaderValue>,
) -> Result<Candidate> {
    let mut input = BufReader::new(raw.reopen()?);
    let mut temporary = NamedTempFile::new_in(directory)?;
    let tag = etag.as_ref().map_or(&[][..], HeaderValue::as_bytes);
    {
        let mut output = BufWriter::new(temporary.as_file_mut());
        output.write_all(MAGIC)?;
        output.write_all(&(tag.len() as u16).to_be_bytes())?;
        output.write_all(tag)?;
        if input.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
            let mut gzip = flate2::bufread::MultiGzDecoder::new(input).take(MAX_DATABASE_BYTES + 1);
            let bytes = io::copy(&mut gzip, &mut output).context("decompress Geo database")?;
            ensure!(
                bytes <= MAX_DATABASE_BYTES,
                "decompressed Geo database exceeds size limit"
            );
        } else {
            io::copy(&mut input, &mut output)?;
        }
        output.flush()?;
    }
    temporary.as_file().sync_all()?;
    let database = Database::open(temporary.reopen()?, (MAGIC.len() + 2 + tag.len()) as u64)?;
    Ok(Candidate {
        cache: Cache { database, etag },
        temporary,
    })
}

pub(super) fn persist(temporary: NamedTempFile, path: &Path) -> Result<()> {
    let _lock = lock_manifest(path)?;
    let previous = read_version(path).ok().flatten();
    let version = Uuid::new_v4();
    let data = revision(path, version);
    let mut manifest = NamedTempFile::new_in(path.parent().expect("cache path has a parent"))?;
    manifest.write_all(version.simple().to_string().as_bytes())?;
    manifest.as_file().sync_all()?;
    // Readers hold the data file open. Publish its version through a separate manifest
    // so replacing the cache works on Windows while other processes still read it.
    temporary
        .persist_noclobber(&data)
        .map_err(|failure| failure.error)?;
    if let Err(failure) = manifest.persist(path) {
        remove_revision(&data);
        return Err(failure.error).with_context(|| format!("publish Geo cache {}", path.display()));
    }
    if let Some(previous) = previous {
        remove_revision(&revision(path, previous));
    }
    Ok(())
}

fn lock_manifest(path: &Path) -> Result<File> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_extension("lock"))?;
    lock.lock()?;
    Ok(lock)
}

fn read_version(path: &Path) -> Result<Option<Uuid>> {
    let mut input = match File::open(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        result => result?,
    };
    let mut version = [0; 32];
    ensure!(
        input.metadata()?.len() == 32,
        "invalid Geo cache manifest length"
    );
    input.read_exact(&mut version)?;
    ensure!(
        version.iter().all(u8::is_ascii_hexdigit),
        "invalid Geo cache manifest"
    );
    Ok(Some(Uuid::try_parse_ascii(&version)?))
}

fn revision(path: &Path, version: Uuid) -> PathBuf {
    path.with_extension(format!("{}.dat", version.simple()))
}

fn remove_revision(path: &Path) {
    if let Err(error) = fs::remove_file(path)
        && error.kind() != io::ErrorKind::NotFound
    {
        log::warn!("remove old Geo cache {}: {error}", path.display());
    }
}
