use std::{
    collections::HashMap,
    fs::{self, File},
    io::Read,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use percent_encoding::percent_decode_str;

pub(super) const HOME_LIMIT: usize = 64 * 1024;
pub(super) const ASSET_LIMIT: usize = 1024 * 1024;
const SITE_LIMIT: usize = 4 * 1024 * 1024;
const ENTRY_LIMIT: usize = 512;
const DEPTH_LIMIT: usize = 8;
const HTML: &str = "text/html; charset=utf-8";
const HOME: &[u8] =
    b"<!doctype html><html lang=en><meta charset=utf-8><title>Home</title><p>Welcome.</p></html>";

pub(super) struct Site {
    home: Bytes,
    assets: HashMap<String, Asset>,
}

#[derive(Clone)]
pub(super) struct Asset {
    pub body: Bytes,
    pub media_type: &'static str,
}

impl Site {
    pub fn load(homepage: Option<&Path>, base: &Path) -> Result<Self> {
        let Some(path) = homepage else {
            return Ok(Self {
                home: Bytes::from_static(HOME),
                assets: HashMap::new(),
            });
        };
        let path = base.join(path);
        let path = fs::canonicalize(&path)
            .with_context(|| format!("Naive homepage {}", path.display()))?;
        let (home, assets) = if path.is_dir() {
            load_directory(&path)?
        } else {
            (load_file(&path, HOME_LIMIT)?, HashMap::new())
        };
        std::str::from_utf8(&home).context("Naive homepage must be UTF-8 HTML")?;
        Ok(Self { home, assets })
    }

    pub fn asset(&self, path: &str) -> Option<Asset> {
        if path == "/" {
            return Some(Asset {
                body: self.home.clone(),
                media_type: HTML,
            });
        }
        // URI segments are decoded separately so an escaped slash cannot name another file.
        let mut name = String::new();
        for segment in path.strip_prefix('/')?.split('/') {
            let segment = percent_decode_str(segment).decode_utf8().ok()?;
            if segment.is_empty()
                || matches!(segment.as_ref(), "." | "..")
                || segment.contains(['/', '\\', '\0'])
            {
                return None;
            }
            name.push('/');
            name.push_str(&segment);
        }
        self.assets.get(&name).cloned()
    }
}

fn load_directory(root: &Path) -> Result<(Bytes, HashMap<String, Asset>)> {
    let mut assets = HashMap::new();
    let mut directories = vec![(root.to_owned(), 0)];
    let mut total = 0;
    let mut entries = 0;
    while let Some((directory, depth)) = directories.pop() {
        for entry in fs::read_dir(&directory)
            .with_context(|| format!("read Naive site directory {}", directory.display()))?
        {
            let entry = entry?;
            entries += 1;
            ensure!(
                entries <= ENTRY_LIMIT,
                "Naive site exceeds {ENTRY_LIMIT} entries"
            );
            let kind = entry.file_type()?;
            if kind.is_symlink() || (!kind.is_file() && !kind.is_dir()) {
                continue;
            }
            let path = entry.path();
            // This also rejects directory junctions that leave the site on Windows.
            let canonical = fs::canonicalize(&path)?;
            if canonical != path || !canonical.starts_with(root) {
                continue;
            }
            if kind.is_dir() {
                ensure!(
                    depth < DEPTH_LIMIT,
                    "Naive site directory nesting exceeds {DEPTH_LIMIT}"
                );
                directories.push((path, depth + 1));
                continue;
            }
            let Some(media_type) = media_type(&path) else {
                continue;
            };
            let name = asset_name(root, &path)?;
            let max = if name == "/index.html" {
                HOME_LIMIT
            } else {
                ASSET_LIMIT
            };
            let body = load_file(&path, max.min(SITE_LIMIT - total))?;
            total += body.len();
            assets.insert(name, Asset { body, media_type });
        }
    }
    let home = assets
        .get("/index.html")
        .context("Naive site requires index.html")?
        .body
        .clone();
    Ok((home, assets))
}

fn asset_name(root: &Path, path: &Path) -> Result<String> {
    let mut name = String::new();
    for segment in path.strip_prefix(root)?.components() {
        name.push('/');
        name.push_str(
            segment
                .as_os_str()
                .to_str()
                .context("Naive site filenames must be UTF-8")?,
        );
    }
    Ok(name)
}

fn load_file(path: &Path, limit: usize) -> Result<Bytes> {
    let mut data = Vec::new();
    File::open(path)
        .with_context(|| format!("read Naive site file {}", path.display()))?
        .take(limit as u64 + 1)
        .read_to_end(&mut data)?;
    ensure!(
        data.len() <= limit,
        "Naive site file {} exceeds its size budget",
        path.display()
    );
    Ok(Bytes::from(data))
}

fn media_type(path: &Path) -> Option<&'static str> {
    Some(
        match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "html" | "htm" => HTML,
            "css" => "text/css; charset=utf-8",
            "js" | "mjs" => "text/javascript; charset=utf-8",
            "svg" => "image/svg+xml",
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "avif" => "image/avif",
            "webp" => "image/webp",
            "gif" => "image/gif",
            "ico" => "image/x-icon",
            "woff" => "font/woff",
            "woff2" => "font/woff2",
            _ => return None,
        },
    )
}
