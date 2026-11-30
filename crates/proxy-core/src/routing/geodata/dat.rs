use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom},
    ops::Range,
};

use anyhow::{Context, Result, bail, ensure};

pub const MAX_DATABASE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_GROUP_NAME: usize = 255;
const MAX_RECORD_BYTES: usize = 64 * 1024;

pub struct Database {
    input: BufReader<File>,
    groups: BTreeMap<String, Range<u64>>,
}

impl Database {
    pub fn open(file: File, start: u64) -> Result<Self> {
        let length = file.metadata()?.len();
        ensure!(
            (1..=MAX_DATABASE_BYTES).contains(&length.saturating_sub(start)),
            "invalid Geo database size"
        );
        let mut input = BufReader::with_capacity(16 * 1024, file);
        input.seek(SeekFrom::Start(start))?;
        let mut groups = BTreeMap::new();
        let mut database = Message::new(&mut input, length - start);
        while let Some((number, wire)) = database.field()? {
            if number != 1 {
                database.skip(wire)?;
                continue;
            }
            let length = database.length(wire)?;
            let start = database.reader.stream_position()?;
            let mut group = Message::new(&mut *database.reader, length);
            let name = loop {
                let (number, wire) = group.field()?.context("missing Geo category name")?;
                if number == 1 {
                    let raw = group.bytes(wire, MAX_GROUP_NAME)?;
                    group.reader.seek_relative(group.remaining as i64)?;
                    break super::category(std::str::from_utf8(&raw)?)?;
                } else {
                    group.skip(wire)?;
                }
            };
            ensure!(
                groups.insert(name.clone(), start..start + length).is_none(),
                "duplicate Geo category {name}"
            );
        }
        ensure!(!groups.is_empty(), "Geo database is empty");
        Ok(Self { input, groups })
    }

    pub(super) fn has_category(&self, category: &str) -> bool {
        self.groups.contains_key(category)
    }

    pub(super) fn records(
        &mut self,
        category: &str,
        mut record: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<bool> {
        let range = self
            .groups
            .get(category)
            .with_context(|| format!("unknown Geo category {category}"))?;
        self.input.seek(SeekFrom::Start(range.start))?;
        let mut group = Message::new(&mut self.input, range.end - range.start);
        let mut buffer = Vec::new();
        let mut reverse = false;
        let mut name_seen = false;
        while let Some((number, wire)) = group.field()? {
            match number {
                1 => {
                    ensure!(!name_seen, "duplicate Geo category name field");
                    group.read_bytes(wire, MAX_GROUP_NAME, &mut buffer)?;
                    ensure!(
                        category.eq_ignore_ascii_case(std::str::from_utf8(&buffer)?),
                        "Geo category changed during load"
                    );
                    name_seen = true;
                }
                2 => {
                    group.read_bytes(wire, MAX_RECORD_BYTES, &mut buffer)?;
                    record(&buffer)?;
                }
                3 if wire == 0 => reverse = group.varint()? != 0,
                _ => group.skip(wire)?,
            }
        }
        ensure!(name_seen, "missing Geo category name");
        Ok(reverse)
    }
}

pub(super) struct Message<R> {
    reader: R,
    remaining: u64,
}

impl<R: Read> Message<R> {
    pub(super) fn new(reader: R, remaining: u64) -> Self {
        Self { reader, remaining }
    }

    pub(super) fn field(&mut self) -> Result<Option<(u32, u8)>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let tag = self.varint()?;
        ensure!(
            (1..=0x1fff_ffff).contains(&(tag >> 3)),
            "invalid Protobuf field number"
        );
        Ok(Some(((tag >> 3) as u32, (tag & 7) as u8)))
    }

    pub(super) fn varint(&mut self) -> Result<u64> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            self.consume(1)?;
            let mut byte = [0];
            self.reader.read_exact(&mut byte)?;
            ensure!(shift != 63 || byte[0] <= 1, "Protobuf varint overflow");
            value |= u64::from(byte[0] & 127) << shift;
            if byte[0] < 128 {
                return Ok(value);
            }
        }
        bail!("Protobuf varint overflow")
    }

    pub(super) fn number(&mut self, wire: u8) -> Result<u64> {
        ensure!(wire == 0, "expected Protobuf integer");
        self.varint()
    }

    fn consume(&mut self, size: u64) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(size)
            .context("truncated Geo record")?;
        Ok(())
    }

    fn length(&mut self, wire: u8) -> Result<u64> {
        ensure!(wire == 2, "expected length-delimited Protobuf field");
        let length = self.varint()?;
        self.consume(length)?;
        Ok(length)
    }

    fn read_bytes(&mut self, wire: u8, limit: usize, buffer: &mut Vec<u8>) -> Result<()> {
        let length = usize::try_from(self.length(wire)?)?;
        ensure!(length <= limit, "Geo record exceeds {limit} bytes");
        buffer.resize(length, 0);
        self.reader.read_exact(buffer)?;
        Ok(())
    }

    fn bytes(&mut self, wire: u8, limit: usize) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.read_bytes(wire, limit, &mut bytes)?;
        Ok(bytes)
    }

    fn skip_length(&mut self, wire: u8) -> Result<u64> {
        let length = match wire {
            0 => {
                self.varint()?;
                return Ok(0);
            }
            1 => 8,
            2 => return self.length(wire),
            5 => 4,
            _ => bail!("unsupported Protobuf wire type {wire}"),
        };
        self.consume(length)?;
        Ok(length)
    }
}

impl Message<&mut BufReader<File>> {
    fn skip(&mut self, wire: u8) -> Result<()> {
        let length = self.skip_length(wire)? as i64;
        if length != 0 {
            self.reader.seek_relative(length)?;
        }
        Ok(())
    }
}

impl<'a> Message<&'a [u8]> {
    pub(super) fn slice(&mut self, wire: u8) -> Result<&'a [u8]> {
        let length = self.length(wire)? as usize;
        let bytes = self.reader;
        let (value, rest) = bytes.split_at(length);
        self.reader = rest;
        Ok(value)
    }

    pub(super) fn skip(&mut self, wire: u8) -> Result<()> {
        let length = self.skip_length(wire)? as usize;
        self.reader = &self.reader[length..];
        Ok(())
    }
}
