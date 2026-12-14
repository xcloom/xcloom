//! Reader and patcher for the Swift driver's saved dependency graph of one module
//! (`<Module>-primary.priors`).
//!
//! The file is an LLVM bitstream with the magic `DDEP`. Besides the dependency graph it holds
//! the build record: one `inputInfo` record per source file with the modification time the driver
//! saw, a 3-bit status and the id of the path in the file's string table.
//!
//! After a build whose compile jobs were replayed from the compilation cache, the driver records
//! every input of the module as "needs non-cascading build" (status 1) although nothing has to be
//! compiled, and the next edit then recompiles the whole module. [`mark_replayed_inputs`] sets
//! those statuses to "up to date" (0) for inputs whose source file still has the recorded
//! modification time. The write is in place: three bits per input, same length, same
//! modification time of the `.priors` file.
//!
//! Layout notes, taken from the driver's serializer and checked against files written by it:
//!
//! - The stream is `DDEP`, a BLOCKINFO block (names only), then one block with id 8 and
//!   abbreviation width 8 that defines its abbreviations itself.
//! - The length in a block's header is not always where the block ends. The driver's writer
//!   counts the word in which the END_BLOCK code starts as the last one, so when that code crosses
//!   a 32-bit boundary (it is 8 bits wide in block 8) the header is one word short. LLVM's own
//!   reader does not compare the two; this one accepts the exact length and the driver's.
//! - Record codes: 1 metadata, 6 identifierNode, 7 buildRecord, 8 inputInfo; 2 to 5 and 9 carry
//!   the dependency graph and are not interpreted here.
//! - The string table is the list of `identifierNode` blobs in file order. The driver's table
//!   always starts with the empty string and the driver writes that entry too, so the first blob
//!   is empty and a path id is a plain index into the list. Id 0 means "no string". This reader
//!   refuses a table that does not start with the empty string or that repeats an entry, because
//!   the driver interns strings while reading and the indices would then shift.

use anyhow::{anyhow, bail, ensure, Context, Result};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// ------------------------------------------------------------------------------- public types

/// One source file as the driver recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorsInput {
    pub path: String,
    pub mod_time_secs: u64,
    pub mod_time_nanos: u32,
    /// 0 up to date, 1 needs non-cascading build, 2 needs cascading build, 3 newly added.
    pub status: u8,
}

/// What the build record of a `.priors` file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorsInfo {
    pub major: u16,
    pub minor: u16,
    pub compiler: String,
    pub args_hash: String,
    pub inputs: Vec<PriorsInput>,
}

/// Versions (major, minor) this code was checked against.
pub const SUPPORTED_VERSIONS: &[(u16, u16)] = &[(1, 6)];

/// Human-readable skip notice when a `.priors` file uses a format version outside `SUPPORTED_VERSIONS`.
pub fn format_unverified_version_notice(major: u16, minor: u16) -> String {
    format!("priors fix skipped: format version {major}.{minor} unverified")
}

/// Human-readable skip notice when a `.priors` file fails to parse or violates the checked layout.
pub fn format_parse_failure_notice(reason: &str) -> String {
    format!("priors fix skipped: failed to parse priors file ({reason})")
}

/// True when a skip reason reported by [`mark_replayed_inputs`] is an unverified format version.
pub fn is_unverified_version_reason(reason: &str) -> bool {
    reason.contains("format version")
        && (reason.contains("unverified") || reason.contains("not supported"))
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MarkReport {
    /// `.priors` files found that were written at or after `written_since`.
    pub files_seen: usize,
    pub files_changed: usize,
    pub inputs_marked: usize,
    /// Files left alone, with the reason (unsupported version, parse error, ...).
    pub skipped: Vec<(PathBuf, String)>,
}

// ---------------------------------------------------------------------------------- constants

const MAGIC: &[u8; 4] = b"DDEP";

const TOP_LEVEL_ABBREV_WIDTH: u32 = 2;
const END_BLOCK: u64 = 0;
const ENTER_SUBBLOCK: u64 = 1;
const DEFINE_ABBREV: u64 = 2;
const UNABBREV_RECORD: u64 = 3;
const FIRST_ABBREVIATION_ID: u64 = 4;

const BLOCKINFO_BLOCK_ID: u64 = 0;
const BLOCKINFO_SETBID: u64 = 1;

/// Widest fixed or VBR field LLVM accepts in an abbreviation, and the widest abbreviation id.
const MAX_CHUNK_WIDTH: u32 = 32;

// Limits on what a stream may ask this reader to keep in memory. The driver's files use nine
// abbreviations of at most nine operands, no arrays, and unabbreviated records only for the
// names in BLOCKINFO.
const MAX_ABBREVIATION_OPERANDS: u64 = 64;
const MAX_ABBREVIATIONS: usize = 1024;
const MAX_RECORD_VALUES: u64 = 1 << 16;

const RECORD_METADATA: u64 = 1;
const RECORD_IDENTIFIER_NODE: u64 = 6;
const RECORD_BUILD_RECORD: u64 = 7;
const RECORD_INPUT_INFO: u64 = 8;
/// Highest record code of format 1.6 (`externalModulePathNode`).
const LAST_KNOWN_RECORD: u64 = 9;

const STATUS_UP_TO_DATE: u8 = 0;
const STATUS_NEEDS_NON_CASCADING_BUILD: u8 = 1;
const STATUS_NEWLY_ADDED: u8 = 3;
const STATUS_FIELD_BITS: u32 = 3;

/// A `.priors` file larger than this is skipped by [`mark_replayed_inputs`]. Files of modules
/// with a few dozen sources are a few hundred kilobytes.
const MAX_PRIORS_FILE_BYTES: u64 = 256 * 1024 * 1024;

// --------------------------------------------------------------------------------- bit reader

/// Little-endian bit cursor over a byte slice. Every read is checked against the end.
struct BitReader<'a> {
    bytes: &'a [u8],
    /// Position in bits from the start of `bytes`.
    pos: u64,
    /// Length of `bytes` in bits.
    end: u64,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        // A slice is at most `isize::MAX` bytes, so its length in bits fits in 64 bits.
        Self {
            bytes,
            pos: 0,
            end: (bytes.len() as u64).saturating_mul(8),
        }
    }

    fn remaining(&self) -> u64 {
        self.end.saturating_sub(self.pos)
    }

    /// Read `width` (at most 64) bits as an unsigned number, least significant bit first.
    fn fixed(&mut self, width: u32) -> Result<u64> {
        ensure!(
            width <= 64,
            "a fixed field of {width} bits does not fit in 64 bits"
        );
        ensure!(
            u64::from(width) <= self.remaining(),
            "the stream ends inside a {width}-bit field at bit {}",
            self.pos
        );
        let mut value = 0u64;
        let mut got = 0u32;
        while got < width {
            let bit = self.pos + u64::from(got);
            let index = usize::try_from(bit >> 3)
                .map_err(|_| anyhow!("bit position {bit} is out of range"))?;
            let byte = *self
                .bytes
                .get(index)
                .ok_or_else(|| anyhow!("the stream ends at bit {bit}"))?;
            let offset = (bit & 7) as u32;
            let take = (8 - offset).min(width - got);
            let chunk = (u64::from(byte) >> offset) & ((1u64 << take) - 1);
            value |= chunk << got;
            got += take;
        }
        self.pos += u64::from(width);
        Ok(value)
    }

    /// Read a variable-width number made of `width`-bit chunks. Each chunk consumes at least one
    /// bit, so the loop ends at the end of the stream at the latest.
    fn vbr(&mut self, width: u32) -> Result<u64> {
        ensure!(
            (1..=MAX_CHUNK_WIDTH).contains(&width),
            "a VBR chunk of {width} bits is not valid"
        );
        let data_bits = width - 1;
        let continues = 1u64 << data_bits;
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let chunk = self.fixed(width)?;
            let data = chunk & (continues - 1);
            if data != 0 {
                ensure!(
                    shift < 64 && (data << shift) >> shift == data,
                    "a VBR number before bit {} does not fit in 64 bits",
                    self.pos
                );
                value |= data << shift;
            }
            if chunk & continues == 0 {
                return Ok(value);
            }
            shift = shift.saturating_add(data_bits);
        }
    }

    /// Move to the next multiple of 32 bits.
    fn align32(&mut self) -> Result<()> {
        let aligned = self
            .pos
            .checked_add(31)
            .ok_or_else(|| anyhow!("bit position {} is out of range", self.pos))?
            & !31;
        ensure!(
            aligned <= self.end,
            "the stream ends before the 32-bit boundary after bit {}",
            self.pos
        );
        self.pos = aligned;
        Ok(())
    }

    /// Take `len` whole bytes. The position must be on a byte boundary.
    fn take_bytes(&mut self, len: u64) -> Result<&'a [u8]> {
        ensure!(
            self.pos & 7 == 0,
            "a blob does not start on a byte boundary"
        );
        ensure!(
            len <= self.remaining() / 8,
            "a blob of {len} bytes at bit {} runs past the end",
            self.pos
        );
        let start =
            usize::try_from(self.pos >> 3).map_err(|_| anyhow!("blob offset is out of range"))?;
        let len_bytes = usize::try_from(len).map_err(|_| anyhow!("blob length is out of range"))?;
        let end = start
            .checked_add(len_bytes)
            .ok_or_else(|| anyhow!("blob length is out of range"))?;
        let blob = self
            .bytes
            .get(start..end)
            .ok_or_else(|| anyhow!("a blob runs past the end"))?;
        self.pos += len * 8;
        Ok(blob)
    }
}

// --------------------------------------------------------------------------- bitstream walker

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operand {
    Literal(u64),
    Fixed(u32),
    Vbr(u32),
    Array,
    Char6,
    Blob,
}

type Abbreviation = Vec<Operand>;

/// Where a fixed-width field sits in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FixedField {
    bit: u64,
    width: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Field {
    value: u64,
    /// Set when the value was read from a fixed-width field of an abbreviated record.
    fixed: Option<FixedField>,
}

/// One record. `fields` are the scalar operands after the record code; an array or a blob is the
/// record's payload and is kept apart, the way the driver's own reader presents it.
#[derive(Debug, Default)]
struct Record<'a> {
    code: u64,
    fields: Vec<Field>,
    array: Option<Vec<u64>>,
    blob: Option<&'a [u8]>,
}

impl Record<'_> {
    fn clear(&mut self) {
        self.code = 0;
        self.fields.clear();
        self.array = None;
        self.blob = None;
    }
}

struct Block {
    id: u64,
    abbrev_width: u32,
    /// Bit position right after the block according to the length in its header.
    declared_end: u64,
    /// How many abbreviations BLOCKINFO had defined for this block id when it was entered.
    inherited: usize,
    local: Vec<Abbreviation>,
}

fn read_abbreviation(reader: &mut BitReader<'_>) -> Result<Abbreviation> {
    let count = reader.vbr(5)?;
    ensure!(
        (1..=MAX_ABBREVIATION_OPERANDS).contains(&count),
        "an abbreviation with {count} operands is not supported"
    );
    let mut operands = Abbreviation::new();
    for _ in 0..count {
        let operand = if reader.fixed(1)? == 1 {
            Operand::Literal(reader.vbr(8)?)
        } else {
            match reader.fixed(3)? {
                encoding @ (1 | 2) => {
                    let width = reader.vbr(5)?;
                    ensure!(
                        width <= u64::from(MAX_CHUNK_WIDTH),
                        "an abbreviation field of {width} bits is not valid"
                    );
                    if encoding == 1 {
                        Operand::Fixed(width as u32)
                    } else {
                        Operand::Vbr(width as u32)
                    }
                }
                3 => Operand::Array,
                4 => Operand::Char6,
                5 => Operand::Blob,
                other => bail!("abbreviation operand encoding {other} is not defined"),
            }
        };
        operands.push(operand);
    }
    // The record code comes first and is a scalar. An array is the second to last operand and is
    // followed by its element type; a blob is the last operand.
    for (index, operand) in operands.iter().enumerate() {
        match operand {
            Operand::Array => {
                ensure!(
                    index > 0 && index + 2 == operands.len(),
                    "an array operand is in the wrong place"
                );
                let element_has_bits = matches!(
                    operands.get(index + 1),
                    Some(Operand::Fixed(1..) | Operand::Vbr(1..) | Operand::Char6)
                );
                ensure!(
                    element_has_bits,
                    "an array operand has no usable element type"
                );
            }
            Operand::Blob => {
                ensure!(
                    index > 0 && index + 1 == operands.len(),
                    "a blob operand is in the wrong place"
                );
            }
            _ => {}
        }
    }
    Ok(operands)
}

fn read_scalar(reader: &mut BitReader<'_>, operand: Operand) -> Result<Field> {
    let plain = |value| Field { value, fixed: None };
    Ok(match operand {
        Operand::Literal(value) => plain(value),
        // LLVM reads a zero-width field as the number 0 without consuming bits.
        Operand::Fixed(0) | Operand::Vbr(0) => plain(0),
        Operand::Fixed(width) => {
            let bit = reader.pos;
            Field {
                value: reader.fixed(width)?,
                fixed: Some(FixedField { bit, width }),
            }
        }
        Operand::Vbr(width) => plain(reader.vbr(width)?),
        Operand::Char6 => plain(reader.fixed(6)?),
        Operand::Array | Operand::Blob => {
            bail!("an array or blob operand where a scalar is expected")
        }
    })
}

fn read_abbreviated<'a>(
    reader: &mut BitReader<'a>,
    abbreviation: &[Operand],
    record: &mut Record<'a>,
) -> Result<()> {
    record.clear();
    let mut operands = abbreviation.iter().copied();
    let first = operands
        .next()
        .ok_or_else(|| anyhow!("an abbreviation without operands"))?;
    record.code = read_scalar(reader, first)?.value;
    while let Some(operand) = operands.next() {
        match operand {
            Operand::Array => {
                let element = operands
                    .next()
                    .ok_or_else(|| anyhow!("an array operand without element type"))?;
                let count = reader.vbr(6)?;
                ensure!(
                    count <= MAX_RECORD_VALUES,
                    "an array of {count} elements is not supported"
                );
                let mut elements = Vec::new();
                for _ in 0..count {
                    elements.push(read_scalar(reader, element)?.value);
                }
                record.array = Some(elements);
            }
            Operand::Blob => {
                let len = reader.vbr(6)?;
                reader.align32()?;
                record.blob = Some(reader.take_bytes(len)?);
                reader.align32()?;
            }
            scalar => record.fields.push(read_scalar(reader, scalar)?),
        }
    }
    Ok(())
}

fn read_unabbreviated(reader: &mut BitReader<'_>, record: &mut Record<'_>) -> Result<()> {
    record.clear();
    record.code = reader.vbr(6)?;
    let count = reader.vbr(6)?;
    ensure!(
        count <= MAX_RECORD_VALUES,
        "an unabbreviated record with {count} operands is not supported"
    );
    for _ in 0..count {
        record.fields.push(Field {
            value: reader.vbr(6)?,
            fixed: None,
        });
    }
    Ok(())
}

/// Walk a `DDEP` bitstream and hand every record outside BLOCKINFO to `visit` together with the
/// id of the block it is in.
///
/// Stricter than LLVM's reader in two places: a block must end where its header says (exactly, or
/// one word later in the one case described in the module notes), and nothing may follow the last
/// top-level block. Every step of the loop consumes at least two
/// bits, and nothing is allocated from a length field before the data behind it has been read,
/// apart from the per-record limits above.
fn walk<'a>(bytes: &'a [u8], mut visit: impl FnMut(u64, &Record<'a>) -> Result<()>) -> Result<()> {
    ensure!(
        bytes.get(..MAGIC.len()) == Some(MAGIC.as_slice()),
        "the file does not start with the magic DDEP"
    );
    let mut reader = BitReader::new(bytes);
    reader.pos = (MAGIC.len() as u64) * 8;

    let mut block_info: HashMap<u64, Vec<Abbreviation>> = HashMap::new();
    let mut block_info_target: Option<u64> = None;
    let mut abbreviation_count = 0usize;
    let mut stack: Vec<Block> = Vec::new();
    let mut record = Record::default();

    loop {
        let width = match stack.last() {
            Some(block) => block.abbrev_width,
            None if reader.pos == reader.end => return Ok(()),
            None => TOP_LEVEL_ABBREV_WIDTH,
        };
        let code_start = reader.pos;
        match reader.fixed(width)? {
            END_BLOCK => {
                let block = stack
                    .pop()
                    .ok_or_else(|| anyhow!("END_BLOCK outside of a block"))?;
                reader.align32()?;
                // What the driver's writer records: the end of the word the code starts in.
                let end_of_code_start_word = (code_start / 32 + 1) * 32;
                ensure!(
                    block.declared_end == reader.pos
                        || block.declared_end == end_of_code_start_word,
                    "block {} ends at bit {}, its header says bit {}",
                    block.id,
                    reader.pos,
                    block.declared_end
                );
                if block.id == BLOCKINFO_BLOCK_ID {
                    block_info_target = None;
                }
            }
            ENTER_SUBBLOCK => {
                let id = reader.vbr(8)?;
                let abbrev_width = reader.vbr(4)?;
                ensure!(
                    (2..=u64::from(MAX_CHUNK_WIDTH)).contains(&abbrev_width),
                    "block {id} has an abbreviation width of {abbrev_width} bits"
                );
                reader.align32()?;
                let words = reader.fixed(32)?;
                let declared_end = words
                    .checked_mul(32)
                    .and_then(|bits| bits.checked_add(reader.pos))
                    .ok_or_else(|| anyhow!("block {id} has a length that is out of range"))?;
                ensure!(
                    declared_end <= reader.end,
                    "block {id} is longer than the rest of the stream"
                );
                let inherited = block_info.get(&id).map_or(0, Vec::len);
                let abbrev_width = abbrev_width as u32;
                stack.push(Block {
                    id,
                    abbrev_width,
                    declared_end,
                    inherited,
                    local: Vec::new(),
                });
            }
            DEFINE_ABBREV => {
                let block = stack
                    .last_mut()
                    .ok_or_else(|| anyhow!("DEFINE_ABBREV outside of a block"))?;
                abbreviation_count += 1;
                ensure!(
                    abbreviation_count <= MAX_ABBREVIATIONS,
                    "more than {MAX_ABBREVIATIONS} abbreviations"
                );
                let abbreviation = read_abbreviation(&mut reader)?;
                if block.id == BLOCKINFO_BLOCK_ID {
                    let target = block_info_target
                        .ok_or_else(|| anyhow!("an abbreviation in BLOCKINFO before SETBID"))?;
                    block_info.entry(target).or_default().push(abbreviation);
                } else {
                    block.local.push(abbreviation);
                }
            }
            abbreviation_id => {
                let block = stack
                    .last()
                    .ok_or_else(|| anyhow!("a record outside of a block"))?;
                if abbreviation_id == UNABBREV_RECORD {
                    read_unabbreviated(&mut reader, &mut record)?;
                } else {
                    let index =
                        usize::try_from(abbreviation_id - FIRST_ABBREVIATION_ID).map_err(|_| {
                            anyhow!("abbreviation id {abbreviation_id} is out of range")
                        })?;
                    let abbreviation = if index < block.inherited {
                        block_info.get(&block.id).and_then(|list| list.get(index))
                    } else {
                        block.local.get(index - block.inherited)
                    }
                    .ok_or_else(|| {
                        anyhow!(
                            "abbreviation id {abbreviation_id} is not defined in block {}",
                            block.id
                        )
                    })?;
                    read_abbreviated(&mut reader, abbreviation, &mut record)?;
                }
                if block.id != BLOCKINFO_BLOCK_ID {
                    visit(block.id, &record)?;
                } else if record.code == BLOCKINFO_SETBID {
                    let target = record
                        .fields
                        .first()
                        .ok_or_else(|| anyhow!("SETBID without a block id"))?;
                    block_info_target = Some(target.value);
                }
            }
        }
    }
}

// --------------------------------------------------------------------------- the build record

struct Parsed {
    info: PriorsInfo,
    /// For each input, where its status is stored when that is a fixed-width field.
    status_fields: Vec<Option<FixedField>>,
    /// First record code that format 1.6 does not define, if there is one.
    unknown_record: Option<u64>,
}

/// The fields of a record that must have exactly `N` of them and a blob, as 32-bit numbers (the
/// driver converts each field to `UInt32` or narrower).
fn fields_and_blob<'a, const N: usize>(
    record: &Record<'a>,
    name: &str,
) -> Result<([Field; N], &'a [u8])> {
    let fields: [Field; N] = record.fields.as_slice().try_into().map_err(|_| {
        anyhow!(
            "malformed {name} record: {} fields instead of {N}",
            record.fields.len()
        )
    })?;
    let blob = record
        .blob
        .ok_or_else(|| anyhow!("malformed {name} record: no blob"))?;
    for field in &fields {
        ensure!(
            field.value <= u64::from(u32::MAX),
            "malformed {name} record: a field does not fit in 32 bits"
        );
    }
    Ok((fields, blob))
}

fn parse(bytes: &[u8]) -> Result<Parsed> {
    let mut metadata: Option<(u16, u16, String)> = None;
    let mut build_record: Option<(u64, String)> = None;
    let mut strings: Vec<Cow<'_, str>> = Vec::new();
    let mut known_strings: HashSet<Cow<'_, str>> = HashSet::new();
    let mut inputs: Vec<PriorsInput> = Vec::new();
    let mut status_fields: Vec<Option<FixedField>> = Vec::new();
    let mut unknown_record: Option<u64> = None;

    walk(bytes, |_block, record| {
        match record.code {
            RECORD_METADATA => {
                ensure!(metadata.is_none(), "more than one metadata record");
                let ([major, minor, _string_count], blob) =
                    fields_and_blob::<3>(record, "metadata")?;
                let major = u16::try_from(major.value)
                    .map_err(|_| anyhow!("major version {} is out of range", major.value))?;
                let minor = u16::try_from(minor.value)
                    .map_err(|_| anyhow!("minor version {} is out of range", minor.value))?;
                metadata = Some((major, minor, String::from_utf8_lossy(blob).into_owned()));
            }
            RECORD_BUILD_RECORD => {
                ensure!(build_record.is_none(), "more than one buildRecord record");
                let (fields, blob) = fields_and_blob::<7>(record, "buildRecord")?;
                build_record = Some((fields[6].value, String::from_utf8_lossy(blob).into_owned()));
            }
            RECORD_IDENTIFIER_NODE => {
                let ([], blob) = fields_and_blob::<0>(record, "identifierNode")?;
                let string = String::from_utf8_lossy(blob);
                if strings.is_empty() {
                    ensure!(
                        string.is_empty(),
                        "the string table does not start with the empty string"
                    );
                }
                ensure!(
                    known_strings.insert(string.clone()),
                    "the string table repeats an entry"
                );
                strings.push(string);
            }
            RECORD_INPUT_INFO => {
                let ([lower, upper, nanos, status, path_id], _hash) =
                    fields_and_blob::<5>(record, "inputInfo")?;
                ensure!(
                    status.value <= u64::from(STATUS_NEWLY_ADDED),
                    "malformed inputInfo record: status {} is not defined",
                    status.value
                );
                // The driver resolves the id against the strings it has read so far.
                let path = usize::try_from(path_id.value)
                    .ok()
                    .and_then(|index| strings.get(index))
                    .filter(|path| !path.is_empty())
                    .ok_or_else(|| {
                        anyhow!(
                            "malformed inputInfo record: path id {} names no string",
                            path_id.value
                        )
                    })?;
                inputs.push(PriorsInput {
                    path: path.to_string(),
                    mod_time_secs: lower.value | (upper.value << 32),
                    mod_time_nanos: nanos.value as u32,
                    status: status.value as u8,
                });
                status_fields.push(status.fixed);
            }
            code if code == 0 || code > LAST_KNOWN_RECORD => {
                unknown_record.get_or_insert(code);
            }
            _ => {}
        }
        Ok(())
    })?;

    let (major, minor, compiler) = metadata.ok_or_else(|| anyhow!("no metadata record"))?;
    let (expected_inputs, args_hash) =
        build_record.ok_or_else(|| anyhow!("no buildRecord record"))?;
    ensure!(
        inputs.len() as u64 == expected_inputs,
        "the build record announces {expected_inputs} inputs, the file has {}",
        inputs.len()
    );
    Ok(Parsed {
        info: PriorsInfo {
            major,
            minor,
            compiler,
            args_hash,
            inputs,
        },
        status_fields,
        unknown_record,
    })
}

/// Parse a `.priors` file. Errors on anything that is not a well-formed DDEP stream.
///
/// The metadata, build record, input and string table records are checked the way the driver
/// checks them. The dependency graph records are decoded as bitstream records and otherwise not
/// looked at.
pub fn read_priors(bytes: &[u8]) -> Result<PriorsInfo> {
    Ok(parse(bytes)?.info)
}

/// Set status 1 to 0 for every input for which `is_current` returns true. Only the three status
/// bits of those records change; the length and every other bit stay as they are. Returns how
/// many inputs were changed. Errors (and changes nothing) when the file does not parse or its
/// version is not one in `SUPPORTED_VERSIONS`.
pub fn mark_up_to_date(
    bytes: &mut [u8],
    is_current: impl Fn(&PriorsInput) -> bool,
) -> Result<usize> {
    let parsed = parse(bytes)
        .map_err(|err| anyhow!("{}", format_parse_failure_notice(&format!("{err:#}"))))?;
    let version = (parsed.info.major, parsed.info.minor);
    ensure!(
        SUPPORTED_VERSIONS.contains(&version),
        "{}",
        format_unverified_version_notice(version.0, version.1)
    );
    if let Some(code) = parsed.unknown_record {
        bail!(
            "{}",
            format_parse_failure_notice(&format!(
                "record code {code} is not part of format version {}.{}",
                version.0, version.1
            ))
        );
    }

    // Collect every position first, then write.
    let total_bits = (bytes.len() as u64).saturating_mul(8);
    let mut positions: Vec<u64> = Vec::new();
    for (input, status_field) in parsed.info.inputs.iter().zip(&parsed.status_fields) {
        if input.status != STATUS_NEEDS_NON_CASCADING_BUILD || !is_current(input) {
            continue;
        }
        let field = status_field
            .filter(|field| field.width == STATUS_FIELD_BITS)
            .ok_or_else(|| {
                anyhow!(
                    "{}",
                    format_parse_failure_notice(&format!(
                        "the status of {} is not stored in a {STATUS_FIELD_BITS}-bit field",
                        input.path
                    ))
                )
            })?;
        ensure!(
            field
                .bit
                .checked_add(u64::from(STATUS_FIELD_BITS))
                .is_some_and(|end| end <= total_bits),
            "{}",
            format_parse_failure_notice(&format!(
                "the status of {} lies outside the file",
                input.path
            ))
        );
        positions.push(field.bit);
    }
    for &position in &positions {
        for bit in position..position + u64::from(STATUS_FIELD_BITS) {
            if let Some(byte) = usize::try_from(bit >> 3)
                .ok()
                .and_then(|index| bytes.get_mut(index))
            {
                *byte &= !(1u8 << (bit & 7));
            }
        }
    }
    debug_assert_eq!(STATUS_UP_TO_DATE, 0);
    Ok(positions.len())
}

// ------------------------------------------------------------------------------ the tree walk

/// True when the file at the recorded path has exactly the recorded modification time.
///
/// The driver records the time of what the path resolves to (it follows a symbolic link), so this
/// does the same. A relative path is never current: the driver's working directory is not known
/// here.
fn source_is_unchanged(input: &PriorsInput) -> bool {
    let path = Path::new(&input.path);
    if !path.is_absolute() {
        return false;
    }
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    let Ok(modified) = metadata.modified() else {
        return false;
    };
    let Ok(since_epoch) = modified.duration_since(UNIX_EPOCH) else {
        return false;
    };
    since_epoch.as_secs() == input.mod_time_secs
        && since_epoch.subsec_nanos() == input.mod_time_nanos
}

/// All regular `*.priors` files under `root`, sorted. Directories and files behind symbolic
/// links are not visited. A subdirectory that cannot be listed goes to `skipped`.
fn collect_priors_files(root: &Path, skipped: &mut Vec<(PathBuf, String)>) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let entries = fs::read_dir(root).with_context(|| format!("cannot list {}", root.display()))?;
    let mut pending = vec![(root.to_path_buf(), entries)];
    while let Some((directory, entries)) = pending.pop() {
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    skipped.push((
                        directory.clone(),
                        format!("a directory entry could not be read: {error}"),
                    ));
                    continue;
                }
            };
            let path = entry.path();
            // `DirEntry::file_type` describes the entry itself, not what a link points to.
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(error) => {
                    skipped.push((path, format!("the file type could not be read: {error}")));
                    continue;
                }
            };
            if file_type.is_dir() {
                match fs::read_dir(&path) {
                    Ok(entries) => pending.push((path, entries)),
                    Err(error) => {
                        skipped.push((path, format!("the directory could not be listed: {error}")))
                    }
                }
            } else if file_type.is_file()
                && path
                    .extension()
                    .is_some_and(|extension| extension == "priors")
            {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

enum FileOutcome {
    /// Modified before `written_since`.
    Older,
    /// Seen, nothing to mark.
    Unchanged,
    /// Seen, this many inputs marked and written.
    Changed(usize),
    /// Seen or not, left untouched for this reason.
    Skipped { seen: bool, reason: String },
}

fn skipped(seen: bool, reason: String) -> Result<FileOutcome> {
    Ok(FileOutcome::Skipped { seen, reason })
}

/// Handle one `.priors` file. `Err` only when writing had begun and did not finish.
fn mark_file(path: &Path, written_since: SystemTime) -> Result<FileOutcome> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => return skipped(false, format!("the file could not be examined: {error}")),
    };
    if !metadata.is_file() {
        return skipped(false, "not a regular file".to_string());
    }
    let modified = match metadata.modified() {
        Ok(modified) => modified,
        Err(error) => {
            return skipped(
                false,
                format!("the modification time could not be read: {error}"),
            )
        }
    };
    if modified < written_since {
        return Ok(FileOutcome::Older);
    }
    if metadata.len() > MAX_PRIORS_FILE_BYTES {
        return skipped(
            true,
            format!(
                "{} bytes is larger than the {MAX_PRIORS_FILE_BYTES} bytes this reader takes",
                metadata.len()
            ),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // An in-place write would also change the file under its other names.
        if metadata.nlink() > 1 {
            return skipped(
                true,
                format!("the file has {} hard links", metadata.nlink()),
            );
        }
    }
    let original = match fs::read(path) {
        Ok(original) => original,
        Err(error) => return skipped(true, format!("the file could not be read: {error}")),
    };
    let mut patched = original.clone();
    let marked = match mark_up_to_date(&mut patched, source_is_unchanged) {
        Ok(marked) => marked,
        Err(error) => return skipped(true, format!("{error:#}")),
    };
    if marked == 0 {
        return Ok(FileOutcome::Unchanged);
    }

    let mut options = fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) => {
            return skipped(
                true,
                format!("the file could not be opened for writing: {error}"),
            )
        }
    };
    // The file may have been rewritten since it was read. Compare what the open file holds now
    // with what was parsed before touching it.
    let mut current = Vec::new();
    let unchanged_since_read = match (file.metadata(), file.read_to_end(&mut current)) {
        (Ok(now), Ok(_)) => now.modified().ok() == Some(modified) && current == original,
        _ => false,
    };
    if !unchanged_since_read {
        return skipped(true, "the file changed while it was being read".to_string());
    }

    // Write only the bytes that differ.
    let mut offset = 0usize;
    while offset < patched.len() {
        if patched.get(offset) == original.get(offset) {
            offset += 1;
            continue;
        }
        let mut end = offset;
        while end < patched.len() && patched.get(end) != original.get(end) {
            end += 1;
        }
        let run = patched.get(offset..end).unwrap_or_default();
        file.seek(SeekFrom::Start(offset as u64))
            .and_then(|_| file.write_all(run))
            .with_context(|| {
                format!(
                    "writing {} bytes at offset {offset} of {} failed",
                    run.len(),
                    path.display()
                )
            })?;
        offset = end;
    }
    file.flush()
        .with_context(|| format!("writing {} failed", path.display()))?;
    file.set_modified(modified).with_context(|| {
        format!(
            "{} was changed but its modification time could not be restored",
            path.display()
        )
    })?;
    Ok(FileOutcome::Changed(marked))
}

/// Walk `intermediates` (a DerivedData `Build/Intermediates.noindex`), and in every `*.priors`
/// file modified at or after `written_since` mark as up to date each input that has status 1 and
/// whose recorded modification time equals the current modification time of the file at its
/// recorded path (seconds and nanoseconds). A file that cannot be handled is listed in `skipped`
/// and left untouched; it is not an error of the whole walk. Symlinks are not followed.
///
/// Changed bytes are written in place and the file's modification time is then set back to what
/// it was, because the build system tracks the file by inode, size and modification time. A
/// file with nothing to mark is not opened for writing. The walk returns `Err` when
/// `intermediates` cannot be listed, or when a write to a file began and did not finish (the
/// status bits or the modification time); the error names the file.
pub fn mark_replayed_inputs(intermediates: &Path, written_since: SystemTime) -> Result<MarkReport> {
    let mut report = MarkReport::default();
    let files = collect_priors_files(intermediates, &mut report.skipped)?;
    for path in files {
        match mark_file(&path, written_since)? {
            FileOutcome::Older => {}
            FileOutcome::Unchanged => report.files_seen += 1,
            FileOutcome::Changed(marked) => {
                report.files_seen += 1;
                report.files_changed += 1;
                report.inputs_marked += marked;
            }
            FileOutcome::Skipped { seen, reason } => {
                report.files_seen += usize::from(seen);
                report.skipped.push((path, reason));
            }
        }
    }
    Ok(report)
}

// -------------------------------------------------------------------------------------- tests

#[cfg(test)]
pub(crate) fn build_test_priors(major: u16, minor: u16, inputs: Vec<PriorsInput>) -> Vec<u8> {
    tests::build_for_version(major, minor, inputs)
}

#[cfg(test)]
#[path = "swift_priors_tests.rs"]
mod tests;
