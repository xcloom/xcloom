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
mod tests {
    use super::*;
    use std::time::Duration;

    // ------------------------------------------------------------------ a small bitstream writer

    #[derive(Default)]
    struct BitWriter {
        bytes: Vec<u8>,
        bits: u64,
        /// Write block lengths the way LLVM does instead of the way the Swift driver does.
        exact_block_lengths: bool,
    }

    impl BitWriter {
        fn fixed(&mut self, value: u64, width: u32) {
            for i in 0..width {
                if self.bits.is_multiple_of(8) {
                    self.bytes.push(0);
                }
                if (value >> i) & 1 == 1 {
                    *self.bytes.last_mut().unwrap() |= 1 << (self.bits % 8);
                }
                self.bits += 1;
            }
        }

        fn vbr(&mut self, mut value: u64, width: u32) {
            let data_bits = width - 1;
            loop {
                let chunk = value & ((1 << data_bits) - 1);
                value >>= data_bits;
                if value == 0 {
                    self.fixed(chunk, width);
                    return;
                }
                self.fixed(chunk | (1 << data_bits), width);
            }
        }

        fn align32(&mut self) {
            while !self.bits.is_multiple_of(32) {
                self.fixed(0, 1);
            }
        }

        /// Returns the byte offset of the block's length word.
        fn enter_block(&mut self, outer_width: u32, id: u64, width: u32) -> usize {
            self.fixed(ENTER_SUBBLOCK, outer_width);
            self.vbr(id, 8);
            self.vbr(u64::from(width), 4);
            self.align32();
            let length_at = self.bytes.len();
            self.fixed(0, 32);
            length_at
        }

        /// The driver's writer takes the word in which the END_BLOCK code starts as the block's
        /// last one, which is one word short when the code crosses into the next word.
        fn end_block(&mut self, width: u32, length_at: usize) {
            let end_of_code_start_word = (self.bits / 32 + 1) * 4;
            self.fixed(END_BLOCK, width);
            self.align32();
            let end = if self.exact_block_lengths {
                self.bytes.len() as u64
            } else {
                end_of_code_start_word
            };
            let words = ((end as usize - length_at - 4) / 4) as u32;
            self.bytes[length_at..length_at + 4].copy_from_slice(&words.to_le_bytes());
        }

        fn define_abbreviation(&mut self, width: u32, operands: &[Operand]) {
            self.fixed(DEFINE_ABBREV, width);
            self.vbr(operands.len() as u64, 5);
            for operand in operands {
                match *operand {
                    Operand::Literal(value) => {
                        self.fixed(1, 1);
                        self.vbr(value, 8);
                    }
                    Operand::Fixed(bits) => {
                        self.fixed(0, 1);
                        self.fixed(1, 3);
                        self.vbr(u64::from(bits), 5);
                    }
                    Operand::Vbr(bits) => {
                        self.fixed(0, 1);
                        self.fixed(2, 3);
                        self.vbr(u64::from(bits), 5);
                    }
                    Operand::Array => {
                        self.fixed(0, 1);
                        self.fixed(3, 3);
                    }
                    Operand::Char6 => {
                        self.fixed(0, 1);
                        self.fixed(4, 3);
                    }
                    Operand::Blob => {
                        self.fixed(0, 1);
                        self.fixed(5, 3);
                    }
                }
            }
        }

        fn unabbreviated(&mut self, width: u32, code: u64, operands: &[u64]) {
            self.fixed(UNABBREV_RECORD, width);
            self.vbr(code, 6);
            self.vbr(operands.len() as u64, 6);
            for &operand in operands {
                self.vbr(operand, 6);
            }
        }

        fn scalar(&mut self, operand: Operand, value: u64) {
            match operand {
                Operand::Literal(_) => {}
                Operand::Fixed(bits) => self.fixed(value, bits),
                Operand::Vbr(bits) => self.vbr(value, bits),
                Operand::Char6 => self.fixed(value, 6),
                Operand::Array | Operand::Blob => unreachable!(),
            }
        }

        /// Write a record with abbreviation `id`. `values` has one entry per scalar operand, the
        /// record code included. Returns the bit position each scalar was written at.
        fn abbreviated(
            &mut self,
            width: u32,
            id: u64,
            operands: &[Operand],
            values: &[u64],
            payload: &[u8],
        ) -> Vec<u64> {
            self.fixed(id, width);
            let mut positions = Vec::new();
            let mut values = values.iter().copied();
            let mut index = 0;
            while index < operands.len() {
                match operands[index] {
                    Operand::Array => {
                        self.vbr(payload.len() as u64, 6);
                        for &element in payload {
                            self.scalar(operands[index + 1], u64::from(element));
                        }
                        index += 2;
                    }
                    Operand::Blob => {
                        self.vbr(payload.len() as u64, 6);
                        self.align32();
                        for &byte in payload {
                            self.fixed(u64::from(byte), 8);
                        }
                        self.align32();
                        index += 1;
                    }
                    operand => {
                        positions.push(self.bits);
                        self.scalar(operand, values.next().unwrap());
                        index += 1;
                    }
                }
            }
            positions
        }
    }

    // ------------------------------------------------------- a DDEP stream the way the driver writes

    const RECORD_BLOCK_ID: u64 = 8;
    const RECORD_BLOCK_WIDTH: u32 = 8;

    fn key_operands() -> Vec<Operand> {
        vec![
            Operand::Fixed(3),
            Operand::Fixed(1),
            Operand::Vbr(13),
            Operand::Vbr(13),
        ]
    }

    /// The driver's nine abbreviations in the order it registers them: (record code, operands).
    fn driver_abbreviations() -> Vec<(u64, Vec<Operand>)> {
        let with_code = |code: u64, rest: Vec<Operand>| {
            let mut operands = vec![Operand::Literal(code)];
            operands.extend(rest);
            (code, operands)
        };
        let fixed32 = |count: usize| vec![Operand::Fixed(32); count];
        vec![
            with_code(
                1,
                vec![
                    Operand::Fixed(16),
                    Operand::Fixed(16),
                    Operand::Fixed(32),
                    Operand::Blob,
                ],
            ),
            with_code(7, [fixed32(7), vec![Operand::Blob]].concat()),
            with_code(
                8,
                [
                    fixed32(3),
                    vec![Operand::Fixed(3), Operand::Vbr(13), Operand::Blob],
                ]
                .concat(),
            ),
            with_code(
                2,
                [key_operands(), vec![Operand::Vbr(13), Operand::Vbr(13)]].concat(),
            ),
            with_code(3, key_operands()),
            with_code(4, vec![Operand::Vbr(13)]),
            with_code(5, vec![Operand::Vbr(13), Operand::Vbr(13), Operand::Blob]),
            with_code(6, vec![Operand::Blob]),
            with_code(9, vec![Operand::Vbr(13), Operand::Vbr(13)]),
        ]
    }

    #[derive(Clone)]
    struct Spec {
        major: u16,
        minor: u16,
        compiler: String,
        args_hash: String,
        inputs: Vec<PriorsInput>,
        /// Identifiers written between the empty string and the first path.
        filler_identifiers: usize,
        /// Define the abbreviations in BLOCKINFO instead of in the record block.
        abbreviations_in_block_info: bool,
        /// Write a record with this code (no fields) at the end of the record block.
        extra_record: Option<u64>,
        /// Write this many 21-bit `useIDNode` records last, to move the end of the block.
        trailing_use_records: usize,
        exact_block_lengths: bool,
    }

    impl Spec {
        fn new(inputs: Vec<PriorsInput>) -> Self {
            Spec {
                major: 1,
                minor: 6,
                compiler: "Test Swift version 0.0 (test-0.0.0)".to_string(),
                args_hash: "0123456789abcdef".to_string(),
                inputs,
                filler_identifiers: 2,
                abbreviations_in_block_info: false,
                extra_record: None,
                trailing_use_records: 0,
                exact_block_lengths: false,
            }
        }
    }

    struct Built {
        bytes: Vec<u8>,
        /// Bit position of the status field of each input, as the writer placed it.
        status_bits: Vec<u64>,
        /// Byte offset of the record block's length word.
        record_block_length_at: usize,
    }

    impl Built {
        fn record_block_length(&self) -> u32 {
            let at = self.record_block_length_at;
            u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap())
        }

        /// True when the record block's header gives a length shorter than the block.
        fn record_block_length_is_short(&self) -> bool {
            self.record_block_length_at + 4 + 4 * self.record_block_length() as usize
                != self.bytes.len()
        }
    }

    fn input(path: &str, secs: u64, nanos: u32, status: u8) -> PriorsInput {
        PriorsInput {
            path: path.to_string(),
            mod_time_secs: secs,
            mod_time_nanos: nanos,
            status,
        }
    }

    pub(super) fn build_for_version(major: u16, minor: u16, inputs: Vec<PriorsInput>) -> Vec<u8> {
        let mut spec = Spec::new(inputs);
        spec.major = major;
        spec.minor = minor;
        build(&spec).bytes
    }

    fn build(spec: &Spec) -> Built {
        let abbreviations = driver_abbreviations();
        let abbreviation = |code: u64| -> (u64, &[Operand]) {
            let index = abbreviations.iter().position(|(c, _)| *c == code).unwrap();
            (
                FIRST_ABBREVIATION_ID + index as u64,
                abbreviations[index].1.as_slice(),
            )
        };
        let chars = |text: &str| text.bytes().map(u64::from).collect::<Vec<u64>>();

        let mut w = BitWriter {
            exact_block_lengths: spec.exact_block_lengths,
            ..BitWriter::default()
        };
        for &byte in MAGIC {
            w.fixed(u64::from(byte), 8);
        }

        let block_info = w.enter_block(TOP_LEVEL_ABBREV_WIDTH, BLOCKINFO_BLOCK_ID, 2);
        w.unabbreviated(2, BLOCKINFO_SETBID, &[RECORD_BLOCK_ID]);
        w.unabbreviated(2, 2, &chars("RECORD_BLOCK"));
        for (code, name) in [
            (1, "METADATA"),
            (2, "MODULE_DEP_GRAPH_NODE"),
            (6, "IDENTIFIER_NODE"),
            (8, "INPUT_INFO"),
        ] {
            w.unabbreviated(2, 3, &[vec![code], chars(name)].concat());
        }
        if spec.abbreviations_in_block_info {
            for (_, operands) in &abbreviations {
                w.define_abbreviation(2, operands);
            }
        }
        w.end_block(2, block_info);

        let width = RECORD_BLOCK_WIDTH;
        let block = w.enter_block(TOP_LEVEL_ABBREV_WIDTH, RECORD_BLOCK_ID, width);
        if !spec.abbreviations_in_block_info {
            for (_, operands) in &abbreviations {
                w.define_abbreviation(width, operands);
            }
        }

        // The string table: "", fillers, then for every input its path followed by a fingerprint.
        let mut strings = vec![String::new()];
        strings.extend((0..spec.filler_identifiers).map(|i| format!("filler-{i}")));
        let mut path_ids = Vec::new();
        for (index, input) in spec.inputs.iter().enumerate() {
            path_ids.push(strings.len() as u64);
            strings.push(input.path.clone());
            strings.push(format!("fingerprint-{index}"));
        }

        let (id, operands) = abbreviation(1);
        let values = [
            1,
            u64::from(spec.major),
            u64::from(spec.minor),
            strings.len() as u64,
        ];
        w.abbreviated(width, id, operands, &values, spec.compiler.as_bytes());

        let (id, operands) = abbreviation(6);
        for string in &strings {
            w.abbreviated(width, id, operands, &[6], string.as_bytes());
        }

        let (id, operands) = abbreviation(7);
        let values = [
            7,
            0x6afe_0001,
            0,
            111_000,
            0x6afe_0003,
            0,
            222_000,
            spec.inputs.len() as u64,
        ];
        w.abbreviated(width, id, operands, &values, spec.args_hash.as_bytes());

        let (id, operands) = abbreviation(8);
        let mut status_bits = Vec::new();
        for (input, &path_id) in spec.inputs.iter().zip(&path_ids) {
            let values = [
                8,
                input.mod_time_secs & 0xffff_ffff,
                input.mod_time_secs >> 32,
                u64::from(input.mod_time_nanos),
                u64::from(input.status),
                path_id,
            ];
            let positions = w.abbreviated(width, id, operands, &values, b"");
            status_bits.push(positions[4]);
        }

        // A little of the dependency graph, so that records follow the inputs.
        for &path_id in &path_ids {
            let (id, operands) = abbreviation(2);
            w.abbreviated(
                width,
                id,
                operands,
                &[2, 1, 0, 0, 1, path_id, path_id + 1],
                b"",
            );
            let (id, operands) = abbreviation(3);
            w.abbreviated(width, id, operands, &[3, 1, 1, 0, 1], b"");
            let (id, operands) = abbreviation(4);
            w.abbreviated(width, id, operands, &[4, 0], b"");
        }
        let (id, operands) = abbreviation(5);
        w.abbreviated(width, id, operands, &[5, 1, 0], b"external-hash");
        let (id, operands) = abbreviation(9);
        w.abbreviated(width, id, operands, &[9, 1, 2], b"");
        if let Some(code) = spec.extra_record {
            w.unabbreviated(width, code, &[]);
        }
        let (id, operands) = abbreviation(4);
        for _ in 0..spec.trailing_use_records {
            w.abbreviated(width, id, operands, &[4, 0], b"");
        }
        w.end_block(width, block);

        assert_eq!(w.bytes.len() % 4, 0);
        Built {
            bytes: w.bytes,
            status_bits,
            record_block_length_at: block,
        }
    }

    fn sample_inputs() -> Vec<PriorsInput> {
        vec![
            input("/src/App/Alpha.swift", 1_795_082_364, 342_415_398, 1),
            input("/src/App/Beta.swift", 1_795_082_365, 0, 0),
            input("/src/App/Gamma.swift", (7 << 32) | 5, 999_999_999, 2),
            input("/src/App/Delta.swift", 1_795_082_367, 1, 3),
            input(
                "/src/App/Epsilon with space.swift",
                1_795_082_368,
                123_456_789,
                1,
            ),
            input("/src/App/Zeta.swift", 1_795_082_369, 5, 1),
        ]
    }

    fn statuses(bytes: &[u8]) -> Vec<u8> {
        read_priors(bytes)
            .unwrap()
            .inputs
            .iter()
            .map(|input| input.status)
            .collect()
    }

    /// `bytes` with the lowest status bit cleared at each of `bits`.
    fn with_bits_cleared(bytes: &[u8], bits: &[u64]) -> Vec<u8> {
        let mut expected = bytes.to_vec();
        for &bit in bits {
            expected[(bit / 8) as usize] &= !(1 << (bit % 8));
        }
        expected
    }

    // ----------------------------------------------------------------------------- reader tests

    #[test]
    fn read_priors_returns_what_the_writer_put_in() {
        let spec = Spec::new(sample_inputs());
        let info = read_priors(&build(&spec).bytes).unwrap();
        assert_eq!(
            info,
            PriorsInfo {
                major: 1,
                minor: 6,
                compiler: spec.compiler.clone(),
                args_hash: spec.args_hash.clone(),
                inputs: spec.inputs.clone(),
            }
        );
    }

    #[test]
    fn read_priors_resolves_path_ids_that_need_more_than_one_vbr_chunk() {
        // A 13-bit VBR chunk holds 12 bits of the number, so ids from 4096 on take two chunks.
        let mut spec = Spec::new(sample_inputs());
        spec.filler_identifiers = 5000;
        let info = read_priors(&build(&spec).bytes).unwrap();
        assert_eq!(info.inputs, spec.inputs);
    }

    #[test]
    fn read_priors_uses_abbreviations_defined_in_block_info() {
        let mut spec = Spec::new(sample_inputs());
        spec.abbreviations_in_block_info = true;
        let built = build(&spec);
        assert_eq!(read_priors(&built.bytes).unwrap().inputs, spec.inputs);

        let mut bytes = built.bytes.clone();
        let marked = mark_up_to_date(&mut bytes, |_| true).unwrap();
        assert_eq!(marked, 3);
        assert_eq!(statuses(&bytes), [0, 0, 2, 3, 0, 0]);
    }

    #[test]
    fn walk_decodes_every_operand_encoding_and_nested_blocks() {
        let mut w = BitWriter::default();
        for &byte in MAGIC {
            w.fixed(u64::from(byte), 8);
        }
        let array_of_char6 = [
            Operand::Literal(40),
            Operand::Vbr(6),
            Operand::Array,
            Operand::Char6,
        ];
        let array_of_fixed = [
            Operand::Fixed(7),
            Operand::Fixed(0),
            Operand::Array,
            Operand::Fixed(5),
        ];
        let blob = [
            Operand::Vbr(4),
            Operand::Char6,
            Operand::Fixed(32),
            Operand::Blob,
        ];

        let block_info = w.enter_block(2, BLOCKINFO_BLOCK_ID, 3);
        w.unabbreviated(3, BLOCKINFO_SETBID, &[11]);
        w.define_abbreviation(3, &array_of_char6);
        w.end_block(3, block_info);

        let outer = w.enter_block(2, 11, 4);
        w.define_abbreviation(4, &blob);
        // Abbreviation 4 comes from BLOCKINFO, abbreviation 5 is the block's own.
        w.abbreviated(4, 4, &array_of_char6, &[40, 77], &[0, 25, 26, 63]);
        let inner = w.enter_block(4, 12, 5);
        w.define_abbreviation(5, &array_of_fixed);
        w.abbreviated(5, 4, &array_of_fixed, &[99, 0], &[31, 0, 17]);
        w.unabbreviated(5, 1000, &[1, 2, 300_000]);
        w.end_block(5, inner);
        w.abbreviated(4, 5, &blob, &[9, 33, 0xdead_beef], b"blob bytes");
        w.end_block(4, outer);

        let mut seen = Vec::new();
        walk(&w.bytes, |block, record| {
            let values: Vec<u64> = record.fields.iter().map(|field| field.value).collect();
            seen.push((
                block,
                record.code,
                values,
                record.array.clone(),
                record.blob.map(<[u8]>::to_vec),
            ));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            seen,
            vec![
                (11, 40, vec![77], Some(vec![0, 25, 26, 63]), None),
                (12, 99, vec![0], Some(vec![31, 0, 17]), None),
                (12, 1000, vec![1, 2, 300_000], None, None),
                (
                    11,
                    9,
                    vec![33, 0xdead_beef],
                    None,
                    Some(b"blob bytes".to_vec())
                ),
            ]
        );
    }

    #[test]
    fn read_priors_accepts_the_block_length_of_the_driver_and_of_llvm_at_every_alignment() {
        // Each trailing record is 21 bits, so 32 consecutive counts put the END_BLOCK code at
        // every offset within a word.
        let (mut short, mut exact) = (0, 0);
        for trailing_use_records in 0..32 {
            for exact_block_lengths in [false, true] {
                let mut spec = Spec::new(sample_inputs());
                spec.trailing_use_records = trailing_use_records;
                spec.exact_block_lengths = exact_block_lengths;
                let built = build(&spec);
                assert!(!(exact_block_lengths && built.record_block_length_is_short()));
                if built.record_block_length_is_short() {
                    short += 1;
                } else {
                    exact += 1;
                }
                assert_eq!(read_priors(&built.bytes).unwrap().inputs, spec.inputs);
                let mut bytes = built.bytes.clone();
                assert_eq!(mark_up_to_date(&mut bytes, |_| true).unwrap(), 3);
                let ones: Vec<u64> = [0, 4, 5].map(|index| built.status_bits[index]).to_vec();
                assert_eq!(bytes, with_bits_cleared(&built.bytes, &ones));
            }
        }
        // The 8-bit code crosses a word boundary when it starts at bit 25 to 31 of a word.
        assert_eq!((short, exact), (7, 57));
    }

    #[test]
    fn read_priors_refuses_any_other_block_length() {
        for trailing_use_records in 0..32 {
            let mut spec = Spec::new(sample_inputs());
            spec.trailing_use_records = trailing_use_records;
            let built = build(&spec);
            let written = built.record_block_length();
            let actual = ((built.bytes.len() - built.record_block_length_at - 4) / 4) as u32;
            for length in [
                0,
                written - 1,
                written + 1,
                actual - 2,
                actual + 1,
                u32::MAX,
            ] {
                if length == written || length == actual {
                    continue;
                }
                let mut bytes = built.bytes.clone();
                let at = built.record_block_length_at;
                bytes[at..at + 4].copy_from_slice(&length.to_le_bytes());
                assert!(
                    read_priors(&bytes).is_err(),
                    "length {length} instead of {written} was accepted"
                );
                let before = bytes.clone();
                assert!(mark_up_to_date(&mut bytes, |_| true).is_err());
                assert_eq!(bytes, before);
            }
        }
    }

    #[test]
    fn read_priors_refuses_streams_the_driver_would_refuse() {
        let good = Spec::new(sample_inputs());
        let message = |bytes: &[u8]| format!("{:#}", read_priors(bytes).unwrap_err());

        let mut wrong_magic = build(&good).bytes;
        wrong_magic[0] = b'X';
        assert!(message(&wrong_magic).contains("magic"));

        // A status above 3 is not defined. The field is three bits wide, so set its top bit.
        let built = build(&good);
        let mut bad_status = built.bytes.clone();
        let top_bit = built.status_bits[0] + 2;
        bad_status[(top_bit / 8) as usize] |= 1 << (top_bit % 8);
        assert!(message(&bad_status).contains("status 5"));

        // Trailing bytes after the last block.
        let mut trailing = build(&good).bytes;
        trailing.extend_from_slice(&[0; 4]);
        assert!(read_priors(&trailing).is_err());

        assert!(message(b"DDEP").contains("no metadata record"));
        assert!(read_priors(b"").is_err());
    }

    // ---------------------------------------------------------------------------- patcher tests

    #[test]
    fn mark_up_to_date_clears_only_the_status_bits_of_the_chosen_inputs() {
        let spec = Spec::new(sample_inputs());
        let built = build(&spec);

        // Inputs 0, 4 and 5 have status 1; choose 0 and 5.
        let chosen = |input: &PriorsInput| {
            input.path.ends_with("Alpha.swift") || input.path.ends_with("Zeta.swift")
        };
        let mut bytes = built.bytes.clone();
        assert_eq!(mark_up_to_date(&mut bytes, chosen).unwrap(), 2);

        let expected =
            with_bits_cleared(&built.bytes, &[built.status_bits[0], built.status_bits[5]]);
        assert_eq!(bytes, expected);
        assert_ne!(bytes, built.bytes);
        assert_eq!(statuses(&bytes), [0, 0, 2, 3, 1, 0]);

        // Everything but the statuses reads back as before.
        let mut expected_inputs = spec.inputs.clone();
        expected_inputs[0].status = 0;
        expected_inputs[5].status = 0;
        assert_eq!(read_priors(&bytes).unwrap().inputs, expected_inputs);

        // A second pass finds nothing left for the same choice.
        let before = bytes.clone();
        assert_eq!(mark_up_to_date(&mut bytes, chosen).unwrap(), 0);
        assert_eq!(bytes, before);
    }

    #[test]
    fn mark_up_to_date_never_touches_statuses_2_and_3() {
        let inputs = vec![
            input("/src/Cascading.swift", 10, 1, 2),
            input("/src/Added.swift", 11, 2, 3),
            input("/src/Clean.swift", 12, 3, 0),
        ];
        let built = build(&Spec::new(inputs));
        let mut bytes = built.bytes.clone();
        assert_eq!(mark_up_to_date(&mut bytes, |_| true).unwrap(), 0);
        assert_eq!(bytes, built.bytes);
    }

    #[test]
    fn mark_up_to_date_asks_only_about_inputs_with_status_1() {
        let built = build(&Spec::new(sample_inputs()));
        let asked = std::cell::RefCell::new(Vec::new());
        let mut bytes = built.bytes.clone();
        let marked = mark_up_to_date(&mut bytes, |input| {
            asked.borrow_mut().push(input.status);
            false
        })
        .unwrap();
        assert_eq!(marked, 0);
        assert_eq!(bytes, built.bytes);
        assert_eq!(*asked.borrow(), [1, 1, 1]);
    }

    #[test]
    fn mark_up_to_date_refuses_an_unsupported_version_and_leaves_the_bytes_alone() {
        for (major, minor) in [(1, 5), (1, 7), (2, 0), (2, 6)] {
            let mut spec = Spec::new(sample_inputs());
            spec.major = major;
            spec.minor = minor;
            let built = build(&spec);
            // The reader still reports what the file says.
            let info = read_priors(&built.bytes).unwrap();
            assert_eq!((info.major, info.minor), (major, minor));

            let mut bytes = built.bytes.clone();
            let error = mark_up_to_date(&mut bytes, |_| true).unwrap_err();
            assert_eq!(
                format!("{error:#}"),
                format_unverified_version_notice(major, minor),
                "{error:#}"
            );
            assert_eq!(bytes, built.bytes);
        }
    }

    #[test]
    fn mark_up_to_date_refuses_a_record_code_the_format_does_not_define() {
        let mut spec = Spec::new(sample_inputs());
        spec.extra_record = Some(10);
        let built = build(&spec);
        assert_eq!(read_priors(&built.bytes).unwrap().inputs, spec.inputs);
        let mut bytes = built.bytes.clone();
        let error = mark_up_to_date(&mut bytes, |_| true).unwrap_err();
        assert!(format!("{error:#}").contains("record code 10"), "{error:#}");
        assert_eq!(bytes, built.bytes);
    }

    // -------------------------------------------------------------------------- hostile input

    /// Run the patcher (and with it the reader) on `bytes`. A failed mark must leave the buffer as
    /// it was, and a successful one must have cleared exactly one bit per marked input.
    fn exercise(bytes: &[u8]) {
        let mut copy = bytes.to_vec();
        match mark_up_to_date(&mut copy, |_| true) {
            Err(_) => assert_eq!(copy, bytes),
            Ok(marked) => {
                assert!(read_priors(bytes).is_ok());
                let cleared: u32 = bytes
                    .iter()
                    .zip(&copy)
                    .map(|(before, after)| (before & !after).count_ones())
                    .sum();
                let set: u32 = bytes
                    .iter()
                    .zip(&copy)
                    .map(|(before, after)| (!before & after).count_ones())
                    .sum();
                assert_eq!((cleared as usize, set), (marked, 0));
            }
        }
    }

    #[test]
    fn every_truncation_is_an_error() {
        let built = build(&Spec::new(sample_inputs()));
        for len in 0..built.bytes.len() {
            let prefix = &built.bytes[..len];
            assert!(
                read_priors(prefix).is_err(),
                "a prefix of {len} bytes was accepted"
            );
            let mut copy = prefix.to_vec();
            assert!(mark_up_to_date(&mut copy, |_| true).is_err());
            assert_eq!(copy, prefix);
        }
    }

    #[test]
    fn bit_flips_and_noise_never_panic() {
        let mut spec = Spec::new(sample_inputs()[..3].to_vec());
        spec.filler_identifiers = 0;
        let built = build(&spec);
        let bytes = &built.bytes;
        let bits = bytes.len() * 8;

        std::thread::scope(|s| {
            // Every single-bit flip, sharded across 4 threads with in-place toggle (zero cloning).
            let shards = 4usize;
            let chunk = bits.div_ceil(shards);
            for shard in 0..shards {
                let start = shard * chunk;
                let end = (start + chunk).min(bits);
                s.spawn(move || {
                    let mut flipped = bytes.clone();
                    for bit in start..end {
                        let mask = 1u8 << (bit % 8);
                        flipped[bit / 8] ^= mask;
                        exercise(&flipped);
                        flipped[bit / 8] ^= mask;
                    }
                });
            }

            // Fixed-seed xorshift: a few flipped bits, overwritten runs, and noise after the magic.
            s.spawn(move || {
                let mut state = 0x9e37_79b9_7f4a_7c15u64;
                let mut next = move || {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state
                };
                let mut damaged = bytes.clone();
                for _ in 0..1500 {
                    damaged.copy_from_slice(bytes);
                    for _ in 0..1 + next() % 4 {
                        let bit = (next() % bits as u64) as usize;
                        damaged[bit / 8] ^= 1 << (bit % 8);
                    }
                    exercise(&damaged);
                }
                for _ in 0..500 {
                    damaged.copy_from_slice(bytes);
                    let start = (next() % damaged.len() as u64) as usize;
                    let len = (1 + next() % 12) as usize;
                    for byte in damaged.iter_mut().skip(start).take(len) {
                        *byte = next() as u8;
                    }
                    exercise(&damaged);
                }
                let mut noise = Vec::with_capacity(MAGIC.len() + 96);
                for _ in 0..500 {
                    noise.clear();
                    noise.extend_from_slice(MAGIC);
                    let len = (next() % 96) as usize;
                    noise.extend((0..len).map(|_| next() as u8));
                    exercise(&noise);
                }
            });
        });
    }

    #[test]
    fn oversized_lengths_are_errors_without_large_allocations() {
        // An unabbreviated record that announces 2^40 operands in a stream of a few bytes.
        let mut w = BitWriter::default();
        for &byte in MAGIC {
            w.fixed(u64::from(byte), 8);
        }
        let block = w.enter_block(2, RECORD_BLOCK_ID, 4);
        w.fixed(UNABBREV_RECORD, 4);
        w.vbr(1, 6);
        w.vbr(1 << 40, 6);
        w.end_block(4, block);
        assert!(read_priors(&w.bytes).is_err());

        // A blob that announces more bytes than the file has.
        let mut w = BitWriter::default();
        for &byte in MAGIC {
            w.fixed(u64::from(byte), 8);
        }
        let block = w.enter_block(2, RECORD_BLOCK_ID, 4);
        w.define_abbreviation(4, &[Operand::Literal(6), Operand::Blob]);
        w.fixed(4, 4);
        w.vbr(u64::MAX >> 1, 6);
        w.end_block(4, block);
        assert!(read_priors(&w.bytes).is_err());

        // A block whose header announces more words than the file has.
        let mut w = BitWriter::default();
        for &byte in MAGIC {
            w.fixed(u64::from(byte), 8);
        }
        let block = w.enter_block(2, RECORD_BLOCK_ID, 4);
        w.end_block(4, block);
        w.bytes[block..block + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_priors(&w.bytes).is_err());
    }

    // ------------------------------------------------------------------------------ tree walk

    fn set_mtime(path: &Path, time: SystemTime) {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(time)
            .unwrap();
    }

    fn mtime(path: &Path) -> SystemTime {
        fs::metadata(path).unwrap().modified().unwrap()
    }

    fn at(secs: u64, nanos: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(secs, nanos)
    }

    /// Times used by the tree tests: a `.priors` file from an earlier build, the start of the
    /// build under test, and a `.priors` file written by it.
    const OLD: (u64, u32) = (1_795_000_000, 111_111_111);
    const SINCE: (u64, u32) = (1_795_000_050, 0);
    const RECENT: (u64, u32) = (1_795_000_100, 123_456_789);

    struct Tree {
        _dir: tempfile::TempDir,
        sources: PathBuf,
        intermediates: PathBuf,
    }

    impl Tree {
        fn new() -> Tree {
            let dir = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(dir.path()).unwrap();
            let sources = base.join("checkout/Sources");
            let intermediates = base.join("DerivedData/Build/Intermediates.noindex");
            fs::create_dir_all(&sources).unwrap();
            fs::create_dir_all(&intermediates).unwrap();
            Tree {
                _dir: dir,
                sources,
                intermediates,
            }
        }

        /// Create a source file and return an input that records its modification time as the
        /// file system stored it.
        fn source(&self, name: &str, status: u8) -> PriorsInput {
            let path = self.sources.join(name);
            fs::write(&path, format!("// {name}\n")).unwrap();
            set_mtime(&path, at(1_794_999_000, 987_654_321));
            let stored = mtime(&path).duration_since(UNIX_EPOCH).unwrap();
            input(
                path.to_str().unwrap(),
                stored.as_secs(),
                stored.subsec_nanos(),
                status,
            )
        }

        /// Write a `.priors` file for `module` with the given modification time.
        fn priors(&self, module: &str, bytes: &[u8], modified: (u64, u32)) -> PathBuf {
            let dir = self.intermediates.join(format!(
                "App.build/Debug-iphonesimulator/{module}.build/Objects-normal/arm64"
            ));
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join(format!("{module}-primary.priors"));
            fs::write(&path, bytes).unwrap();
            set_mtime(&path, at(modified.0, modified.1));
            path
        }
    }

    #[test]
    fn mark_replayed_inputs_marks_only_status_1_inputs_whose_source_is_unchanged() {
        let tree = Tree::new();
        let unchanged = tree.source("Unchanged.swift", 1);
        let mut edited = tree.source("Edited.swift", 1);
        edited.mod_time_nanos = if edited.mod_time_nanos == 0 {
            1
        } else {
            edited.mod_time_nanos - 1
        };
        let mut edited_earlier = tree.source("EditedEarlier.swift", 1);
        edited_earlier.mod_time_secs -= 1;
        let mut missing = tree.source("Missing.swift", 1);
        fs::remove_file(&missing.path).unwrap();
        missing.path = tree
            .sources
            .join("Missing.swift")
            .to_str()
            .unwrap()
            .to_string();
        let cascading = tree.source("Cascading.swift", 2);
        let added = tree.source("Added.swift", 3);
        let clean = tree.source("Clean.swift", 0);
        // A relative path is not resolved against this process's working directory.
        let relative = input("Cargo.toml", 1_794_999_000, 0, 1);
        let directory = {
            let mut entry = tree.source("placeholder", 1);
            entry.path = tree.sources.to_str().unwrap().to_string();
            let stored = mtime(&tree.sources).duration_since(UNIX_EPOCH).unwrap();
            entry.mod_time_secs = stored.as_secs();
            entry.mod_time_nanos = stored.subsec_nanos();
            entry
        };

        let inputs = vec![
            unchanged,
            edited,
            edited_earlier,
            missing,
            cascading,
            added,
            clean,
            relative,
            directory,
        ];
        let built = build(&Spec::new(inputs));
        let path = tree.priors("CoreModel", &built.bytes, RECENT);
        let modified_before = mtime(&path);

        // `written_since` equal to the file's own modification time still counts as "at or after".
        let report = mark_replayed_inputs(&tree.intermediates, modified_before).unwrap();
        assert_eq!(
            report,
            MarkReport {
                files_seen: 1,
                files_changed: 1,
                inputs_marked: 1,
                skipped: vec![]
            }
        );

        let after = fs::read(&path).unwrap();
        assert_eq!(
            after,
            with_bits_cleared(&built.bytes, &[built.status_bits[0]])
        );
        assert_eq!(statuses(&after), [0, 1, 1, 1, 2, 3, 0, 1, 1]);
        assert_eq!(mtime(&path), modified_before);

        // Nothing is left to mark on a second walk.
        let report = mark_replayed_inputs(&tree.intermediates, modified_before).unwrap();
        assert_eq!(
            report,
            MarkReport {
                files_seen: 1,
                files_changed: 0,
                inputs_marked: 0,
                skipped: vec![]
            }
        );
        assert_eq!(fs::read(&path).unwrap(), after);
        assert_eq!(mtime(&path), modified_before);
    }

    #[test]
    fn mark_replayed_inputs_does_not_see_files_older_than_written_since() {
        let tree = Tree::new();
        let old_bytes = build(&Spec::new(vec![tree.source("Old.swift", 1)])).bytes;
        let new_built = build(&Spec::new(vec![
            tree.source("New.swift", 1),
            tree.source("Other.swift", 1),
        ]));
        let old = tree.priors("Earlier", &old_bytes, OLD);
        let new = tree.priors("Current", &new_built.bytes, RECENT);
        let (old_time, new_time) = (mtime(&old), mtime(&new));

        let report = mark_replayed_inputs(&tree.intermediates, at(SINCE.0, SINCE.1)).unwrap();
        assert_eq!(
            report,
            MarkReport {
                files_seen: 1,
                files_changed: 1,
                inputs_marked: 2,
                skipped: vec![]
            }
        );
        assert_eq!(fs::read(&old).unwrap(), old_bytes);
        assert_eq!(mtime(&old), old_time);
        assert_eq!(
            fs::read(&new).unwrap(),
            with_bits_cleared(&new_built.bytes, &new_built.status_bits)
        );
        assert_eq!(mtime(&new), new_time);
    }

    #[test]
    fn mark_replayed_inputs_lists_files_it_cannot_handle_and_handles_the_others() {
        let tree = Tree::new();
        let good = build(&Spec::new(vec![tree.source("Good.swift", 1)]));
        let mut newer_format = Spec::new(vec![tree.source("Newer.swift", 1)]);
        newer_format.minor = 7;
        let newer_bytes = build(&newer_format).bytes;
        let truncated_bytes = {
            let bytes = build(&Spec::new(vec![tree.source("Truncated.swift", 1)])).bytes;
            bytes[..bytes.len() / 2].to_vec()
        };

        let good_path = tree.priors("Good", &good.bytes, RECENT);
        let newer_path = tree.priors("Newer", &newer_bytes, RECENT);
        let truncated_path = tree.priors("Truncated", &truncated_bytes, RECENT);
        let empty_path = tree.priors("Empty", b"", RECENT);
        let times: Vec<SystemTime> = [&newer_path, &truncated_path, &empty_path]
            .map(|path| mtime(path))
            .to_vec();

        let report = mark_replayed_inputs(&tree.intermediates, at(SINCE.0, SINCE.1)).unwrap();
        assert_eq!(
            (
                report.files_seen,
                report.files_changed,
                report.inputs_marked
            ),
            (4, 1, 1)
        );
        assert_eq!(
            fs::read(&good_path).unwrap(),
            with_bits_cleared(&good.bytes, &good.status_bits)
        );

        let reason = |path: &Path| -> String {
            let matching: Vec<&(PathBuf, String)> = report
                .skipped
                .iter()
                .filter(|(skipped, _)| skipped == path)
                .collect();
            assert_eq!(matching.len(), 1, "{:?}", report.skipped);
            matching[0].1.clone()
        };
        assert_eq!(report.skipped.len(), 3, "{:?}", report.skipped);
        assert_eq!(
            reason(&newer_path),
            "priors fix skipped: format version 1.7 unverified"
        );
        assert!(
            reason(&truncated_path)
                .starts_with("priors fix skipped: failed to parse priors file ("),
            "{}",
            reason(&truncated_path)
        );
        assert!(
            reason(&empty_path).starts_with("priors fix skipped: failed to parse priors file ("),
            "{}",
            reason(&empty_path)
        );
        assert!(reason(&empty_path).contains("magic"));

        assert_eq!(fs::read(&newer_path).unwrap(), newer_bytes);
        assert_eq!(fs::read(&truncated_path).unwrap(), truncated_bytes);
        assert_eq!(fs::read(&empty_path).unwrap(), b"");
        let times_after: Vec<SystemTime> = [&newer_path, &truncated_path, &empty_path]
            .map(|path| mtime(path))
            .to_vec();
        assert_eq!(times_after, times);
    }

    #[cfg(unix)]
    #[test]
    fn mark_replayed_inputs_does_not_open_a_file_with_nothing_to_mark_for_writing() {
        use std::os::unix::fs::PermissionsExt;
        let tree = Tree::new();
        let mut edited = tree.source("Edited.swift", 1);
        edited.mod_time_secs += 1;
        let bytes = build(&Spec::new(vec![tree.source("Clean.swift", 0), edited])).bytes;
        let path = tree.priors("Clean", &bytes, RECENT);
        // Without write permission an attempt to open the file for writing would be reported.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        let modified = mtime(&path);

        let report = mark_replayed_inputs(&tree.intermediates, at(SINCE.0, SINCE.1)).unwrap();
        assert_eq!(
            report,
            MarkReport {
                files_seen: 1,
                files_changed: 0,
                inputs_marked: 0,
                skipped: vec![]
            }
        );
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(mtime(&path), modified);
    }

    #[cfg(unix)]
    #[test]
    fn mark_replayed_inputs_does_not_follow_symlinks_and_leaves_hard_linked_files_alone() {
        let tree = Tree::new();
        let bytes = build(&Spec::new(vec![tree.source("Elsewhere.swift", 1)])).bytes;

        // A `.priors` file outside the walked tree, reachable through a directory link and a
        // file link inside it.
        let outside = tree.sources.join("outside/Other.build");
        fs::create_dir_all(&outside).unwrap();
        let target = outside.join("Other-primary.priors");
        fs::write(&target, &bytes).unwrap();
        set_mtime(&target, at(RECENT.0, RECENT.1));
        std::os::unix::fs::symlink(&outside, tree.intermediates.join("LinkedDir.build")).unwrap();
        std::os::unix::fs::symlink(&target, tree.intermediates.join("Linked-primary.priors"))
            .unwrap();

        let report = mark_replayed_inputs(&tree.intermediates, at(SINCE.0, SINCE.1)).unwrap();
        assert_eq!(report, MarkReport::default());
        assert_eq!(fs::read(&target).unwrap(), bytes);

        // The same file under a second name inside the tree: seen, reported, not written.
        let linked = tree.intermediates.join("Second-primary.priors");
        fs::hard_link(&target, &linked).unwrap();
        let report = mark_replayed_inputs(&tree.intermediates, at(SINCE.0, SINCE.1)).unwrap();
        assert_eq!(
            (
                report.files_seen,
                report.files_changed,
                report.inputs_marked
            ),
            (1, 0, 0)
        );
        assert_eq!(report.skipped.len(), 1);
        assert_eq!(report.skipped[0].0, linked);
        assert!(
            report.skipped[0].1.contains("hard links"),
            "{}",
            report.skipped[0].1
        );
        assert_eq!(fs::read(&target).unwrap(), bytes);
    }

    #[cfg(unix)]
    #[test]
    fn mark_replayed_inputs_compares_a_linked_source_with_the_time_of_its_target() {
        // The driver records the modification time of what the path resolves to.
        let tree = Tree::new();
        let target = tree.source("Target.swift", 1);
        let link = tree.sources.join("Link.swift");
        std::os::unix::fs::symlink(&target.path, &link).unwrap();
        let mut through_link = target.clone();
        through_link.path = link.to_str().unwrap().to_string();

        let built = build(&Spec::new(vec![through_link]));
        let path = tree.priors("Linked", &built.bytes, RECENT);
        let report = mark_replayed_inputs(&tree.intermediates, at(SINCE.0, SINCE.1)).unwrap();
        assert_eq!((report.files_changed, report.inputs_marked), (1, 1));
        assert_eq!(statuses(&fs::read(&path).unwrap()), [0]);
    }

    #[test]
    fn mark_replayed_inputs_fails_when_the_directory_cannot_be_listed() {
        let tree = Tree::new();
        let error =
            mark_replayed_inputs(&tree.intermediates.join("absent"), UNIX_EPOCH).unwrap_err();
        assert!(format!("{error:#}").contains("cannot list"), "{error:#}");
    }

    // ------------------------------------------------------------------ the real Swift driver

    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    mod oracle {
        use super::*;
        use std::process::Command;
        use std::sync::OnceLock;

        const GOOD_B: &str = "public func useA() -> Int { A().x + 1 }\n";
        const BROKEN_B: &str = "public func useA() -> Int { A().x + missingName }\n";

        /// What the driver printed and whether it succeeded.
        struct Run {
            success: bool,
            output: String,
        }

        /// One incremental module driven through four builds by the real driver. The steps
        /// change the same directory, so they run once, in order, and the tests read the record.
        struct Fixture {
            _dir: tempfile::TempDir,
            a: PathBuf,
            b: PathBuf,
            /// Modification times of `a.swift` and `b.swift` when the first build ran.
            first_times: [SystemTime; 2],
            /// The `.priors` file after the first, successful build.
            first_priors: Vec<u8>,
            failed: Run,
            /// The `.priors` file after the build in which `b.swift` did not compile.
            failed_priors: Vec<u8>,
            /// Modification time of the `b.swift` that did not compile.
            broken_time: SystemTime,
            /// The driver run on the failed build's `.priors` as it was written.
            control: Run,
            /// How many inputs `mark_up_to_date` changed in the failed build's `.priors`.
            marked: usize,
            marked_priors: Vec<u8>,
            /// The driver run on the same state with the marked `.priors`.
            after_mark: Run,
            /// The driver run on a truncated `.priors`.
            after_truncation: Run,
        }

        fn fixture() -> &'static Fixture {
            static FIXTURE: OnceLock<Result<Fixture, String>> = OnceLock::new();
            match FIXTURE.get_or_init(build_fixture) {
                Ok(fixture) => fixture,
                Err(error) => panic!("the Swift driver fixture could not be built: {error}"),
            }
        }

        fn build_fixture() -> Result<Fixture, String> {
            let io = |e: std::io::Error| e.to_string();
            let dir = tempfile::tempdir().map_err(io)?;
            let base = fs::canonicalize(dir.path()).map_err(io)?;
            let a = base.join("a.swift");
            let b = base.join("b.swift");
            fs::write(
                &a,
                "public struct A { public var x: Int = 1; public init() {} }\n",
            )
            .map_err(io)?;
            fs::write(&b, GOOD_B).map_err(io)?;

            // The driver writes `<name>.priors` next to the module's `swift-dependencies` entry.
            let priors = base.join("M-primary.priors");
            let per_file = |stem: &str| {
                serde_json::json!({
                    "object": base.join(format!("{stem}.o")),
                    "swift-dependencies": base.join(format!("{stem}.swiftdeps")),
                })
            };
            let mut map = serde_json::Map::new();
            map.insert(
                String::new(),
                serde_json::json!({ "swift-dependencies": base.join("M-primary.swiftdeps") }),
            );
            map.insert(a.to_string_lossy().into_owned(), per_file("a"));
            map.insert(b.to_string_lossy().into_owned(), per_file("b"));
            let map_path = base.join("output-file-map.json");
            fs::write(&map_path, serde_json::Value::Object(map).to_string()).map_err(io)?;

            let drive = || -> Result<Run, String> {
                let mut command = Command::new("/usr/bin/xcrun");
                command
                    .args([
                        "swiftc",
                        "-incremental",
                        "-driver-show-incremental",
                        "-module-name",
                        "M",
                    ])
                    .arg("-output-file-map")
                    .arg(&map_path)
                    .arg(&a)
                    .arg(&b)
                    .arg("-c")
                    .current_dir(&base);
                let out = command
                    .output()
                    .map_err(|e| format!("{command:?} could not be started: {e}"))?;
                Ok(Run {
                    success: out.status.success(),
                    output: format!(
                        "{}{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    ),
                })
            };
            let modified = |path: &Path| fs::metadata(path).and_then(|m| m.modified()).map_err(io);

            // 1. A first build of both files.
            let first = drive()?;
            if !first.success {
                return Err(format!("the first build failed: {}", first.output));
            }
            let first_times = [modified(&a)?, modified(&b)?];
            let first_priors =
                fs::read(&priors).map_err(|e| format!("no .priors after the first build: {e}"))?;
            let outputs = ["b.o", "b.swiftdeps"];
            let mut saved = Vec::new();
            for name in outputs {
                saved.push(fs::read(base.join(name)).map_err(|e| format!("{name}: {e}"))?);
            }

            // 2. `b.swift` stops compiling.
            fs::write(&b, BROKEN_B).map_err(io)?;
            let broken_time = modified(&b)?;
            let failed = drive()?;
            let failed_priors =
                fs::read(&priors).map_err(|e| format!("no .priors after the failed build: {e}"))?;

            // 3. Put back the source that compiles under the modification time the driver
            //    recorded, and the outputs of the first build that the failed job removed. The
            //    state on disk is now complete and only the recorded status says "build me".
            let restore = || -> Result<(), String> {
                fs::write(&b, GOOD_B).map_err(io)?;
                fs::OpenOptions::new()
                    .write(true)
                    .open(&b)
                    .and_then(|file| file.set_modified(broken_time))
                    .map_err(io)?;
                for (name, bytes) in outputs.iter().zip(&saved) {
                    fs::write(base.join(name), bytes).map_err(io)?;
                }
                Ok(())
            };
            restore()?;
            let control = drive()?;

            // 4. The same state again, with the status changed by `mark_up_to_date`.
            restore()?;
            let mut marked_priors = failed_priors.clone();
            let marked =
                mark_up_to_date(&mut marked_priors, |_| true).map_err(|e| format!("{e:#}"))?;
            fs::write(&priors, &marked_priors).map_err(io)?;
            let after_mark = drive()?;

            // 5. A file the driver cannot read, to learn how it says so.
            restore()?;
            fs::write(&priors, &failed_priors[..failed_priors.len() / 2]).map_err(io)?;
            let after_truncation = drive()?;

            Ok(Fixture {
                _dir: dir,
                a,
                b,
                first_times,
                first_priors,
                failed,
                failed_priors,
                broken_time,
                control,
                marked,
                marked_priors,
                after_mark,
                after_truncation,
            })
        }

        fn parts(time: SystemTime) -> (u64, u32) {
            let since_epoch = time.duration_since(UNIX_EPOCH).unwrap();
            (since_epoch.as_secs(), since_epoch.subsec_nanos())
        }

        fn by_path<'a>(info: &'a PriorsInfo, path: &Path) -> &'a PriorsInput {
            let matching: Vec<&PriorsInput> = info
                .inputs
                .iter()
                .filter(|input| Path::new(&input.path) == path)
                .collect();
            assert_eq!(matching.len(), 1, "{:?}", info.inputs);
            matching[0]
        }

        const UNREADABLE_NOTE: &str = "Could not read priors";
        const READ_NOTE: &str = "Read dependency graph";
        const BUILD_B_NOTE: &str = "Scheduling noncascading build  {compile: b.o <= b.swift}";
        const SKIP_B_NOTE: &str = "Skipping input:  {compile: b.o <= b.swift}";

        #[test]
        fn a_priors_file_written_by_the_driver_reads_back_with_both_inputs_up_to_date() {
            let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let fixture = fixture();
            let info = read_priors(&fixture.first_priors).unwrap();
            assert!(
                SUPPORTED_VERSIONS.contains(&(info.major, info.minor)),
                "this toolchain writes format {}.{}",
                info.major,
                info.minor
            );
            assert!(info.compiler.contains("Swift"), "{}", info.compiler);
            assert!(!info.args_hash.is_empty());
            assert_eq!(info.inputs.len(), 2, "{:?}", info.inputs);
            for (path, time) in [&fixture.a, &fixture.b]
                .into_iter()
                .zip(fixture.first_times)
            {
                let input = by_path(&info, path);
                assert_eq!(input.status, 0, "{input:?}");
                assert_eq!(
                    (input.mod_time_secs, input.mod_time_nanos),
                    parts(time),
                    "{input:?}"
                );
            }
        }

        #[test]
        fn the_driver_records_status_1_for_the_input_that_failed_to_compile() {
            let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let fixture = fixture();
            assert!(!fixture.failed.success, "{}", fixture.failed.output);
            assert!(
                fixture.failed.output.contains(READ_NOTE),
                "{}",
                fixture.failed.output
            );
            let info = read_priors(&fixture.failed_priors).unwrap();
            assert_eq!(info.inputs.len(), 2, "{:?}", info.inputs);
            assert_eq!(by_path(&info, &fixture.a).status, 0);
            let b = by_path(&info, &fixture.b);
            assert_eq!(b.status, 1);
            assert_eq!(
                (b.mod_time_secs, b.mod_time_nanos),
                parts(fixture.broken_time)
            );
        }

        #[test]
        fn the_driver_reads_a_marked_file_and_skips_the_marked_input() {
            let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let fixture = fixture();

            // Without the change the driver builds `b.swift` because of the recorded status.
            let control = &fixture.control;
            assert!(control.success, "{}", control.output);
            assert!(control.output.contains(READ_NOTE), "{}", control.output);
            assert!(control.output.contains(BUILD_B_NOTE), "{}", control.output);

            // The change is one bit of the file.
            assert_eq!(fixture.marked, 1);
            assert_eq!(fixture.marked_priors.len(), fixture.failed_priors.len());
            let differing: u32 = fixture
                .failed_priors
                .iter()
                .zip(&fixture.marked_priors)
                .map(|(before, after)| (before ^ after).count_ones())
                .sum();
            assert_eq!(differing, 1);
            let statuses: Vec<u8> = read_priors(&fixture.marked_priors)
                .unwrap()
                .inputs
                .iter()
                .map(|i| i.status)
                .collect();
            assert_eq!(statuses, [0, 0]);

            // With it the driver reads the graph and compiles nothing.
            let after = &fixture.after_mark;
            assert!(after.success, "{}", after.output);
            assert!(after.output.contains(READ_NOTE), "{}", after.output);
            assert!(!after.output.contains(UNREADABLE_NOTE), "{}", after.output);
            assert!(!after.output.contains("malformed"), "{}", after.output);
            assert!(!after.output.contains("Scheduling"), "{}", after.output);
            assert!(!after.output.contains("Queuing"), "{}", after.output);
            assert!(after.output.contains(SKIP_B_NOTE), "{}", after.output);
            assert!(
                after
                    .output
                    .contains("Skipping input:  {compile: a.o <= a.swift}"),
                "{}",
                after.output
            );
        }

        #[test]
        fn the_driver_says_so_when_it_cannot_read_a_priors_file() {
            // Keeps the absence of this note in the test above meaningful.
            let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let fixture = fixture();
            let run = &fixture.after_truncation;
            assert!(run.output.contains(UNREADABLE_NOTE), "{}", run.output);
            assert!(!run.output.contains(READ_NOTE), "{}", run.output);
            assert!(
                read_priors(&fixture.failed_priors[..fixture.failed_priors.len() / 2]).is_err()
            );
        }
    }
}
