//! Chmod-style mode specifications applied to virtual mode bits.
//!
//! Numeric specifications are octal. Symbolic specifications are comma-separated
//! clauses such as `u+x,go-w`. Nothing here reads or changes host permissions.

use sandbox_types::{NodeKind, VirtualMode};
use std::iter::Peekable;
use std::str::CharIndices;

const USER: u8 = 0b001;
const GROUP: u8 = 0b010;
const OTHER: u8 = 0b100;
const ALL: u8 = USER | GROUP | OTHER;

const FLAG_READ: u8 = 1 << 0;
const FLAG_WRITE: u8 = 1 << 1;
const FLAG_EXECUTE: u8 = 1 << 2;
const FLAG_CONDITIONAL_EXECUTE: u8 = 1 << 3;
const FLAG_SET_ID: u8 = 1 << 4;
const FLAG_STICKY: u8 = 1 << 5;

const SETUID: u16 = 0o4000;
const SETGID: u16 = 0o2000;
const STICKY: u16 = 0o1000;
const SET_IDS: u16 = SETUID | SETGID;

/// Errors from parsing a chmod mode specification.
///
/// Offsets are byte offsets into the complete specification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ModeError {
    /// A comma-separated clause was empty.
    #[error("empty mode clause at byte {offset}")]
    EmptyClause {
        /// Byte offset where the empty clause starts.
        offset: usize,
    },
    /// A numeric specification contained a digit outside `0` through `7`.
    #[error("invalid octal digit {digit:?} at byte {offset}")]
    InvalidDigit {
        /// The offending character.
        digit: char,
        /// Byte offset of the offending character.
        offset: usize,
    },
    /// A numeric specification exceeded `7777`.
    #[error("numeric mode exceeds 7777 at byte {offset}")]
    TooLarge {
        /// Byte offset of the digit that made the value too large.
        offset: usize,
    },
    /// A clause began with a character that is not a user class.
    #[error("unknown user class {who:?} at byte {offset}")]
    UnknownWho {
        /// The offending character.
        who: char,
        /// Byte offset of the offending character.
        offset: usize,
    },
    /// A clause had no `+`, `-`, or `=` operator where one was required.
    #[error("missing operator (+, -, or =) at byte {offset}")]
    MissingOperator {
        /// Byte offset where the operator was expected.
        offset: usize,
    },
    /// A clause contained a character that is not a permission.
    #[error("invalid permission {permission:?} at byte {offset}")]
    InvalidPermission {
        /// The offending character.
        permission: char,
        /// Byte offset of the offending character.
        offset: usize,
    },
}

/// Applies a chmod mode specification to virtual mode bits.
///
/// A specification starting with an ASCII digit is numeric and must be octal
/// with a value of at most `7777`. For a directory, a numeric specification of
/// fewer than five digits also keeps the current set-ID bits, as GNU chmod does.
/// Any other specification is symbolic. Its clauses are applied in order, and
/// the umask is only used by operations that name no user class.
///
/// The `+` and `=` operators with a numeric permission (such as `+755`) are
/// rejected here even though GNU chmod accepts them.
///
/// # Errors
///
/// Returns [`ModeError`] if the specification is empty, malformed, or names an
/// unknown user class or permission. The error carries the byte offset in
/// `specification` where parsing failed.
pub fn apply_chmod_spec(
    current: VirtualMode,
    specification: &str,
    umask: VirtualMode,
    kind: NodeKind,
) -> Result<VirtualMode, ModeError> {
    let mode = if specification.starts_with(|c: char| c.is_ascii_digit()) {
        numeric(current.bits(), specification, kind)?
    } else {
        symbolic(current.bits(), specification, umask.bits(), kind)?
    };
    Ok(VirtualMode::from_bits(mode))
}

fn numeric(current: u16, specification: &str, kind: NodeKind) -> Result<u16, ModeError> {
    let mut mode: u16 = 0;
    for (offset, c) in specification.char_indices() {
        let digit = octal_digit(c).ok_or(ModeError::InvalidDigit { digit: c, offset })?;
        // The value never exceeds 7777 before this step, so the product fits in u16.
        mode = mode * 8 + digit;
        if mode > 0o7777 {
            return Err(ModeError::TooLarge { offset });
        }
    }
    if kind == NodeKind::Directory && specification.len() < 5 {
        mode |= current & SET_IDS;
    }
    Ok(mode)
}

fn octal_digit(c: char) -> Option<u16> {
    match c {
        '0' => Some(0),
        '1' => Some(1),
        '2' => Some(2),
        '3' => Some(3),
        '4' => Some(4),
        '5' => Some(5),
        '6' => Some(6),
        '7' => Some(7),
        _ => None,
    }
}

fn symbolic(
    current: u16,
    specification: &str,
    umask: u16,
    kind: NodeKind,
) -> Result<u16, ModeError> {
    let mut mode = current;
    let mut base = 0;
    for clause in specification.split(',') {
        if clause.is_empty() {
            return Err(ModeError::EmptyClause { offset: base });
        }
        for operation in parse_clause(clause, base)? {
            mode = apply_operation(mode, operation, umask, kind);
        }
        base += clause.len() + 1;
    }
    Ok(mode)
}

#[derive(Clone, Copy)]
enum Operator {
    Add,
    Remove,
    Set,
}

#[derive(Clone, Copy)]
enum Permissions {
    /// Permission letters, combined from the `FLAG_*` constants.
    Letters(u8),
    /// Copy the bits of one user class, such as `g` in `u=g`.
    Copy(u8),
}

#[derive(Clone, Copy)]
struct Operation {
    operator: Operator,
    who: Option<u8>,
    permissions: Permissions,
}

type Cursor<'a> = Peekable<CharIndices<'a>>;

/// Parses one clause into operations. `base` is the clause's byte offset in the
/// whole specification, so that errors report offsets relative to it.
fn parse_clause(clause: &str, base: usize) -> Result<Vec<Operation>, ModeError> {
    let mut cursor = clause.char_indices().peekable();
    let mut who = None;
    while let Some(&(_, c)) = cursor.peek() {
        let Some(bits) = who_bits(c) else { break };
        cursor.next();
        who = Some(who.unwrap_or(0) | bits);
    }

    let end = base + clause.len();
    let mut operations = vec![parse_operation(&mut cursor, who, base, end)?];
    while cursor.peek().is_some() {
        operations.push(parse_operation(&mut cursor, who, base, end)?);
    }
    Ok(operations)
}

fn parse_operation(
    cursor: &mut Cursor<'_>,
    who: Option<u8>,
    base: usize,
    end: usize,
) -> Result<Operation, ModeError> {
    let operator = match cursor.next() {
        Some((_, '+')) => Operator::Add,
        Some((_, '-')) => Operator::Remove,
        Some((_, '=')) => Operator::Set,
        Some((offset, c)) => return Err(unexpected(c, base + offset)),
        None => return Err(ModeError::MissingOperator { offset: end }),
    };
    let permissions = parse_permissions(cursor, base)?;
    Ok(Operation {
        operator,
        who,
        permissions,
    })
}

fn parse_permissions(cursor: &mut Cursor<'_>, base: usize) -> Result<Permissions, ModeError> {
    let copy = cursor.peek().and_then(|&(_, c)| copy_class(c));
    if let Some(class) = copy {
        cursor.next();
        return match cursor.peek() {
            None | Some(&(_, '+' | '-' | '=')) => Ok(Permissions::Copy(class)),
            Some(&(offset, permission)) => Err(ModeError::InvalidPermission {
                permission,
                offset: base + offset,
            }),
        };
    }

    let mut flags = 0;
    while let Some(&(offset, c)) = cursor.peek() {
        if matches!(c, '+' | '-' | '=') {
            break;
        }
        let Some(flag) = letter_flag(c) else {
            return Err(ModeError::InvalidPermission {
                permission: c,
                offset: base + offset,
            });
        };
        flags |= flag;
        cursor.next();
    }
    Ok(Permissions::Letters(flags))
}

/// Reports a character found where an operator was required. A digit is most
/// likely a numeric mode written inside a symbolic specification.
fn unexpected(c: char, offset: usize) -> ModeError {
    if c.is_ascii_digit() {
        ModeError::MissingOperator { offset }
    } else {
        ModeError::UnknownWho { who: c, offset }
    }
}

fn who_bits(c: char) -> Option<u8> {
    match c {
        'u' => Some(USER),
        'g' => Some(GROUP),
        'o' => Some(OTHER),
        'a' => Some(ALL),
        _ => None,
    }
}

fn copy_class(c: char) -> Option<u8> {
    match c {
        'u' => Some(USER),
        'g' => Some(GROUP),
        'o' => Some(OTHER),
        _ => None,
    }
}

fn letter_flag(c: char) -> Option<u8> {
    match c {
        'r' => Some(FLAG_READ),
        'w' => Some(FLAG_WRITE),
        'x' => Some(FLAG_EXECUTE),
        'X' => Some(FLAG_CONDITIONAL_EXECUTE),
        's' => Some(FLAG_SET_ID),
        't' => Some(FLAG_STICKY),
        _ => None,
    }
}

fn apply_operation(mode: u16, operation: Operation, umask: u16, kind: NodeKind) -> u16 {
    let who = operation.who.unwrap_or(ALL);
    let mut rwx_mask = mode_mask(who);
    if operation.who.is_none() {
        rwx_mask &= !umask;
    }

    let (rwx, letters) = match operation.permissions {
        Permissions::Copy(class) => (replicate(class_bits(mode, class)), 0),
        Permissions::Letters(flags) => (letter_bits(flags, mode, kind), flags),
    };

    let set_id = set_id_mask(who);
    let mut special_affected = 0;
    let mut special_value = 0;
    if letters & FLAG_SET_ID != 0 {
        special_value |= set_id;
    }
    // Directory set-ID bits are only changed when named explicitly with `s`.
    if kind != NodeKind::Directory || letters & FLAG_SET_ID != 0 {
        special_affected |= set_id;
    }
    if who & OTHER != 0 {
        special_affected |= STICKY;
        if letters & FLAG_STICKY != 0 {
            special_value |= STICKY;
        }
    }

    // `=` replaces every class bit, while the umask only limits the value it sets.
    let affected = mode_mask(who) | special_affected;
    let value = (rwx & rwx_mask) | special_value;
    match operation.operator {
        Operator::Set => (mode & !affected) | value,
        Operator::Add => mode | value,
        Operator::Remove => mode & !value,
    }
}

fn mode_mask(who: u8) -> u16 {
    spread(who, USER, 0o700) | spread(who, GROUP, 0o070) | spread(who, OTHER, 0o007)
}

fn set_id_mask(who: u8) -> u16 {
    spread(who, USER, SETUID) | spread(who, GROUP, SETGID)
}

fn spread(who: u8, class: u8, bits: u16) -> u16 {
    if who & class != 0 { bits } else { 0 }
}

fn class_bits(mode: u16, class: u8) -> u16 {
    match class {
        USER => (mode >> 6) & 0o7,
        GROUP => (mode >> 3) & 0o7,
        _ => mode & 0o7,
    }
}

fn replicate(bits: u16) -> u16 {
    bits * 0o111
}

fn letter_bits(flags: u8, mode: u16, kind: NodeKind) -> u16 {
    let mut bits = 0;
    if flags & FLAG_READ != 0 {
        bits |= 0o444;
    }
    if flags & FLAG_WRITE != 0 {
        bits |= 0o222;
    }
    if flags & FLAG_EXECUTE != 0 {
        bits |= 0o111;
    }
    let any_execute = mode & 0o111 != 0;
    if flags & FLAG_CONDITIONAL_EXECUTE != 0 && (kind == NodeKind::Directory || any_execute) {
        bits |= 0o111;
    }
    bits
}
