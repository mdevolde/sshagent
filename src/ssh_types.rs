#![allow(non_camel_case_types)]

// Types described in RFC 4251 (The Secure Shell (SSH) Protocol Architecture),
// in section 5 (Data Representations Used in the SSH Protocols).

///  One arbitrary 8-bit value
type byte = u8;

/// 32-bit unsigned integer. Big endian.
type uint32 = [byte];

/// A uint32 length, followed by that many bytes. No null-terminator.
type string = [byte];

/// A signed integer in two's complement. Bit endian.
/// Stored as a string.
type mpint = [byte];

/// One byte: 0 is FALSE and 1 is TRUE
type boolean = byte;
