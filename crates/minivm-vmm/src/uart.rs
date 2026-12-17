//! A transmit-only 16550A-style UART at the legacy COM1 ports `0x3F8..=0x3FF`.
//!
//! It models only what a polling guest needs to print: the transmit holding register, a line
//! status register that always reports an empty transmitter, and the divisor-latch access bit,
//! without which a guest that programs its baud rate would print the divisor as text. Every other
//! register reads as zero and ignores writes. There is no receiver, FIFO, or interrupt.

/// The first UART port, the transmit holding register (and, with the divisor latch open, the low
/// byte of the divisor).
pub(crate) const UART_PORT: u16 = 0x3F8;

const LAST_PORT: u16 = 0x3FF;

/// Register offsets from [`UART_PORT`].
const LINE_CONTROL: u16 = 3;
const LINE_STATUS: u16 = 5;

/// Bit 7 of the line control register: offsets 0 and 1 address the baud divisor, not the transmit
/// register and the interrupt enable register.
const DIVISOR_LATCH_ACCESS: u8 = 0x80;

/// Line status: transmit holding register empty (bit 5) and transmitter empty (bit 6), so a
/// guest that polls for them sends its next byte at once.
const TRANSMITTER_EMPTY: u8 = 0x60;

/// The UART's one piece of state.
#[derive(Debug, Default)]
pub(crate) struct Uart {
    divisor_latch_open: bool,
}

impl Uart {
    /// Returns whether a UART register lives at `port`.
    pub(crate) fn serves(port: u16) -> bool {
        (UART_PORT..=LAST_PORT).contains(&port)
    }

    /// Applies a one-byte write to the register at `port`, which [`Uart::serves`] accepted, and
    /// returns the byte the UART transmits, if the write was a transmission.
    pub(crate) fn write(&mut self, port: u16, byte: u8) -> Option<u8> {
        match port - UART_PORT {
            0 if !self.divisor_latch_open => Some(byte),
            LINE_CONTROL => {
                self.divisor_latch_open = byte & DIVISOR_LATCH_ACCESS != 0;
                None
            }
            _ => None,
        }
    }

    /// Returns the byte that a one-byte read of the register at `port` yields. `port` is one
    /// that [`Uart::serves`] accepted.
    pub(crate) fn read(&self, port: u16) -> u8 {
        if port - UART_PORT == LINE_STATUS {
            TRANSMITTER_EMPTY
        } else {
            0
        }
    }
}
