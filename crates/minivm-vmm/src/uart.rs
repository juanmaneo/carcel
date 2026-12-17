//! A 16550-style UART at the legacy COM1 ports `0x3F8..=0x3FF`, without a FIFO or interrupts.
//!
//! The transmit holding register sends a byte to the console, and the line status register always
//! reports an empty transmitter, so a polling guest can print. The remaining registers keep what a
//! guest writes to them, so a guest can probe for the chip (scratch register, interrupt enable,
//! baud divisor) and read back its line settings. The modem control loopback bit, the standard
//! self-test, routes transmitted bytes to the receive register instead of the console.
//!
//! There is no FIFO and no interrupt: the interrupt enable register is stored but nothing is ever
//! raised, and the interrupt identification register always reports that nothing is pending.

/// The first UART port, the transmit holding register (and, with the divisor latch open, the low
/// byte of the divisor).
pub(crate) const UART_PORT: u16 = 0x3F8;

const LAST_PORT: u16 = 0x3FF;

/// Register offsets from [`UART_PORT`]. Offsets 0 and 1 depend on the divisor latch, and offset 7
/// is the scratch register.
const INTERRUPT_ID: u16 = 2;
const LINE_CONTROL: u16 = 3;
const MODEM_CONTROL: u16 = 4;
const LINE_STATUS: u16 = 5;
const MODEM_STATUS: u16 = 6;

/// Bit 7 of the line control register: offsets 0 and 1 address the baud divisor, not the data
/// register and the interrupt enable register.
const DIVISOR_LATCH_ACCESS: u8 = 0x80;

/// The interrupt enable register has four defined bits; the rest read zero.
const INTERRUPT_ENABLE_MASK: u8 = 0x0f;

/// Interrupt identification: bit 0 set means that no interrupt is pending, and the clear FIFO bits
/// say that there is no FIFO.
const NO_INTERRUPT_PENDING: u8 = 0x01;

/// The modem control register has five defined bits; the rest read zero.
const MODEM_CONTROL_MASK: u8 = 0x1f;

/// Bit 4 of the modem control register: transmitted bytes loop back to the receiver, and the
/// modem control outputs loop back to the modem status inputs.
const LOOPBACK: u8 = 0x10;

/// Line status: received data ready (bit 0) and overrun error (bit 1).
const DATA_READY: u8 = 0x01;
const OVERRUN_ERROR: u8 = 0x02;

/// Line status: transmit holding register empty (bit 5) and transmitter empty (bit 6), so a
/// guest that polls for them sends its next byte at once.
const TRANSMITTER_EMPTY: u8 = 0x60;

/// The UART's registers. Nothing is connected to the modem inputs, so the modem status register
/// has no state of its own.
#[derive(Debug, Default)]
pub(crate) struct Uart {
    divisor_low: u8,
    divisor_high: u8,
    interrupt_enable: u8,
    line_control: u8,
    modem_control: u8,
    scratch: u8,
    received: Option<u8>,
    overrun: bool,
}

impl Uart {
    /// Returns whether a UART register lives at `port`.
    pub(crate) fn serves(port: u16) -> bool {
        (UART_PORT..=LAST_PORT).contains(&port)
    }

    /// Applies a one-byte write to the register at `port`, which [`Uart::serves`] accepted, and
    /// returns the byte the UART sends to the console, if the write was a transmission outside
    /// loopback.
    pub(crate) fn write(&mut self, port: u16, byte: u8) -> Option<u8> {
        match port - UART_PORT {
            0 if self.divisor_latch_open() => self.divisor_low = byte,
            0 if self.loopback() => self.receive(byte),
            0 => return Some(byte),
            1 if self.divisor_latch_open() => self.divisor_high = byte,
            1 => self.interrupt_enable = byte & INTERRUPT_ENABLE_MASK,
            LINE_CONTROL => self.line_control = byte,
            MODEM_CONTROL => self.modem_control = byte & MODEM_CONTROL_MASK,
            // Offset 2 is the FIFO control register, which has no FIFO to control, and offsets 5
            // and 6 are read-only status registers.
            INTERRUPT_ID | LINE_STATUS | MODEM_STATUS => {}
            _ => self.scratch = byte,
        }
        None
    }

    /// Returns the byte that a one-byte read of the register at `port` yields, and applies the
    /// read's side effects: reading the data register takes the received byte, and reading line
    /// status clears the overrun error. `port` is one that [`Uart::serves`] accepted.
    pub(crate) fn read(&mut self, port: u16) -> u8 {
        match port - UART_PORT {
            0 if self.divisor_latch_open() => self.divisor_low,
            0 => self.received.take().unwrap_or(0),
            1 if self.divisor_latch_open() => self.divisor_high,
            1 => self.interrupt_enable,
            INTERRUPT_ID => NO_INTERRUPT_PENDING,
            LINE_CONTROL => self.line_control,
            MODEM_CONTROL => self.modem_control,
            LINE_STATUS => self.take_line_status(),
            MODEM_STATUS => self.modem_status(),
            _ => self.scratch,
        }
    }

    fn divisor_latch_open(&self) -> bool {
        self.line_control & DIVISOR_LATCH_ACCESS != 0
    }

    fn loopback(&self) -> bool {
        self.modem_control & LOOPBACK != 0
    }

    /// Holds `byte` in the receive register. A byte that arrives while the previous one is
    /// unread replaces it and sets the overrun error.
    fn receive(&mut self, byte: u8) {
        self.overrun |= self.received.replace(byte).is_some();
    }

    fn take_line_status(&mut self) -> u8 {
        let status = TRANSMITTER_EMPTY
            | if self.received.is_some() {
                DATA_READY
            } else {
                0
            }
            | if self.overrun { OVERRUN_ERROR } else { 0 };
        self.overrun = false;
        status
    }

    /// Returns the modem status register: zero, except that in loopback its four input bits
    /// follow the modem control outputs. The change bits are not modelled and read zero.
    fn modem_status(&self) -> u8 {
        if !self.loopback() {
            return 0;
        }
        let request_to_send = (self.modem_control & 0x02) << 3; // to clear to send, bit 4
        let data_terminal_ready = (self.modem_control & 0x01) << 5; // to data set ready, bit 5
        let output_1 = (self.modem_control & 0x04) << 4; // to ring indicator, bit 6
        let output_2 = (self.modem_control & 0x08) << 4; // to carrier detect, bit 7
        request_to_send | data_terminal_ready | output_1 | output_2
    }
}
