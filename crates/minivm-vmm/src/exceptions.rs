//! The monitor's guest-side exception catcher: an IDT whose gates point at small stubs that
//! report the exception through [`EXCEPTION_PORT`].
//!
//! Each stub loads the vector into `al`, the error code into `ebx` (zero for vectors that push
//! none), and the `eip` the CPU pushed into `ecx`, then writes `al` to the port. The monitor reads
//! those registers on that exit and never resumes the vCPU; the trailing `hlt` bytes only guard
//! against a resumption.

/// The port the exception stubs write to. A guest that writes it directly is reported as an
/// exception with whatever its registers hold, which only stops that guest.
pub(crate) const EXCEPTION_PORT: u16 = 0x503;

/// Number of CPU exception vectors, each of which gets a gate and a stub.
const VECTORS: u8 = 32;

/// Bytes reserved for each stub; the longest stub is 13 bytes.
const STUB_LEN: u8 = 16;

/// Bytes of one 32-bit IDT gate.
const GATE_LEN: u16 = 8;

/// Bytes of the IDT.
// `as` widens `u8` to `u16` losslessly; `From` is not usable in a constant.
pub(crate) const IDT_LEN: u16 = VECTORS as u16 * GATE_LEN;

/// Bytes of the stub table.
// `as` widens `u8` to `u16` losslessly; `From` is not usable in a constant.
pub(crate) const STUBS_LEN: u16 = VECTORS as u16 * STUB_LEN as u16;

/// Present, ring-0, 32-bit interrupt gate, so interrupts stay disabled in the stub.
const INTERRUPT_GATE: u8 = 0x8e;

/// Vectors for which the CPU pushes an error code: #DF, #TS, #NP, #SS, #GP, #PF, #AC, #CP, #VC,
/// and #SX.
const ERROR_CODE_VECTORS: [u8; 10] = [8, 10, 11, 12, 13, 14, 17, 21, 29, 30];

/// Returns the IDT: one interrupt gate per vector, pointing at its stub in a stub table at
/// guest-physical `stubs`, through code selector `code_selector`.
pub(crate) fn idt(stubs: u32, code_selector: u16) -> Vec<u8> {
    let mut table = Vec::new();
    for vector in 0..VECTORS {
        let stub = stubs + u32::from(vector) * u32::from(STUB_LEN);
        let [low0, low1, high0, high1] = stub.to_le_bytes();
        table.extend_from_slice(&[low0, low1]);
        table.extend_from_slice(&code_selector.to_le_bytes());
        table.extend_from_slice(&[0, INTERRUPT_GATE, high0, high1]);
    }
    table
}

/// Returns the stub table: one [`STUB_LEN`]-byte stub per vector, padded with `hlt`.
pub(crate) fn stubs() -> Vec<u8> {
    let [port_low, port_high] = EXCEPTION_PORT.to_le_bytes();
    let mut table = Vec::new();
    for vector in 0..VECTORS {
        table.extend_from_slice(&[0xb0, vector]); // mov al, vector
        if ERROR_CODE_VECTORS.contains(&vector) {
            table.push(0x5b); // pop ebx: the error code the CPU pushed
        } else {
            table.extend_from_slice(&[0x31, 0xdb]); // xor ebx, ebx
        }
        table.extend_from_slice(&[0x8b, 0x0c, 0x24]); // mov ecx, [esp]: the pushed eip
        table.extend_from_slice(&[0x66, 0xba, port_low, port_high]); // mov dx, EXCEPTION_PORT
        table.extend_from_slice(&[0xee, 0xf4]); // out dx, al; hlt
        table.resize(usize::from(vector + 1) * usize::from(STUB_LEN), 0xf4);
    }
    table
}
