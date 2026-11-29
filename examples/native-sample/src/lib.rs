//! A native codec for a made-up door sensor: one byte of flags, a
//! temperature in hundredths of a degree and a battery percentage.
//!
//!   byte 0    bit 0: door open, bit 1: tamper
//!   bytes 1-2 temperature, signed, 0.01 °C, big-endian
//!   byte 3    battery, percent
//!
//! `03 08 a2 5a` decodes to door_open true, tamper true, temperature 22.1,
//! battery 90. It builds to a module of a few tens of kilobytes that the
//! runtime loads like any codec (`decoder_wasm`), against the same limits.

use pulzr_codec_sdk::{emit_bool, emit_number};

fn decode(b: &[u8], _port: u8) -> Result<(), String> {
    if b.len() < 4 {
        return Err(format!("4 bytes expected, {} given", b.len()));
    }
    emit_bool("door_open", b[0] & 0x01 != 0);
    emit_bool("tamper", b[0] & 0x02 != 0);
    emit_number("temperature", i16::from_be_bytes([b[1], b[2]]) as f64 / 100.0);
    emit_number("battery", b[3] as f64);
    Ok(())
}

pulzr_codec_sdk::codec!(decode);
