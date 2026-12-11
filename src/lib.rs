//! cksum — POSIX CRC checksum + byte count.
#![forbid(unsafe_code)]

fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    for i in 0..256u32 {
        let mut c = i << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ 0x04C1_1DB7
            } else {
                c << 1
            };
        }
        t[i as usize] = c;
    }
    t
}

fn crc_update(crc: u32, byte: u32, table: &[u32; 256]) -> u32 {
    ((crc << 8) ^ table[(((crc >> 24) ^ byte) & 0xff) as usize]) & 0xffff_ffff
}

/// POSIX.1 cksum: CRC over bytes then over the length (LSB first), inverted.
/// Returns (crc, length).
pub fn posix_cksum(data: &[u8]) -> (u32, u64) {
    let table = crc_table();
    let mut crc: u32 = 0;
    for &b in data {
        crc = crc_update(crc, b as u32, &table);
    }
    let mut n = data.len() as u64;
    while n != 0 {
        crc = crc_update(crc, (n & 0xff) as u32, &table);
        n >>= 8;
    }
    (!crc, data.len() as u64)
}
