//! RFC 1071 internet checksum helpers.

/// Adds `data` to a running one's-complement sum.
pub fn sum(data: &[u8], mut acc: u64) -> u64 {
    let (chunks, rem) = data.as_chunks::<2>();
    for &c in chunks {
        acc += u64::from(u16::from_be_bytes(c));
    }
    if let &[last] = rem {
        acc += u64::from(last) << 8;
    }
    acc
}

/// Folds a running sum into the final 16-bit checksum.
pub fn finish(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // Example from RFC 1071 section 3.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(finish(sum(&data, 0)), !0xddf2);
    }

    #[test]
    fn odd_length() {
        assert_eq!(finish(sum(&[0xab], 0)), !0xab00);
    }
}
