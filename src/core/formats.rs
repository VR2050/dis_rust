#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf,
    Pe,
    MachO,
    Unknown,
}

pub fn detect_format(data: &[u8]) -> BinaryFormat {
    if data.starts_with(&[0x7f, b'E', b'L', b'F']) {
        return BinaryFormat::Elf;
    }
    if data.starts_with(&[b'M', b'Z']) {
        return BinaryFormat::Pe;
    }
    if is_macho_magic(data) {
        return BinaryFormat::MachO;
    }
    BinaryFormat::Unknown
}

fn is_macho_magic(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    matches!(
        &data[..4],
        // Thin Mach-O (big/little, 32/64)
        [0xFE, 0xED, 0xFA, 0xCE]
            | [0xCE, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            | [0xCF, 0xFA, 0xED, 0xFE]
            // Fat/universal Mach-O (32/64, big/little)
            | [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
            | [0xCA, 0xFE, 0xBA, 0xBF]
            | [0xBF, 0xBA, 0xFE, 0xCA]
    )
}

#[cfg(test)]
mod tests {
    use super::{BinaryFormat, detect_format};

    #[test]
    fn detects_macho_magics() {
        let magics = [
            [0xFE, 0xED, 0xFA, 0xCE],
            [0xCE, 0xFA, 0xED, 0xFE],
            [0xFE, 0xED, 0xFA, 0xCF],
            [0xCF, 0xFA, 0xED, 0xFE],
            [0xCA, 0xFE, 0xBA, 0xBE],
            [0xBE, 0xBA, 0xFE, 0xCA],
            [0xCA, 0xFE, 0xBA, 0xBF],
            [0xBF, 0xBA, 0xFE, 0xCA],
        ];
        for magic in magics {
            assert_eq!(detect_format(&magic), BinaryFormat::MachO);
        }
    }

    #[test]
    fn detects_elf_and_pe_first() {
        assert_eq!(detect_format(&[0x7f, b'E', b'L', b'F']), BinaryFormat::Elf);
        assert_eq!(detect_format(&[b'M', b'Z', 0x90, 0x00]), BinaryFormat::Pe);
    }
}
