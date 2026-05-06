use goblin::mach::constants::VM_PROT_EXECUTE;
use goblin::mach::constants::cputype::{CPU_TYPE_ARM64, CPU_TYPE_X86, CPU_TYPE_X86_64};
use goblin::mach::{Mach, MachO};

use crate::core::formats::BinaryFormat;

#[derive(Debug, Clone)]
pub struct CodeRegion {
    pub name: String,
    pub vaddr: u64,
    pub file_offset: usize,
    pub size: usize,
}

impl CodeRegion {
    pub fn file_end(&self) -> usize {
        self.file_offset.saturating_add(self.size)
    }
}

#[derive(Debug, Clone)]
pub struct RegionPlan {
    pub entry: u64,
    pub regions: Vec<CodeRegion>,
}

pub fn discover_regions(data: &[u8], format: BinaryFormat) -> RegionPlan {
    let fallback = || RegionPlan {
        entry: 0x1000,
        regions: vec![CodeRegion {
            name: "full".to_string(),
            vaddr: 0x1000,
            file_offset: 0,
            size: data.len(),
        }],
    };

    match format {
        BinaryFormat::Elf => {
            let Ok(elf) = goblin::elf::Elf::parse(data) else {
                return fallback();
            };
            let mut regions = Vec::new();
            for (idx, ph) in elf.program_headers.iter().enumerate() {
                if (ph.p_flags & goblin::elf::program_header::PF_X) == 0 || ph.p_filesz == 0 {
                    continue;
                }
                push_region(
                    &mut regions,
                    data.len(),
                    format!("phdr_{idx}"),
                    ph.p_vaddr,
                    ph.p_offset as usize,
                    ph.p_filesz as usize,
                );
            }
            if regions.is_empty() {
                for (idx, sh) in elf.section_headers.iter().enumerate() {
                    let exec =
                        (sh.sh_flags & (goblin::elf::section_header::SHF_EXECINSTR as u64)) != 0;
                    if !exec || sh.sh_size == 0 {
                        continue;
                    }
                    push_region(
                        &mut regions,
                        data.len(),
                        format!("shdr_{idx}"),
                        sh.sh_addr,
                        sh.sh_offset as usize,
                        sh.sh_size as usize,
                    );
                }
            }
            finalize(elf.entry, regions, fallback())
        }
        BinaryFormat::Pe => {
            let Ok(pe) = goblin::pe::PE::parse(data) else {
                return fallback();
            };
            let mut regions = Vec::new();
            for section in &pe.sections {
                let exec = (section.characteristics
                    & goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE)
                    != 0;
                if !exec || section.size_of_raw_data == 0 {
                    continue;
                }
                let name = section.name().unwrap_or(".text").trim_end_matches('\0');
                push_region(
                    &mut regions,
                    data.len(),
                    name.to_string(),
                    pe.image_base + section.virtual_address as u64,
                    section.pointer_to_raw_data as usize,
                    section.size_of_raw_data as usize,
                );
            }
            let entry = pe.image_base + pe.entry as u64;
            finalize(entry, regions, fallback())
        }
        BinaryFormat::MachO => {
            let Ok(mach) = Mach::parse(data) else {
                return fallback();
            };

            let mut entry = 0u64;
            let mut regions = Vec::new();
            match mach {
                Mach::Binary(bin) => {
                    if is_supported_macho_cputype(bin.header.cputype) {
                        entry = bin.entry;
                        collect_macho_exec_regions(&mut regions, data.len(), 0, "macho", &bin);
                    }
                }
                Mach::Fat(fat) => {
                    // x64 backend first: prefer x86_64 / x86 slices from universal binaries.
                    let mut arches = fat
                        .iter_arches()
                        .enumerate()
                        .filter_map(|(idx, arch)| arch.ok().map(|a| (idx, a)))
                        .collect::<Vec<_>>();
                    arches.sort_by_key(|(idx, arch)| (macho_arch_rank(arch.cputype), *idx));

                    for (idx, arch) in arches {
                        let arch_slice = arch.slice(data);
                        if arch_slice.is_empty() {
                            continue;
                        }
                        let Ok(bin) = MachO::parse(arch_slice, 0) else {
                            continue;
                        };
                        if !is_supported_macho_cputype(bin.header.cputype) {
                            continue;
                        }
                        if entry == 0 {
                            entry = bin.entry;
                        }
                        collect_macho_exec_regions(
                            &mut regions,
                            data.len(),
                            arch.offset as usize,
                            &format!("fat_{idx}"),
                            &bin,
                        );
                        if !regions.is_empty() {
                            break;
                        }
                    }
                }
            }

            finalize(entry, regions, fallback())
        }
        BinaryFormat::Unknown => fallback(),
    }
}

fn collect_macho_exec_regions(
    out: &mut Vec<CodeRegion>,
    data_len: usize,
    arch_file_base: usize,
    prefix: &str,
    macho: &MachO<'_>,
) {
    for seg in &macho.segments {
        if (seg.initprot & VM_PROT_EXECUTE) == 0 || seg.filesize == 0 {
            continue;
        }
        let name = seg.name().unwrap_or("__TEXT").trim_end_matches('\0');
        let Some(seg_fileoff) = usize::try_from(seg.fileoff).ok() else {
            continue;
        };
        let Some(seg_size) = usize::try_from(seg.filesize).ok() else {
            continue;
        };
        let file_offset = arch_file_base.saturating_add(seg_fileoff);
        push_region(
            out,
            data_len,
            format!("{prefix}:{name}"),
            seg.vmaddr,
            file_offset,
            seg_size,
        );
    }
}

fn is_supported_macho_cputype(cputype: u32) -> bool {
    matches!(cputype, CPU_TYPE_X86_64 | CPU_TYPE_X86)
}

fn macho_arch_rank(cputype: u32) -> u8 {
    match cputype {
        CPU_TYPE_X86_64 => 0,
        CPU_TYPE_X86 => 1,
        CPU_TYPE_ARM64 => 2,
        _ => 3,
    }
}

fn push_region(
    out: &mut Vec<CodeRegion>,
    data_len: usize,
    name: String,
    vaddr: u64,
    file_offset: usize,
    size: usize,
) {
    if file_offset >= data_len || size == 0 {
        return;
    }
    let bounded = size.min(data_len - file_offset);
    if bounded == 0 {
        return;
    }
    out.push(CodeRegion {
        name,
        vaddr,
        file_offset,
        size: bounded,
    });
}

fn finalize(entry: u64, mut regions: Vec<CodeRegion>, fallback: RegionPlan) -> RegionPlan {
    if regions.is_empty() {
        return fallback;
    }
    regions.sort_by_key(|r| r.vaddr);
    regions.dedup_by_key(|r| (r.vaddr, r.file_offset, r.size));
    let entry = if entry != 0 { entry } else { regions[0].vaddr };
    RegionPlan { entry, regions }
}

#[cfg(test)]
mod tests {
    use super::{discover_regions, is_supported_macho_cputype, macho_arch_rank};
    use crate::core::formats::BinaryFormat;

    #[test]
    fn falls_back_for_unknown() {
        let data = [1u8, 2, 3, 4];
        let plan = discover_regions(&data, BinaryFormat::Unknown);
        assert_eq!(plan.regions.len(), 1);
        assert_eq!(plan.regions[0].file_offset, 0);
        assert_eq!(plan.regions[0].size, 4);
    }

    #[test]
    fn only_x86_family_is_supported_for_macho_disassembly_now() {
        assert!(is_supported_macho_cputype(
            goblin::mach::constants::cputype::CPU_TYPE_X86_64
        ));
        assert!(is_supported_macho_cputype(
            goblin::mach::constants::cputype::CPU_TYPE_X86
        ));
        assert!(!is_supported_macho_cputype(
            goblin::mach::constants::cputype::CPU_TYPE_ARM64
        ));
    }

    #[test]
    fn arch_rank_prefers_x64_then_x86() {
        let x64 = goblin::mach::constants::cputype::CPU_TYPE_X86_64;
        let x86 = goblin::mach::constants::cputype::CPU_TYPE_X86;
        let arm64 = goblin::mach::constants::cputype::CPU_TYPE_ARM64;
        assert!(macho_arch_rank(x64) < macho_arch_rank(x86));
        assert!(macho_arch_rank(x86) < macho_arch_rank(arm64));
    }
}
