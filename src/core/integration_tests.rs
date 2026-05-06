#[cfg(test)]
mod tests {
    use crate::core::disasm::{DisasmBackend, build_disassembler, default_disassembler};
    use crate::core::function_recovery::recover_functions;
    use crate::core::metrics::compute_metrics;

    #[test]
    fn default_backend_end_to_end_metrics() {
        let dis = default_disassembler();
        let code = [0x90, 0xE8, 0, 0, 0, 0, 0x75, 0x02, 0xEB, 0x01, 0xC3];
        let (funcs, _stats) = recover_functions(dis.as_ref(), &code, 0x1000);
        let m = compute_metrics(&funcs);
        assert!(m.decoded_instructions > 0);
        assert!(m.recovered_functions > 0);
    }

    #[test]
    fn compare_stub_and_real_metrics() {
        let code = [0x90, 0xFF, 0xD0, 0x75, 0x02, 0xFF, 0xE0, 0xC3];
        let stub = build_disassembler(DisasmBackend::Stub);
        let real = build_disassembler(DisasmBackend::Real);

        let (stub_funcs, _) = recover_functions(stub.as_ref(), &code, 0x1000);
        let (real_funcs, _) = recover_functions(real.as_ref(), &code, 0x1000);
        let stub_m = compute_metrics(&stub_funcs);
        let real_m = compute_metrics(&real_funcs);

        assert!(stub_m.decoded_instructions > 0);
        assert!(real_m.decoded_instructions > 0);
        // real backend should classify at least as many indirect control-flow ops.
        assert!(real_m.indirect_branches >= stub_m.indirect_branches);
    }

    #[test]
    fn recovers_indirect_call_candidate_from_rip_pointer_slot() {
        let real = build_disassembler(DisasmBackend::Real);
        // 0x1000: ff 15 00 00 00 00   call qword ptr [rip]
        // 0x1006: 10 10 00 00 00 00 00 00   ; pointer to 0x1010
        // 0x100E: 90 90
        // 0x1010: c3
        let mut code = vec![0xFF, 0x15, 0x00, 0x00, 0x00, 0x00];
        code.extend_from_slice(&0x1010u64.to_le_bytes());
        code.extend_from_slice(&[0x90, 0x90, 0xC3]);

        let (funcs, _) = recover_functions(real.as_ref(), &code, 0x1000);
        let m = compute_metrics(&funcs);
        let indirect_count = m
            .source_counts
            .get("indirect_call_candidate")
            .copied()
            .unwrap_or(0);
        assert!(indirect_count >= 1);
    }
}
