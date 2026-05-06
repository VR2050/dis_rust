#[cfg(test)]
mod tests {
    use crate::core::decompile::decompile_stub;
    use crate::core::disasm::{Disassembler, Instruction, InstructionKind, StubDisassembler};
    use crate::core::ir::{IrBlock, IrFunction, IrOp, IrTerminator, lift_to_stub_ir};

    #[test]
    fn emits_branch_style_pseudocode() {
        let dis = StubDisassembler;
        let code = [0x75, 0x02, 0x90, 0xC3];
        let ins = dis.disassemble(&code, 0x1000);
        let ir = lift_to_stub_ir("entry", &ins);
        let pseudo = decompile_stub(&ir);
        assert!(pseudo.body.contains("if ("));
        assert!(pseudo.body.contains("goto"));
        assert!(pseudo.body.contains("return;"));
    }

    #[test]
    fn renders_structured_cmp_condition() {
        let dis = StubDisassembler;
        let code = [0x3D, 0x01, 0x00, 0x00, 0x00, 0x75, 0x02, 0xC3];
        let ins = dis.disassemble(&code, 0x1000);
        let ir = lift_to_stub_ir("entry", &ins);
        let pseudo = decompile_stub(&ir);
        assert!(pseudo.body.contains("if (eax != 1)"));
    }

    #[test]
    fn renders_structured_test_condition() {
        let ins = vec![
            Instruction {
                address: 0x1000,
                size: 2,
                mnemonic: "test".to_string(),
                op_str: "eax, eax".to_string(),
                kind: InstructionKind::Other,
                direct_target: None,
                indirect_candidate: None,
            },
            Instruction {
                address: 0x1002,
                size: 2,
                mnemonic: "je".to_string(),
                op_str: "0x1006".to_string(),
                kind: InstructionKind::JumpConditional,
                direct_target: Some(0x1006),
                indirect_candidate: None,
            },
            Instruction {
                address: 0x1004,
                size: 1,
                mnemonic: "ret".to_string(),
                op_str: String::new(),
                kind: InstructionKind::Return,
                direct_target: None,
                indirect_candidate: None,
            },
        ];
        let ir = lift_to_stub_ir("entry", &ins);
        let pseudo = decompile_stub(&ir);
        assert!(pseudo.body.contains("if (eax == 0)"));
    }

    #[test]
    fn recognizes_simple_while_loop() {
        let ir = IrFunction {
            name: "entry".to_string(),
            blocks: vec![
                IrBlock {
                    label: "bb_1000".to_string(),
                    start: 0x1000,
                    ops: vec![IrOp::Cmp {
                        lhs: "eax".to_string(),
                        rhs: "0".to_string(),
                    }],
                    term: IrTerminator::Branch {
                        cond: "jnz".to_string(),
                        cond_expr: None,
                        then_tgt: "bb_1002".to_string(),
                        else_tgt: Some("bb_1006".to_string()),
                    },
                },
                IrBlock {
                    label: "bb_1002".to_string(),
                    start: 0x1002,
                    ops: vec![IrOp::Raw("dec eax".to_string())],
                    term: IrTerminator::Jump {
                        target: "bb_1000".to_string(),
                    },
                },
                IrBlock {
                    label: "bb_1006".to_string(),
                    start: 0x1006,
                    ops: vec![],
                    term: IrTerminator::Return,
                },
            ],
        };
        let pseudo = decompile_stub(&ir);
        assert!(pseudo.body.contains("while (eax != 0)"));
        assert!(pseudo.body.contains("loop exit"));
    }

    #[test]
    fn recognizes_if_else_shape() {
        let ir = IrFunction {
            name: "entry".to_string(),
            blocks: vec![
                IrBlock {
                    label: "bb_1000".to_string(),
                    start: 0x1000,
                    ops: vec![IrOp::Cmp {
                        lhs: "eax".to_string(),
                        rhs: "1".to_string(),
                    }],
                    term: IrTerminator::Branch {
                        cond: "je".to_string(),
                        cond_expr: None,
                        then_tgt: "bb_1005".to_string(),
                        else_tgt: Some("bb_1008".to_string()),
                    },
                },
                IrBlock {
                    label: "bb_1005".to_string(),
                    start: 0x1005,
                    ops: vec![IrOp::Raw("call good".to_string())],
                    term: IrTerminator::Jump {
                        target: "bb_100b".to_string(),
                    },
                },
                IrBlock {
                    label: "bb_1008".to_string(),
                    start: 0x1008,
                    ops: vec![IrOp::Raw("call bad".to_string())],
                    term: IrTerminator::Jump {
                        target: "bb_100b".to_string(),
                    },
                },
                IrBlock {
                    label: "bb_100b".to_string(),
                    start: 0x100b,
                    ops: vec![],
                    term: IrTerminator::Return,
                },
            ],
        };
        let pseudo = decompile_stub(&ir);
        assert!(pseudo.body.contains("if (eax == 1) {"));
        assert!(pseudo.body.contains("} else {"));
        assert!(pseudo.body.contains("join: bb_100b"));
    }
}
