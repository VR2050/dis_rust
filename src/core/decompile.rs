use crate::core::ir::{IrBinOp, IrExpr, IrFunction, IrOp, IrTerminator, IrUnaryOp};
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone)]
pub struct PseudoFunction {
    pub name: String,
    pub body: String,
}

pub fn decompile_stub(ir: &IrFunction) -> PseudoFunction {
    let mut out = String::new();
    out.push_str("void ");
    out.push_str(&ir.name);
    out.push_str("() {\n");
    let index_map = build_index_map(ir);
    let mut emitted = BTreeSet::new();
    for (idx, block) in ir.blocks.iter().enumerate() {
        if emitted.contains(&block.label) {
            continue;
        }
        if let Some((then_idx, else_idx, join_idx)) = detect_if_else_join(ir, idx, &index_map) {
            emit_if_else(
                &mut out,
                ir,
                idx,
                then_idx,
                else_idx,
                join_idx,
                &mut emitted,
            );
            continue;
        }
        if let Some(loop_end_idx) = detect_simple_loop_end(ir, idx, &index_map) {
            emit_simple_while(&mut out, ir, idx, loop_end_idx, &mut emitted);
            continue;
        }
        emit_block(&mut out, block);
        emitted.insert(block.label.clone());
        emit_term(&mut out, &block.term, &block.ops);
    }
    out.push_str("}\n");
    PseudoFunction {
        name: ir.name.clone(),
        body: out,
    }
}

fn build_index_map(ir: &IrFunction) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (i, b) in ir.blocks.iter().enumerate() {
        map.insert(b.label.clone(), i);
    }
    map
}

fn detect_simple_loop_end(
    ir: &IrFunction,
    head_idx: usize,
    index_map: &HashMap<String, usize>,
) -> Option<usize> {
    let head = ir.blocks.get(head_idx)?;
    let IrTerminator::Branch {
        cond: _,
        cond_expr: _,
        then_tgt,
        else_tgt,
    } = &head.term
    else {
        return None;
    };
    let body_label = if let Some(i) = index_map.get(then_tgt) {
        if *i > head_idx {
            then_tgt
        } else if let Some(e) = else_tgt {
            let idx = *index_map.get(e)?;
            if idx > head_idx {
                e
            } else {
                return None;
            }
        } else {
            return None;
        }
    } else if let Some(e) = else_tgt {
        let idx = *index_map.get(e)?;
        if idx > head_idx {
            e
        } else {
            return None;
        }
    } else {
        return None;
    };
    let body_start = *index_map.get(body_label)?;
    for i in body_start..ir.blocks.len() {
        if let IrTerminator::Jump { target } = &ir.blocks[i].term
            && target == &head.label
        {
            return Some(i);
        }
    }
    None
}

fn emit_simple_while(
    out: &mut String,
    ir: &IrFunction,
    head_idx: usize,
    end_idx: usize,
    emitted: &mut BTreeSet<String>,
) {
    let head = &ir.blocks[head_idx];
    emit_block(out, head);
    emitted.insert(head.label.clone());

    let IrTerminator::Branch {
        cond,
        cond_expr,
        then_tgt,
        else_tgt,
    } = &head.term
    else {
        emit_term(out, &head.term, &head.ops);
        return;
    };

    let loop_cond = render_branch_expr(cond_expr.as_ref(), cond, &head.ops);
    let fallthrough_exit = else_tgt.as_deref().unwrap_or("exit");
    out.push_str("  while (");
    out.push_str(&loop_cond);
    out.push_str(") {\n");
    out.push_str("    // loop body from ");
    out.push_str(then_tgt);
    out.push('\n');

    for i in (head_idx + 1)..=end_idx {
        let b = &ir.blocks[i];
        emit_indented_block(out, b, "    ");
        emitted.insert(b.label.clone());
        match &b.term {
            IrTerminator::Jump { target } if target == &head.label => {}
            other => emit_indented_term(out, other, "    ", &b.ops),
        }
    }
    out.push_str("  }\n");
    out.push_str("  // loop exit: ");
    out.push_str(fallthrough_exit);
    out.push('\n');
}

fn detect_if_else_join(
    ir: &IrFunction,
    head_idx: usize,
    index_map: &HashMap<String, usize>,
) -> Option<(usize, usize, usize)> {
    let head = ir.blocks.get(head_idx)?;
    let IrTerminator::Branch {
        cond: _,
        cond_expr: _,
        then_tgt,
        else_tgt,
    } = &head.term
    else {
        return None;
    };
    let else_tgt = else_tgt.as_ref()?;
    let then_idx = *index_map.get(then_tgt)?;
    let else_idx = *index_map.get(else_tgt)?;
    if then_idx <= head_idx || else_idx <= head_idx {
        return None;
    }
    let then_join = jump_target(&ir.blocks[then_idx].term)?;
    let else_join = jump_target(&ir.blocks[else_idx].term)?;
    if then_join != else_join {
        return None;
    }
    let join_idx = *index_map.get(&then_join)?;
    if join_idx <= then_idx || join_idx <= else_idx {
        return None;
    }
    Some((then_idx, else_idx, join_idx))
}

fn jump_target(term: &IrTerminator) -> Option<String> {
    match term {
        IrTerminator::Jump { target } => Some(target.clone()),
        _ => None,
    }
}

fn emit_if_else(
    out: &mut String,
    ir: &IrFunction,
    head_idx: usize,
    then_idx: usize,
    else_idx: usize,
    join_idx: usize,
    emitted: &mut BTreeSet<String>,
) {
    let head = &ir.blocks[head_idx];
    let IrTerminator::Branch {
        cond,
        cond_expr,
        then_tgt: _,
        else_tgt: _,
    } = &head.term
    else {
        return;
    };
    emit_block(out, head);
    emitted.insert(head.label.clone());

    let expr = render_branch_expr(cond_expr.as_ref(), cond, &head.ops);
    out.push_str("  if (");
    out.push_str(&expr);
    out.push_str(") {\n");
    emit_indented_block(out, &ir.blocks[then_idx], "    ");
    out.push_str("  } else {\n");
    emit_indented_block(out, &ir.blocks[else_idx], "    ");
    out.push_str("  }\n");
    out.push_str("  // join: ");
    out.push_str(&ir.blocks[join_idx].label);
    out.push('\n');

    emitted.insert(ir.blocks[then_idx].label.clone());
    emitted.insert(ir.blocks[else_idx].label.clone());
    if join_idx > head_idx {
        emitted.insert(ir.blocks[join_idx].label.clone());
    }
}

fn emit_block(out: &mut String, block: &crate::core::ir::IrBlock) {
    out.push_str("  // ");
    out.push_str(&block.label);
    out.push_str(" @0x");
    out.push_str(&format!("{:x}", block.start));
    out.push('\n');
    for op in &block.ops {
        emit_op(out, op, "  ");
    }
}

fn emit_indented_block(out: &mut String, block: &crate::core::ir::IrBlock, indent: &str) {
    out.push_str(indent);
    out.push_str("// ");
    out.push_str(&block.label);
    out.push('\n');
    for op in &block.ops {
        emit_op(out, op, indent);
    }
}

fn emit_op(out: &mut String, op: &IrOp, indent: &str) {
    match op {
        IrOp::Assign { dst, src } => {
            out.push_str(indent);
            out.push_str(dst);
            out.push_str(" = ");
            out.push_str(src);
            out.push_str(";\n");
        }
        IrOp::Cmp { lhs, rhs } => {
            out.push_str(indent);
            out.push_str("cmp(");
            out.push_str(lhs);
            out.push_str(", ");
            out.push_str(rhs);
            out.push_str(");\n");
        }
        IrOp::Test { lhs, rhs } => {
            out.push_str(indent);
            out.push_str("test(");
            out.push_str(lhs);
            out.push_str(", ");
            out.push_str(rhs);
            out.push_str(");\n");
        }
        IrOp::Call { target } => {
            out.push_str(indent);
            out.push_str("call(");
            out.push_str(target);
            out.push_str(");\n");
        }
        IrOp::Raw(s) => {
            out.push_str(indent);
            out.push_str("ir(\"");
            out.push_str(s);
            out.push_str("\");\n");
        }
    }
}

fn emit_indented_term(out: &mut String, term: &IrTerminator, indent: &str, ops: &[IrOp]) {
    match term {
        IrTerminator::Fallthrough { next } => {
            if let Some(n) = next {
                out.push_str(indent);
                out.push_str("goto ");
                out.push_str(n);
                out.push_str(";\n");
            }
        }
        IrTerminator::Jump { target } => {
            out.push_str(indent);
            out.push_str("goto ");
            out.push_str(target);
            out.push_str(";\n");
        }
        IrTerminator::Branch {
            cond,
            cond_expr,
            then_tgt,
            else_tgt,
        } => {
            let expr = render_branch_expr(cond_expr.as_ref(), cond, ops);
            out.push_str(indent);
            out.push_str("if (");
            out.push_str(&expr);
            out.push_str(") goto ");
            out.push_str(then_tgt);
            out.push_str(";\n");
            if let Some(e) = else_tgt {
                out.push_str(indent);
                out.push_str("else goto ");
                out.push_str(e);
                out.push_str(";\n");
            }
        }
        IrTerminator::Return => {
            out.push_str(indent);
            out.push_str("return;\n");
        }
    }
}

fn emit_term(out: &mut String, term: &IrTerminator, ops: &[IrOp]) {
    emit_indented_term(out, term, "  ", ops);
}

fn render_branch_expr(cond_expr: Option<&IrExpr>, cond: &str, ops: &[IrOp]) -> String {
    cond_expr
        .map(render_expr)
        .unwrap_or_else(|| render_cond_expr(cond, ops))
}

fn render_expr(expr: &IrExpr) -> String {
    match expr {
        IrExpr::Const { value, .. } => value.to_string(),
        IrExpr::Reg(name) => name.clone(),
        IrExpr::Stack { base, offset } => {
            if *offset == 0 {
                format!("stack[{base}]")
            } else if *offset > 0 {
                format!("stack[{base}+0x{:x}]", offset)
            } else {
                format!("stack[{base}-0x{:x}]", -offset)
            }
        }
        IrExpr::Mem { addr, size } => {
            let prefix = size
                .map(|s| format!("mem{s}"))
                .unwrap_or_else(|| "mem".to_string());
            format!("{prefix}[{}]", render_expr(addr))
        }
        IrExpr::BinOp { op, lhs, rhs } => {
            format!(
                "{} {} {}",
                render_nested_expr(lhs),
                render_bin_op(*op),
                render_nested_expr(rhs)
            )
        }
        IrExpr::UnaryOp { op, expr } => {
            format!("{}{}", render_unary_op(*op), render_nested_expr(expr))
        }
        IrExpr::Call { target, args } => {
            let args = args.iter().map(render_expr).collect::<Vec<_>>().join(", ");
            format!("{target}({args})")
        }
        IrExpr::Cast { ty, expr } => format!("({ty:?}){}", render_nested_expr(expr)),
        IrExpr::Unknown(raw) => raw.clone(),
    }
}

fn render_nested_expr(expr: &IrExpr) -> String {
    match expr {
        IrExpr::BinOp { .. } => format!("({})", render_expr(expr)),
        _ => render_expr(expr),
    }
}

fn render_bin_op(op: IrBinOp) -> &'static str {
    match op {
        IrBinOp::Eq => "==",
        IrBinOp::Ne => "!=",
        IrBinOp::Gt => ">",
        IrBinOp::Ge => ">=",
        IrBinOp::Lt => "<",
        IrBinOp::Le => "<=",
        IrBinOp::Add => "+",
        IrBinOp::Sub => "-",
        IrBinOp::Mul => "*",
        IrBinOp::And => "&",
        IrBinOp::Or => "|",
        IrBinOp::Xor => "^",
        IrBinOp::Shl => "<<",
        IrBinOp::Shr => ">>",
        IrBinOp::Sar => ">>",
    }
}

fn render_unary_op(op: IrUnaryOp) -> &'static str {
    match op {
        IrUnaryOp::Not => "!",
        IrUnaryOp::Neg => "-",
    }
}

fn render_cond_expr(cond: &str, ops: &[IrOp]) -> String {
    if let Some((lhs, rhs)) = find_last_cmp(ops) {
        return match cond {
            "jz" | "je" => format!("{lhs} == {rhs}"),
            "jnz" | "jne" => format!("{lhs} != {rhs}"),
            "jg" => format!("{lhs} > {rhs}"),
            "jge" => format!("{lhs} >= {rhs}"),
            "jl" => format!("{lhs} < {rhs}"),
            "jle" => format!("{lhs} <= {rhs}"),
            _ => "cond".to_string(),
        };
    }
    match cond {
        "jz" | "je" => "zf == 1".to_string(),
        "jnz" | "jne" => "zf == 0".to_string(),
        "jg" => "sf == of && zf == 0".to_string(),
        "jge" => "sf == of".to_string(),
        "jl" => "sf != of".to_string(),
        "jle" => "sf != of || zf == 1".to_string(),
        "jcc" => "cond".to_string(),
        other => other.to_string(),
    }
}

fn find_last_cmp(ops: &[IrOp]) -> Option<(String, String)> {
    for op in ops.iter().rev() {
        if let IrOp::Cmp { lhs, rhs } = op {
            return Some((lhs.clone(), rhs.clone()));
        }
    }
    None
}
