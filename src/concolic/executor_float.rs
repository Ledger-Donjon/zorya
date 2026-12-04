// SPDX-FileCopyrightText: 2025 Ledger https://www.ledger.com - INSTITUT MINES TELECOM
//
// SPDX-License-Identifier: Apache-2.0

use super::ConcreteVar;
/// Focuses on implementing the execution of the FLOAT related opcodes from Ghidra's Pcode specification
/// This implementation relies on Ghidra 11.0.1 with the specfiles in /specfiles
use crate::{
    concolic::{ConcolicEnum, ConcolicVar, SymbolicVar},
    executor::ConcolicExecutor,
};
use parser::parser::{Inst, Opcode};
use std::io::Write;
use z3::ast::{Ast, Bool, BV};

macro_rules! log {
    ($logger:expr, $($arg:tt)*) => {{
        if ($logger).is_enabled() {
        writeln!($logger, $($arg)*).unwrap();
        }
    }};
}

fn build_symbolic_is_nan_32<'ctx>(ctx: &'ctx z3::Context, bv: &BV<'ctx>) -> Bool<'ctx> {
    // If `bv` is 64 bits, extract the lower 32 bits
    let size = bv.get_size();
    let v32 = if size == 32 {
        bv.clone()
    } else if size == 64 {
        bv.extract(31, 0)
    } else {
        return Bool::from_bool(ctx, false);
    };
    let exp = v32.extract(30, 23);
    let frac = v32.extract(22, 0);
    let exp_all_ones = exp._eq(&BV::from_u64(ctx, 0xFF, 8));
    let frac_nonzero = frac._eq(&BV::from_u64(ctx, 0, 23)).not();
    Bool::and(ctx, &[&exp_all_ones, &frac_nonzero])
}

fn build_symbolic_is_nan_64<'ctx>(ctx: &'ctx z3::Context, bv: &BV<'ctx>) -> Bool<'ctx> {
    if bv.get_size() != 64 {
        return Bool::from_bool(ctx, false);
    }
    let exp = bv.extract(62, 52);
    let frac = bv.extract(51, 0);
    let exp_all_ones = exp._eq(&BV::from_u64(ctx, 0x7FF, 11));
    let frac_nonzero = frac._eq(&BV::from_u64(ctx, 0, 52)).not();
    Bool::and(ctx, &[&exp_all_ones, &frac_nonzero])
}

fn check_concrete_is_nan(concrete_u64: u64, bit_size: u32) -> Result<bool, String> {
    match bit_size {
        32 => {
            let val_f32 = f32::from_bits(concrete_u64 as u32);
            Ok(val_f32.is_nan())
        }
        64 => {
            let val_f64 = f64::from_bits(concrete_u64);
            Ok(val_f64.is_nan())
        }
        _ => Err(format!("Unsupported float size = {}", bit_size)),
    }
}

fn check_symbolic_is_nan<'ctx>(
    ctx: &'ctx z3::Context,
    bv: &BV<'ctx>,
    bit_size: u32,
) -> Result<Bool<'ctx>, String> {
    match bit_size {
        32 => Ok(build_symbolic_is_nan_32(ctx, bv)),
        64 => Ok(build_symbolic_is_nan_64(ctx, bv)),
        _ => Err(format!("Unsupported float size = {}", bit_size)),
    }
}

fn is_concrete_float(var: &ConcolicEnum<'_>) -> bool {
    match var {
        ConcolicEnum::MemoryValue(mem) => mem.symbolic.as_u64().is_some(),
        ConcolicEnum::CpuConcolicValue(cpu) => match &cpu.symbolic {
            SymbolicVar::Int(bv) => bv.as_u64().is_some(),
            SymbolicVar::Float(_) => true,
            _ => false,
        },
        ConcolicEnum::ConcolicVar(v) => match &v.symbolic {
            SymbolicVar::Int(bv) => bv.as_u64().is_some(),
            SymbolicVar::Float(_) => true,
            _ => false,
        },
    }
}

fn extract_float_bv<'ctx>(
    ctx: &'ctx z3::Context,
    var: &ConcolicEnum<'ctx>,
    bit_size: u32,
) -> BV<'ctx> {
    let concrete_bits = var.get_concrete_value();
    let bv = match var {
        ConcolicEnum::MemoryValue(mem) => mem.symbolic.clone(),
        ConcolicEnum::CpuConcolicValue(cpu) => match &cpu.symbolic {
            SymbolicVar::Float(_) => BV::from_u64(ctx, concrete_bits, bit_size),
            _ => cpu.symbolic.to_bv(ctx),
        },
        ConcolicEnum::ConcolicVar(v) => match &v.symbolic {
            SymbolicVar::Float(_) => BV::from_u64(ctx, concrete_bits, bit_size),
            _ => v.symbolic.to_bv(ctx),
        },
    };
    let sz = bv.get_size();
    if sz == bit_size {
        bv
    } else if sz > bit_size {
        bv.extract(bit_size - 1, 0)
    } else {
        bv.zero_ext(bit_size - sz)
    }
}

/// Map an IEEE-754 bit pattern to an unsigned bitvector whose `bvult` order
/// matches the numeric order of all non-NaN floats (`-Inf < ... < -0.0 < +0.0 < ... < +Inf`).
fn ieee_order_key<'ctx>(ctx: &'ctx z3::Context, bv: &BV<'ctx>, bit_size: u32) -> BV<'ctx> {
    let sign_mask = BV::from_u64(ctx, 1u64 << (bit_size - 1), bit_size);
    let zero = BV::from_u64(ctx, 0, bit_size);
    let is_neg = bv.bvand(&sign_mask)._eq(&zero).not();
    is_neg.ite(&bv.bvnot(), &bv.bvxor(&sign_mask))
}

#[derive(Clone, Copy)]
enum FloatCmpKind {
    Equal,
    NotEqual,
    Less,
    LessEqual,
}

fn build_symbolic_float_cmp<'ctx>(
    ctx: &'ctx z3::Context,
    a: &BV<'ctx>,
    b: &BV<'ctx>,
    bit_size: u32,
    kind: FloatCmpKind,
) -> Result<Bool<'ctx>, String> {
    let a_nan = check_symbolic_is_nan(ctx, a, bit_size)?;
    let b_nan = check_symbolic_is_nan(ctx, b, bit_size)?;
    let both_ordered = Bool::or(ctx, &[&a_nan, &b_nan]).not();

    let mag_mask = BV::from_u64(ctx, (1u64 << (bit_size - 1)) - 1, bit_size);
    let zero = BV::from_u64(ctx, 0, bit_size);
    let a_zero = a.bvand(&mag_mask)._eq(&zero);
    let b_zero = b.bvand(&mag_mask)._eq(&zero);
    let both_zero = Bool::and(ctx, &[&a_zero, &b_zero]);

    let res = match kind {
        FloatCmpKind::Equal => {
            let eq_bits = a._eq(b);
            Bool::and(
                ctx,
                &[&both_ordered, &Bool::or(ctx, &[&eq_bits, &both_zero])],
            )
        }
        FloatCmpKind::NotEqual => {
            let eq_bits = a._eq(b);
            Bool::and(
                ctx,
                &[&both_ordered, &Bool::or(ctx, &[&eq_bits, &both_zero])],
            )
            .not()
        }
        FloatCmpKind::Less => {
            let ka = ieee_order_key(ctx, a, bit_size);
            let kb = ieee_order_key(ctx, b, bit_size);
            Bool::and(ctx, &[&both_ordered, &both_zero.not(), &ka.bvult(&kb)])
        }
        FloatCmpKind::LessEqual => {
            let ka = ieee_order_key(ctx, a, bit_size);
            let kb = ieee_order_key(ctx, b, bit_size);
            Bool::and(
                ctx,
                &[&both_ordered, &Bool::or(ctx, &[&both_zero, &ka.bvule(&kb)])],
            )
        }
    };
    Ok(res)
}

fn store_float_result<'ctx>(
    executor: &mut ConcolicExecutor<'ctx>,
    instruction: &Inst,
    result_bits: u64,
    result_symbolic_bv: BV<'ctx>,
) -> Result<(), String> {
    log!(
        executor.state.logger,
        "*** Result of {:?}: bits=0x{:x}",
        instruction.opcode,
        result_bits
    );
    let result_value = ConcolicVar::new_concrete_and_symbolic_int(
        result_bits,
        result_symbolic_bv,
        executor.context,
    );
    executor.handle_output(instruction.output.as_ref(), result_value)
}

/// Dispatch any floating-point P-code opcode without monomorphization bloat.
pub fn execute_float_opcode(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    match instruction.opcode {
        Opcode::FloatAdd => exec_float_binop(executor, instruction, |a, b| a + b, |a, b| a + b),
        Opcode::FloatSub => exec_float_binop(executor, instruction, |a, b| a - b, |a, b| a - b),
        Opcode::FloatMult => exec_float_binop(executor, instruction, |a, b| a * b, |a, b| a * b),
        Opcode::FloatDiv => exec_float_binop(executor, instruction, |a, b| a / b, |a, b| a / b),
        Opcode::FloatAbs => exec_float_sign_op(executor, instruction, false),
        Opcode::FloatNeg => exec_float_sign_op(executor, instruction, true),
        Opcode::FloatSqrt => exec_float_unop(
            executor,
            instruction,
            |b| f32::from_bits(b).sqrt().to_bits(),
            |b| f64::from_bits(b).sqrt().to_bits(),
        ),
        Opcode::FloatFloor => exec_float_unop(
            executor,
            instruction,
            |b| f32::from_bits(b).floor().to_bits(),
            |b| f64::from_bits(b).floor().to_bits(),
        ),
        Opcode::Ceil => exec_float_unop(
            executor,
            instruction,
            |b| f32::from_bits(b).ceil().to_bits(),
            |b| f64::from_bits(b).ceil().to_bits(),
        ),
        Opcode::Round => exec_float_unop(
            executor,
            instruction,
            |b| f32::from_bits(b).round_ties_even().to_bits(),
            |b| f64::from_bits(b).round_ties_even().to_bits(),
        ),
        Opcode::Float2Float => exec_float2float(executor, instruction),
        Opcode::FloatEqual => exec_float_cmp(executor, instruction, FloatCmpKind::Equal),
        Opcode::FloatNotEqual => exec_float_cmp(executor, instruction, FloatCmpKind::NotEqual),
        Opcode::FloatLess => exec_float_cmp(executor, instruction, FloatCmpKind::Less),
        Opcode::FloatLessEqual => exec_float_cmp(executor, instruction, FloatCmpKind::LessEqual),
        Opcode::FloatNaN => handle_float_nan(executor, instruction),
        Opcode::Trunc => handle_trunc(executor, instruction),
        other => Err(format!("Unsupported float opcode: {:?}", other)),
    }
}

pub fn handle_float_nan(executor: &mut ConcolicExecutor, inst: Inst) -> Result<(), String> {
    if inst.inputs.len() != 1 {
        return Err("Bad FLOAT_NAN (needs 1 input)".to_string());
    }
    let varnode_size_bits = inst.inputs[0].size.to_bitvector_size();
    let input_enum = executor.varnode_to_concolic(&inst.inputs[0])?;
    let concrete_bits = input_enum.get_concrete_value();
    let res_bool = check_concrete_is_nan(concrete_bits, varnode_size_bits)?;
    let res_sym = if is_concrete_float(&input_enum) {
        Bool::from_bool(executor.context, res_bool)
    } else {
        let symbolic_bv = extract_float_bv(executor.context, &input_enum, varnode_size_bits);
        check_symbolic_is_nan(executor.context, &symbolic_bv, varnode_size_bits)?
    };

    let out_var = inst.output.as_ref().ok_or("No output varnode")?;
    let result_concolic = ConcolicVar {
        concrete: ConcreteVar::Bool(res_bool),
        symbolic: SymbolicVar::Bool(res_sym),
        ctx: executor.context,
    };
    executor.handle_output(Some(out_var), result_concolic)
}

pub fn handle_float_equal(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    if instruction.opcode != Opcode::FloatEqual {
        return Err("Invalid instruction format for FLOAT_EQUAL".to_string());
    }
    exec_float_cmp(executor, instruction, FloatCmpKind::Equal)
}

pub fn handle_float_less(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    if instruction.opcode != Opcode::FloatLess {
        return Err("Invalid instruction format for FLOAT_LESS".to_string());
    }
    exec_float_cmp(executor, instruction, FloatCmpKind::Less)
}

fn exec_float_cmp(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
    cmp_kind: FloatCmpKind,
) -> Result<(), String> {
    if instruction.inputs.len() != 2 {
        return Err(format!(
            "Invalid instruction format for {:?}",
            instruction.opcode
        ));
    }

    let input_size_bits = instruction.inputs[0].size.to_bitvector_size();
    let input0_var = executor
        .varnode_to_concolic(&instruction.inputs[0])
        .map_err(|e| e.to_string())?;
    let input1_var = executor
        .varnode_to_concolic(&instruction.inputs[1])
        .map_err(|e| e.to_string())?;

    let b0 = input0_var.get_concrete_value();
    let b1 = input1_var.get_concrete_value();

    let result_concrete = match input_size_bits {
        32 => {
            let (a, b) = (f32::from_bits(b0 as u32), f32::from_bits(b1 as u32));
            match cmp_kind {
                FloatCmpKind::Equal => a == b,
                FloatCmpKind::NotEqual => a != b,
                FloatCmpKind::Less => a < b,
                FloatCmpKind::LessEqual => a <= b,
            }
        }
        64 => {
            let (a, b) = (f64::from_bits(b0), f64::from_bits(b1));
            match cmp_kind {
                FloatCmpKind::Equal => a == b,
                FloatCmpKind::NotEqual => a != b,
                FloatCmpKind::Less => a < b,
                FloatCmpKind::LessEqual => a <= b,
            }
        }
        _ => {
            return Err(format!(
                "Unsupported float size for {:?}: {} bits",
                instruction.opcode, input_size_bits
            ));
        }
    };

    let result_symbolic = if is_concrete_float(&input0_var) && is_concrete_float(&input1_var) {
        Bool::from_bool(executor.context, result_concrete)
    } else {
        let sym0 = extract_float_bv(executor.context, &input0_var, input_size_bits);
        let sym1 = extract_float_bv(executor.context, &input1_var, input_size_bits);
        build_symbolic_float_cmp(executor.context, &sym0, &sym1, input_size_bits, cmp_kind)?
    };

    let output_varnode = instruction.output.as_ref().ok_or_else(|| {
        format!(
            "Output varnode not specified for {:?} instruction",
            instruction.opcode
        )
    })?;
    let result_value = ConcolicVar::new_concrete_and_symbolic_bool(
        result_concrete,
        result_symbolic,
        executor.context,
        output_varnode.size.to_bitvector_size(),
    );

    executor.handle_output(Some(output_varnode), result_value)
}

fn exec_float_binop(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
    op_f32: fn(f32, f32) -> f32,
    op_f64: fn(f64, f64) -> f64,
) -> Result<(), String> {
    if instruction.inputs.len() != 2 {
        return Err(format!(
            "Invalid instruction format for {:?}",
            instruction.opcode
        ));
    }

    let input0_var = executor
        .varnode_to_concolic(&instruction.inputs[0])
        .map_err(|e| e.to_string())?;
    let input1_var = executor
        .varnode_to_concolic(&instruction.inputs[1])
        .map_err(|e| e.to_string())?;
    let output_size_bits = instruction
        .output
        .as_ref()
        .ok_or_else(|| format!("Output varnode not specified for {:?}", instruction.opcode))?
        .size
        .to_bitvector_size();

    let b0 = input0_var.get_concrete_value();
    let b1 = input1_var.get_concrete_value();
    let result_bits = match output_size_bits {
        32 => op_f32(f32::from_bits(b0 as u32), f32::from_bits(b1 as u32)).to_bits() as u64,
        64 => op_f64(f64::from_bits(b0), f64::from_bits(b1)).to_bits(),
        _ => {
            return Err(format!(
                "Unsupported float size for {:?}: {} bits",
                instruction.opcode, output_size_bits
            ));
        }
    };

    let result_symbolic_bv = BV::from_u64(executor.context, result_bits, output_size_bits);
    store_float_result(executor, &instruction, result_bits, result_symbolic_bv)
}

fn exec_float_unop(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
    op_f32_bits: fn(u32) -> u32,
    op_f64_bits: fn(u64) -> u64,
) -> Result<(), String> {
    if instruction.inputs.len() != 1 {
        return Err(format!(
            "Invalid instruction format for {:?}",
            instruction.opcode
        ));
    }

    let input_var = executor
        .varnode_to_concolic(&instruction.inputs[0])
        .map_err(|e| e.to_string())?;
    let output_size_bits = instruction
        .output
        .as_ref()
        .ok_or_else(|| format!("Output varnode not specified for {:?}", instruction.opcode))?
        .size
        .to_bitvector_size();

    let input_bits = input_var.get_concrete_value();
    let result_bits = match output_size_bits {
        32 => op_f32_bits(input_bits as u32) as u64,
        64 => op_f64_bits(input_bits),
        _ => {
            return Err(format!(
                "Unsupported float size for {:?}: {} bits",
                instruction.opcode, output_size_bits
            ));
        }
    };

    let result_symbolic_bv = BV::from_u64(executor.context, result_bits, output_size_bits);
    store_float_result(executor, &instruction, result_bits, result_symbolic_bv)
}

/// Sign-bit ops (`FloatAbs` clears the sign bit; `FloatNeg` flips it) with
/// exact symbolic BV propagation and a zero-clone concrete fast path.
fn exec_float_sign_op(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
    is_neg: bool,
) -> Result<(), String> {
    if instruction.inputs.len() != 1 {
        return Err(format!(
            "Invalid instruction format for {:?}",
            instruction.opcode
        ));
    }

    let input_var = executor
        .varnode_to_concolic(&instruction.inputs[0])
        .map_err(|e| e.to_string())?;
    let output_size_bits = instruction
        .output
        .as_ref()
        .ok_or_else(|| format!("Output varnode not specified for {:?}", instruction.opcode))?
        .size
        .to_bitvector_size();

    let (sign_bit, mag_mask, width_mask) = match output_size_bits {
        32 => (0x8000_0000u64, 0x7FFF_FFFFu64, 0xFFFF_FFFFu64),
        64 => (0x8000_0000_0000_0000u64, 0x7FFF_FFFF_FFFF_FFFFu64, u64::MAX),
        _ => {
            return Err(format!(
                "Unsupported float size for {:?}: {} bits",
                instruction.opcode, output_size_bits
            ));
        }
    };

    let raw = input_var.get_concrete_value() & width_mask;
    let result_bits = if is_neg {
        raw ^ sign_bit
    } else {
        raw & mag_mask
    };

    let result_symbolic_bv = if is_concrete_float(&input_var) {
        BV::from_u64(executor.context, result_bits, output_size_bits)
    } else {
        let input_bv = extract_float_bv(executor.context, &input_var, output_size_bits);
        if is_neg {
            input_bv.bvxor(&BV::from_u64(executor.context, sign_bit, output_size_bits))
        } else {
            input_bv.bvand(&BV::from_u64(executor.context, mag_mask, output_size_bits))
        }
    };

    store_float_result(executor, &instruction, result_bits, result_symbolic_bv)
}

fn exec_float2float(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    if instruction.inputs.len() != 1 {
        return Err("Invalid instruction format for FLOAT_FLOAT2FLOAT".to_string());
    }

    let input_size_bits = instruction.inputs[0].size.to_bitvector_size();
    let input_var = executor
        .varnode_to_concolic(&instruction.inputs[0])
        .map_err(|e| e.to_string())?;
    let output_size_bits = instruction
        .output
        .as_ref()
        .ok_or("Output varnode not specified for FLOAT_FLOAT2FLOAT")?
        .size
        .to_bitvector_size();

    let input_bits = input_var.get_concrete_value();
    let (result_bits, result_symbolic_bv) = match (input_size_bits, output_size_bits) {
        (32, 64) => {
            let bits = (f32::from_bits(input_bits as u32) as f64).to_bits();
            (bits, BV::from_u64(executor.context, bits, 64))
        }
        (64, 32) => {
            let bits = (f64::from_bits(input_bits) as f32).to_bits() as u64;
            (bits, BV::from_u64(executor.context, bits, 32))
        }
        (32, 32) | (64, 64) => {
            let bits = if output_size_bits == 32 {
                input_bits & 0xFFFF_FFFF
            } else {
                input_bits
            };
            let sym = if is_concrete_float(&input_var) {
                BV::from_u64(executor.context, bits, output_size_bits)
            } else {
                extract_float_bv(executor.context, &input_var, output_size_bits)
            };
            (bits, sym)
        }
        _ => {
            return Err(format!(
                "Unsupported float sizes for FLOAT_FLOAT2FLOAT: {} -> {} bits",
                input_size_bits, output_size_bits
            ));
        }
    };

    store_float_result(executor, &instruction, result_bits, result_symbolic_bv)
}

/// TRUNC: Float to Integer conversion (truncate towards zero)
/// Converts a floating-point value to a signed integer by dropping the fractional part
/// Symbolic oracle for float-to-int truncation overflow.
///
/// Inspects the IEEE-754 fields of the symbolic input directly (the codebase
/// stores floats as their bit pattern in BVs — see `to_bv` in `symbolic_var.rs`)
/// and asks Z3 whether there is a model where the float input is NaN, ±Inf,
/// or has a magnitude that does not fit in a signed N-bit destination, under
/// the current path constraints.
///
/// Gating mirrors the INT_MULT / INT_ADD overflow oracles:
///   * the symbolic input must not be a Z3 numeral constant,
///   * at least one tracked function-mode argument must appear in the
///     symbolic expression of the input,
///   * destination width must be 8/16/32/64 bits and source must be 32/64.
fn try_check_trunc_overflow<'ctx>(
    executor: &mut ConcolicExecutor<'ctx>,
    input_var: &ConcolicEnum<'ctx>,
    input_size_bits: u32,
    output_size_bits: u32,
) {
    if executor.function_symbolic_arguments.is_empty() {
        return;
    }
    if input_size_bits != 32 && input_size_bits != 64 {
        return;
    }
    if !matches!(output_size_bits, 8 | 16 | 32 | 64) {
        return;
    }

    let ctx = executor.context;
    let input_bv_full = input_var.get_symbolic_value_bv(ctx);
    // Skip if the input is just a Z3 numeral constant — overflow is then
    // a fixed property and there is nothing to solve for.
    if input_bv_full.as_u64().is_some() {
        return;
    }

    // The BV may be wider than the float (e.g. 80 or 128 bits when read
    // from a register slot).  Take the low `input_size_bits` for the
    // IEEE-754 layout.
    let input_bv = if input_bv_full.get_size() == input_size_bits {
        input_bv_full.clone()
    } else if input_bv_full.get_size() > input_size_bits {
        input_bv_full.extract(input_size_bits - 1, 0)
    } else {
        // Source narrower than declared float width — bail out, this
        // would not be a real cvttsd2si lowering.
        return;
    };

    let expr = format!("{:?}", input_bv);
    let source_lang = std::env::var("SOURCE_LANG").unwrap_or_else(|_| "go".to_string());
    let involves_tracked = executor
        .function_symbolic_arguments
        .iter()
        .any(|(_, sym_var)| {
            if let SymbolicVar::Int(bv) = sym_var {
                let z3_name = format!("{:?}", bv);
                if source_lang == "c" {
                    expr.contains(&z3_name)
                } else {
                    let is_pointer_metadata =
                        z3_name.contains("__ptr") || z3_name.contains("__cap");
                    !is_pointer_metadata && expr.contains(&z3_name)
                }
            } else {
                false
            }
        });
    if !involves_tracked {
        return;
    }

    // IEEE-754 field layout for the input float.
    let (exp_high, exp_low, frac_high, frac_low, exp_bits, exp_all_ones, bias_plus_n_minus_1) = {
        let n_minus_1 = (output_size_bits as i64) - 1;
        match input_size_bits {
            32 => {
                let bias: i64 = 127;
                (
                    30u32,
                    23u32,
                    22u32,
                    0u32,
                    8u32,
                    0xFFu64,
                    (bias + n_minus_1) as u64,
                )
            }
            64 => {
                let bias: i64 = 1023;
                (
                    62u32,
                    52u32,
                    51u32,
                    0u32,
                    11u32,
                    0x7FFu64,
                    (bias + n_minus_1) as u64,
                )
            }
            _ => return,
        }
    };

    let exp = input_bv.extract(exp_high, exp_low);
    let frac = input_bv.extract(frac_high, frac_low);

    let exp_all_ones_bv = BV::from_u64(ctx, exp_all_ones, exp_bits);
    let frac_zero = frac._eq(&BV::from_u64(ctx, 0, frac.get_size()));
    let exp_is_max = exp._eq(&exp_all_ones_bv);

    // NaN: exp == all-ones AND frac != 0
    let is_nan = Bool::and(ctx, &[&exp_is_max, &frac_zero.clone().not()]);
    // ±Inf: exp == all-ones AND frac == 0
    let is_inf = Bool::and(ctx, &[&exp_is_max, &frac_zero]);
    // |v| ≥ 2^(N-1) iff exp ≥ bias + (N-1)  (also catches all-ones)
    let threshold_bv = BV::from_u64(ctx, bias_plus_n_minus_1, exp_bits);
    let too_large = exp.bvuge(&threshold_bv);

    let overflow_condition = Bool::or(ctx, &[&is_nan, &is_inf, &too_large]);

    log!(
        executor.state.logger.clone(),
        "[OVERFLOW-CHECK] Checking for float-to-int truncation overflow at 0x{:x} (f{} → i{})",
        executor.current_address.unwrap_or(0),
        input_size_bits,
        output_size_bits
    );

    let solver = z3::Solver::new(ctx);
    solver.assert(&overflow_condition);
    for constraint in &executor.constraint_vector {
        solver.assert(constraint);
    }

    let solve_start = std::time::Instant::now();
    let solve_result = solver.check();
    let solve_elapsed = solve_start.elapsed();
    crate::Z3_CUMULATIVE_MS.fetch_add(
        solve_elapsed.as_millis() as u64,
        std::sync::atomic::Ordering::Relaxed,
    );

    log!(
        executor.state.logger.clone(),
        "[Z3-SOLVER] Float-to-int overflow check at TRUNC took {:.3}s (result: {:?})",
        solve_elapsed.as_secs_f64(),
        solve_result
    );

    if solve_result != z3::SatResult::Sat {
        return;
    }

    eprintln!(
        "[Z3-SOLVER] Float-to-int overflow check took {:.3}s",
        solve_elapsed.as_secs_f64()
    );

    log!(executor.state.logger.clone(), "~~~~~~~~~~~");
    log!(
        executor.state.logger.clone(),
        "SATISFIABLE: Float-to-int truncation overflow detected — \
         f{} input can be NaN / ±Inf / |v| ≥ 2^{} so the i{} cast is \
         implementation-defined (silent integrity bug, no Go panic)",
        input_size_bits,
        output_size_bits.saturating_sub(1),
        output_size_bits
    );
    log!(executor.state.logger.clone(), "~~~~~~~~~~~");

    let model = match solver.get_model() {
        Some(m) => m,
        None => return,
    };
    let addr = executor.current_address.unwrap_or(0);

    let evaluation_content =
        crate::state::evaluate_z3::build_unified_evaluation_content(&model, executor, None, None);

    for line in evaluation_content.text.lines() {
        log!(executor.state.logger.clone(), "{}", line);
    }

    let elapsed = Some(crate::state::evaluate_z3::get_elapsed_since_start());
    let detection_method = if executor.is_overlay_mode() {
        "Exploring the not taken path with Overlay Execution"
    } else {
        "Float-to-int truncation overflow: input float can be NaN/±Inf or |v| ≥ 2^(N-1) for the destination integer width"
    };
    if let Err(e) = crate::state::evaluate_z3::log_sat_state_to_file_and_terminal(
        &evaluation_content,
        &std::env::var("MODE").unwrap_or_else(|_| "unknown".to_string()),
        Some(addr),
        elapsed,
        Some(addr),
        Some("TRUNC"),
        Some(detection_method),
    ) {
        log!(
            executor.state.logger.clone(),
            "WARNING: Failed to write trunc-overflow SAT state to file: {}",
            e
        );
    }

    let det_line = format!("Detection method: {}", detection_method);
    crate::state::evaluate_z3::report_vulnerability(
        &mut executor.state.logger.clone(),
        "Float-to-int truncation overflow",
        addr,
        &[
            "Opcode: TRUNC",
            &det_line,
            &format!(
                "f{} input can be NaN / ±Inf / |v| ≥ 2^{} so the i{} cast is implementation-defined",
                input_size_bits,
                output_size_bits.saturating_sub(1),
                output_size_bits
            ),
            "More details in: results/FOUND_SAT_STATE.txt",
        ],
    );
}

pub fn handle_trunc(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    if instruction.opcode != Opcode::Trunc || instruction.inputs.len() != 1 {
        return Err("Invalid instruction format for TRUNC".to_string());
    }

    log!(
        executor.state.logger.clone(),
        "* Fetching floating-point input for TRUNC"
    );

    let input_var = executor
        .varnode_to_concolic(&instruction.inputs[0])
        .map_err(|e| e.to_string())?;

    // Get input and output sizes
    let input_size_bits = instruction.inputs[0].size.to_bitvector_size();
    let output_size_bits = instruction
        .output
        .as_ref()
        .ok_or("Output varnode not specified for TRUNC")?
        .size
        .to_bitvector_size();

    // ── Float-to-int truncation overflow check ─────────────────────────
    // TRUNC lifts cvttsd2si/cvttss2si — the float-to-signed-int conversion
    // When the source is NaN / ±Inf / out of the destination integer range,
    // x86 returns the "integer indefinite" pattern (0x80…0) and Go does NOT
    // raise any runtime check.
    //
    // The oracle parses the IEEE-754 exponent/fraction fields of the
    // symbolic input bit-pattern and asks Z3 whether there is a model
    // such that:
    //    v is NaN ∨ v is ±Inf ∨ |v| ≥ 2^(N-1)
    // where N = output_size_bits, under the accumulated path constraints.
    try_check_trunc_overflow(executor, &input_var, input_size_bits, output_size_bits);
    // ── End float-to-int overflow check ────────────────────────────────

    // Read the input as bit pattern
    let input_bits = input_var.get_concrete_value();

    // Convert floating-point to integer by truncating
    let result_int = if input_size_bits == 32 {
        // 32-bit float (f32) to integer
        let input_f32 = f32::from_bits(input_bits as u32);

        if input_f32.is_nan() {
            log!(
                executor.state.logger.clone(),
                "TRUNC: Input is NaN, returning 0"
            );
            0i64
        } else if input_f32.is_infinite() {
            log!(
                executor.state.logger.clone(),
                "TRUNC: Input is infinite ({}), clamping to max/min",
                if input_f32.is_sign_positive() {
                    "+inf"
                } else {
                    "-inf"
                }
            );
            // Clamp to output range
            if input_f32.is_sign_positive() {
                match output_size_bits {
                    8 => i8::MAX as i64,
                    16 => i16::MAX as i64,
                    32 => i32::MAX as i64,
                    64 => i64::MAX,
                    _ => i64::MAX,
                }
            } else {
                match output_size_bits {
                    8 => i8::MIN as i64,
                    16 => i16::MIN as i64,
                    32 => i32::MIN as i64,
                    64 => i64::MIN,
                    _ => i64::MIN,
                }
            }
        } else {
            // Normal truncation: round towards zero
            input_f32.trunc() as i64
        }
    } else if input_size_bits == 64 {
        // 64-bit float (f64) to integer
        let input_f64 = f64::from_bits(input_bits);

        if input_f64.is_nan() {
            log!(
                executor.state.logger.clone(),
                "TRUNC: Input is NaN, returning 0"
            );
            0i64
        } else if input_f64.is_infinite() {
            log!(
                executor.state.logger.clone(),
                "TRUNC: Input is infinite ({}), clamping to max/min",
                if input_f64.is_sign_positive() {
                    "+inf"
                } else {
                    "-inf"
                }
            );
            // Clamp to output range
            if input_f64.is_sign_positive() {
                match output_size_bits {
                    8 => i8::MAX as i64,
                    16 => i16::MAX as i64,
                    32 => i32::MAX as i64,
                    64 => i64::MAX,
                    _ => i64::MAX,
                }
            } else {
                match output_size_bits {
                    8 => i8::MIN as i64,
                    16 => i16::MIN as i64,
                    32 => i32::MIN as i64,
                    64 => i64::MIN,
                    _ => i64::MIN,
                }
            }
        } else {
            // Normal truncation: round towards zero
            input_f64.trunc() as i64
        }
    } else {
        return Err(format!(
            "Unsupported input float size for TRUNC: {} bits (expected 32 or 64)",
            input_size_bits
        ));
    };

    // Convert to unsigned representation for the output
    let result_u64 = result_int as u64;

    // Mask the result to fit the output size
    let result_masked = if output_size_bits < 64 {
        result_u64 & ((1u64 << output_size_bits) - 1)
    } else {
        result_u64
    };

    log!(
        executor.state.logger.clone(),
        "*** Result of TRUNC: {} (0x{:x}) -> integer output 0x{:x} ({} bits)",
        if input_size_bits == 32 {
            f32::from_bits(input_bits as u32) as f64
        } else {
            f64::from_bits(input_bits)
        },
        input_bits,
        result_masked,
        output_size_bits
    );

    // Create symbolic bitvector from the concrete result
    // For now, use concrete symbolic value since float-to-int conversion is complex symbolically
    let result_symbolic_bv = BV::from_u64(executor.context, result_masked, output_size_bits);

    // Create an integer ConcolicVar with the truncated result
    let result_value = ConcolicVar::new_concrete_and_symbolic_int(
        result_masked,
        result_symbolic_bv,
        executor.context,
    );

    // Handle the result based on the output varnode
    executor.handle_output(instruction.output.as_ref(), result_value.clone())?;

    // Log the operation for tracking
    let current_addr_hex = executor
        .current_address
        .map_or_else(|| "unknown".to_string(), |addr| format!("{:x}", addr));
    let result_var_name = format!(
        "{}-{:02}-trunc",
        current_addr_hex, executor.instruction_counter
    );
    executor.state.create_or_update_concolic_variable_int(
        &result_var_name,
        result_masked,
        result_value.symbolic,
    );

    Ok(())
}
