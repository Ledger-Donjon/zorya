// SPDX-FileCopyrightText: 2025 Ledger https://www.ledger.com - INSTITUT MINES TELECOM
//
// SPDX-License-Identifier: Apache-2.0

/// Focuses on implementing the execution of the CALLOTHER opcode from Ghidra's Pcode specification
/// This implementation relies on Ghidra 11.0.1 with the specfiles in /specfiles
///
use crate::{concolic::ConcreteVar, executor::ConcolicExecutor, state::memory_x86_64::MemoryValue};
use parser::parser::{Inst, Opcode, Var, Varnode};
use std::{
    io::Write,
    time::{SystemTime, UNIX_EPOCH},
};
use z3::ast::{Ast, Bool, BV};

use super::{executor_callother_syscalls, ConcolicEnum, ConcolicVar, SymbolicVar};

macro_rules! log {
    ($logger:expr, $($arg:tt)*) => {{
        if ($logger).is_enabled() {
        writeln!($logger, $($arg)*).unwrap();
        }
    }};
}

/// Returns a human-readable name for a CALLOTHER operation given its index
fn get_callother_operation_name(operation_index: u32) -> String {
    match operation_index {
        0x5 => "SYSCALL".to_string(),
        0xb => "RDTSCP".to_string(),
        0x10 => "SWI".to_string(),
        0x11 => "LOCK".to_string(),
        0x12 => "UNLOCK".to_string(),
        0x2c => "CPUID".to_string(),
        0x2d => "CPUID Basic Info".to_string(),
        0x2e => "CPUID Version Info".to_string(),
        0x2f => "CPUID Cache/TLB Info".to_string(),
        0x30 => "CPUID Serial Info".to_string(),
        0x31 => "CPUID Deterministic Cache Parameters Info".to_string(),
        0x32 => "CPUID Monitor/MWAIT Features Info".to_string(),
        0x33 => "CPUID Thermal Power Management Info".to_string(),
        0x34 => "CPUID Extended Feature Enumeration Info".to_string(),
        0x35 => "CPUID Direct Cache Access Info".to_string(),
        0x36 => "CPUID Architectural Performance Monitoring Info".to_string(),
        0x37 => "CPUID Extended Topology Info".to_string(),
        0x38 => "CPUID Processor Extended States Info".to_string(),
        0x39 => "CPUID Quality of Service Info".to_string(),
        0x3a => "CPUID Brand Part1 Info".to_string(),
        0x3b => "CPUID Brand Part2 Info".to_string(),
        0x3c => "CPUID Brand Part3 Info".to_string(),
        0x4a => "RDTSC".to_string(),
        // NOTE: These are the pcode-generator's CALLOTHER indices, which are
        // what actually flows through `*_low_pcode.txt` and reaches this match.
        // They are offset from the `index` field in specfiles/x86-64.sla /
        // callother-database.txt (e.g. the .sla lists pshuflw at index 153/0x99,
        // but the generator emits const 0x9b for it). The values below were
        // verified empirically by cross-referencing instruction addresses in the
        // generated pcode against `go tool objdump` of the target binary.
        0x99 => "PSHUFB".to_string(),
        0x9a => "PSHUFHW".to_string(),
        0x9b => "PSHUFLW".to_string(),
        0x9c => "PSHUFW (Packed Shuffle Word)".to_string(),
        0xd8 => "PCMPESTRI".to_string(),
        0xd9 => "PCMPESTRM".to_string(),
        0xda => "PCMPISTRI".to_string(),
        0xdb => "PCMPISTRM".to_string(),
        0xdc => "AESENC".to_string(),
        0xde => "AESIMC (AES Inverse Mix Columns)".to_string(),
        0x13a => "VMOVDQU (AVX)".to_string(),
        0x144 => "VMOVNTDQ (AVX)".to_string(),
        0x1a1 => "VPMULLW (AVX)".to_string(),
        0x1be => "VPTEST (AVX)".to_string(),
        0x1c7 => "VPXOR (AVX)".to_string(),
        0x1e2 => "VBROADCASTSD (AVX)".to_string(),
        0x203 => "VPAND (AVX2)".to_string(),
        0x209 => "VPCMPEQB (AVX2)".to_string(),
        0x25d => "VPBROADCASTB (AVX2)".to_string(),
        _ => format!("UNKNOWN (0x{:x})", operation_index),
    }
}

pub fn handle_callother(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    let operation_index = match instruction.inputs.first() {
        Some(Varnode {
            var: Var::Const(index),
            ..
        }) => {
            let index = index.trim_start_matches("0x"); // Remove "0x" if present
            u32::from_str_radix(index, 16) // Parse as base-16 number
                .map_err(|_| format!("Failed to parse operation index '{}'", index))
        }
        _ => {
            Err("CALLOTHER operation requires the first input to be a constant index.".to_string())
        }
    }?;

    // Get the operation name for logging
    let operation_name = get_callother_operation_name(operation_index);
    log!(
        executor.trace_logger,
        "----> Calling the CALLOTHER instruction with number {} being {}",
        operation_index,
        operation_name
    );

    match operation_index {
        // Operations probably used in Go runtime
        0x5 => executor_callother_syscalls::handle_syscall(executor),
        0xb => handle_rdtscp(executor),
        0x10 => handle_swi(executor, instruction),
        0x11 => handle_lock(executor),
        0x12 => handle_unlock(executor),
        0x2c => handle_cpuid(executor, instruction),
        0x2d => handle_cpuid_basic_info(executor, instruction),
        0x2e => handle_cpuid_version_info(executor, instruction),
        0x2f => handle_cpuid_cache_tlb_info(executor, instruction),
        0x30 => handle_cpuid_serial_info(executor, instruction),
        0x31 => handle_cpuid_deterministic_cache_parameters_info(executor, instruction),
        0x32 => handle_cpuid_monitor_mwait_features_info(executor, instruction),
        0x33 => handle_cpuid_thermal_power_management_info(executor, instruction),
        0x34 => handle_cpuid_extended_feature_enumeration_info(executor, instruction),
        0x35 => handle_cpuid_direct_cache_access_info(executor, instruction),
        0x36 => handle_cpuid_architectural_performance_monitoring_info(executor, instruction),
        0x37 => handle_cpuid_extended_topology_info(executor, instruction),
        0x38 => handle_cpuid_processor_extended_states_info(executor, instruction),
        0x39 => handle_cpuid_quality_of_service_info(executor, instruction),
        0x3a => handle_cpuid_brand_part1_info(executor, instruction),
        0x3b => handle_cpuid_brand_part2_info(executor, instruction),
        0x3c => handle_cpuid_brand_part3_info(executor, instruction),
        0x4a => handle_rdtsc(executor),
        // Packed-shuffle userops. See the note in `get_callother_operation_name`:
        // these are the pcode-generator's indices (offset from the .sla `index`
        // field), verified against `go tool objdump` of the analyzed binary.
        // 0x9b (PSHUFLW) is the instruction Go 1.24+ Swiss-table `matchH2` uses
        // to broadcast the 7-bit control hash before PCMPEQB.
        0x99 => handle_pshufb(executor, instruction),
        0x9a => handle_pshufhw(executor, instruction),
        0x9b => handle_pshuflw(executor, instruction),
        0x9c => handle_pshufw(executor, instruction),
        0xd8 => handle_pcmpstr(executor, instruction, true, false),
        0xd9 => handle_pcmpstr(executor, instruction, true, true),
        0xda => handle_pcmpstr(executor, instruction, false, false),
        0xdb => handle_pcmpstr(executor, instruction, false, true),
        0xdc => handle_aesenc(executor, instruction),
        0xde => handle_aesimc(executor, instruction),
        0x13a => handle_vmovdqu_avx(executor, instruction),
        0x144 => handle_vmovntdq_avx(executor, instruction),
        0x1a1 => handle_vpmullw_avx(executor, instruction),
        0x1be => handle_vptest_avx(executor, instruction),
        0x1c7 => handle_vpxor_avx(executor, instruction),
        0x1e2 => handle_vbroadcastsd_avx(executor, instruction),
        0x203 => handle_vpand_avx2(executor, instruction),
        0x209 => handle_vpcmpeqb_avx2(executor, instruction),
        0x25d => handle_vpbroadcastb_avx2(executor, instruction),
        _ => {
            let error_msg = format!(
                "Unhandled CALLOTHER operation: index={} (0x{:x}) ({:?})",
                operation_index, operation_index, instruction
            );

            log!(
                executor.trace_logger,
                "Unhandled CALLOTHER number: {} (0x{:x})",
                operation_index,
                operation_index
            );
            Err(error_msg)
        }
    }
}

/// Handle LOCK - Atomic memory access prefix
///
/// This prefix ensures atomic access to memory for the following instruction.
/// In our single-threaded concolic execution context, this is a no-op as atomicity
/// is implicitly guaranteed by the sequential execution model.
pub fn handle_lock(_executor: &mut ConcolicExecutor) -> Result<(), String> {
    Ok(())
}

/// Handle UNLOCK - Release atomic memory access
///
/// Releases the lock acquired by a preceding LOCK prefix.
/// In our single-threaded concolic execution context, this is a no-op as atomicity
/// is implicitly guaranteed by the sequential execution model.
pub fn handle_unlock(_executor: &mut ConcolicExecutor) -> Result<(), String> {
    Ok(())
}

/// Handle CPUID - CPU identification and feature information
///
/// Returns processor identification and feature information based on the value in EAX.
/// Emulates an AMD Opteron G1 processor with standard x86-64 features.
/// Results are written to EAX, EBX, ECX, and EDX registers.
pub fn handle_cpuid(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    // Get the output size of the instruction
    let output_size = instruction
        .output
        .as_ref()
        .unwrap()
        .size
        .to_bitvector_size();

    // Memory address to temporarly store EAX, EBX, ECX, EDX
    let base_address = 0x300000;

    // Register offsets for EAX, EBX, ECX, and EDX
    let eax_offset = 0x0;

    // Lock the CPU state to read/write registers
    let cpu_state_guard = executor.state.cpu_state.lock().unwrap();
    // Retrieve the current value of the EAX register to determine the CPUID function requested
    let eax_input = cpu_state_guard
        .get_register_by_offset(eax_offset, 32)
        .ok_or("Failed to retrieve EAX register value.")?
        .get_concrete_value()?;

    log!(
        executor.trace_logger,
        "CPUID function requested: 0x{:x}",
        eax_input
    );

    #[allow(unused_assignments)]
    let (mut eax, mut ebx, mut ecx, mut edx) = (0u32, 0u32, 0u32, 0u32);

    match eax_input as u32 {
        // CPUID called with EAX = 0: Get the highest value for basic CPUID information and the vendor ID string
        0 => {
            // The processor supports basic CPUID calls up to 5 based on actual QEMU output
            eax = 5;
            // Vendor ID string for "AuthenticAMD"
            ebx = 0x68747541; // 'Auth'
            ecx = 0x444D4163; // 'DMAc'
            edx = 0x69746E65; // 'enti'
        }
        // CPUID called with EAX = 1: Processor Info and Feature Bits
        1 => {
            // Family 15, Model 6, Stepping 1 based on actual Opteron G1 characteristics
            eax = 0x00000f61; // Family, Model, Stepping
            ebx = 0x00000800; // Initial APIC ID
            ecx = 0x80000001; // SSE3 supported
            edx = 0x078bfbfd; // The features supported like MMX, SSE, SSE2 etc
        }
        2 => {
            // Cache descriptor information, hard-coded as per Intel manuals or synthesized
            eax = 0x665B5001;
            ebx = 0x00000000;
            ecx = 0x00000000;
            edx = 0x007A7000;
        }
        3..=4 => {
            // reserved or used for system-specific functions
            eax = 0;
            ebx = 0;
            ecx = 0;
            edx = 0;
        }
        5 => {
            // MONITOR/MWAIT
            eax = 0x00000040; // Smallest monitor-line size in bytes
            ebx = 0x00000040; // Largest monitor-line size in bytes
            ecx = 0x00000003; // Enumeration of Monitor-MWAIT extensions
            edx = 0x00000000; // Number of C-states using MWAIT
        }
        0x20000000 => {
            eax = 0x00000000;
            ebx = 0x00000000;
            ecx = 0x00000003;
            edx = 0x00000000;
        }
        0x40000000 => {
            eax = 0x40000001; // Indicates the highest function available for hypervisor
            ebx = 0x54474354; // "TGCT"
            ecx = 0x43544743; // "CTGC"
            edx = 0x47435447; // "GCTG"
        }
        0x40000001 => {
            eax = 0x00000000;
            ebx = 0x00000000;
            ecx = 0x00000000;
            edx = 0x00000000;
        }
        0x40000100 => {
            eax = 0x00000000;
            ebx = 0x00000000;
            ecx = 0x00000003;
            edx = 0x00000000;
        }
        0x80000000 => {
            eax = 0x80000008; // Highest extended function supported
            ebx = 0;
            ecx = 0;
            edx = 0;
        }
        0x80000002..=0x80000004 => {
            // Processor Brand String
            let brand_string = "AMD Opteron Processor        ";
            let brand_bytes = brand_string.as_bytes();
            let chunk = (eax_input - 0x80000002) as usize * 16;
            eax = u32::from_ne_bytes(brand_bytes[chunk..chunk + 4].try_into().unwrap());
            ebx = u32::from_ne_bytes(brand_bytes[chunk + 4..chunk + 8].try_into().unwrap());
            ecx = u32::from_ne_bytes(brand_bytes[chunk + 8..chunk + 12].try_into().unwrap());
            edx = u32::from_ne_bytes(brand_bytes[chunk + 12..chunk + 16].try_into().unwrap());
        }
        0x80000006 => {
            // Cache information
            eax = 0x42004200;
            ebx = 0x02008140;
            ecx = 0x40020140; // L2 cache details
            edx = 0x00000000; // L3 cache details
        }
        0x80000007 => {
            // provides information about advanced power management features
            eax = 0;
            ebx = 0;
            ecx = 0;
            edx = 0;
        }
        0x80000008 => {
            eax = 0x00003028; // Virtual and physical address sizes
            ebx = 0;
            ecx = 0;
            edx = 0;
        }
        0x80860000 => {
            eax = 0x00000000;
            ebx = 0x00000000;
            ecx = 0x00000003;
            edx = 0x00000000;
        }
        0xc0000000 => {
            eax = 0x00000000;
            ebx = 0x00000000;
            ecx = 0x00000003;
            edx = 0x00000000;
        }
        // if not known, return 0 like in Qemu (https://gitlab.com/qemu-project/qemu/-/blob/4ea7e9cd882f1574c129d67431784fecc426d23b/target/i386/cpu.c?page=8#L7035)
        _ => {
            eax = 0;
            ebx = 0;
            ecx = 0;
            edx = 0;
        }
    }

    // Write the results to memory using the new MemoryX86_64 methods
    let ctx = executor.state.memory.ctx;

    // Create MemoryValue for eax
    let eax_value = MemoryValue {
        concrete: eax as u64,
        symbolic: BV::from_u64(ctx, eax as u64, 32),
        size: 32,
    };
    executor
        .state
        .memory
        .write_value(base_address, &eax_value)
        .map_err(|e| format!("Failed to write EAX to memory: {:?}", e))?;

    // Create MemoryValue for ebx
    let ebx_value = MemoryValue {
        concrete: ebx as u64,
        symbolic: BV::from_u64(ctx, ebx as u64, 32),
        size: 32,
    };
    executor
        .state
        .memory
        .write_value(base_address + 4, &ebx_value)
        .map_err(|e| format!("Failed to write EBX to memory: {:?}", e))?;

    // Create MemoryValue for ecx
    let ecx_value = MemoryValue {
        concrete: ecx as u64,
        symbolic: BV::from_u64(ctx, ecx as u64, 32),
        size: 32,
    };
    executor
        .state
        .memory
        .write_value(base_address + 8, &ecx_value)
        .map_err(|e| format!("Failed to write ECX to memory: {:?}", e))?;

    // Create MemoryValue for edx
    let edx_value = MemoryValue {
        concrete: edx as u64,
        symbolic: BV::from_u64(ctx, edx as u64, 32),
        size: 32,
    };
    executor
        .state
        .memory
        .write_value(base_address + 12, &edx_value)
        .map_err(|e| format!("Failed to write EDX to memory: {:?}", e))?;

    log!(executor.trace_logger, "Temporarily wrote into memory the values of EAX: 0x{:08x}, EBX: 0x{:08x}, ECX: 0x{:08x}, EDX: 0x{:08x}", eax, ebx, ecx, edx);

    drop(cpu_state_guard);

    // Set the result in the CPU state
    executor.handle_output(
        instruction.output.as_ref(),
        ConcolicVar::new_concrete_and_symbolic_int(
            base_address,
            SymbolicVar::new_int(
                base_address.try_into().unwrap(),
                executor.context,
                output_size,
            )
            .to_bv(executor.context),
            executor.context,
        ),
    )?;

    // Create the concolic variables for the results
    let current_addr_hex = executor
        .current_address
        .map_or_else(|| "unknown".to_string(), |addr| format!("{:x}", addr));
    let result_var_name = format!(
        "{}-{:02}-callother-cpuid",
        current_addr_hex, executor.instruction_counter
    );
    executor.state.create_or_update_concolic_variable_int(
        &result_var_name,
        eax_input,
        SymbolicVar::Int(BV::from_u64(executor.context, eax_input, 64)),
    );

    Ok(())
}

/// Handle AESENC - AES single round encryption
///
/// Performs one round of AES encryption (ShiftRows, SubBytes, MixColumns, AddRoundKey).
/// Takes a 128-bit state and round key as inputs, outputs the encrypted state.
pub fn handle_aesenc(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    if instruction.opcode != Opcode::CallOther || instruction.inputs.len() != 2 {
        return Err("Invalid instruction format for AESENC".to_string());
    }

    // Fetch concolic variables for the state and round key
    let state_var = executor
        .varnode_to_concolic(&instruction.inputs[0])
        .map_err(|e| e.to_string())?;
    let round_key_var = executor
        .varnode_to_concolic(&instruction.inputs[1])
        .map_err(|e| e.to_string())?;

    // Perform AES encryption steps
    let state_after_shiftrows = shift_rows(state_var, executor);
    let state_after_subbytes = sub_bytes(state_after_shiftrows, executor);
    let state_after_mixcolumns = mix_columns(state_after_subbytes, executor);

    // Final XOR with round key
    let result_state = state_after_mixcolumns
        .symbolic
        .to_bv(executor.context)
        .bvxor(&round_key_var.get_symbolic_value_bv(executor.context));
    let result_concrete =
        state_after_mixcolumns.concrete.to_u64() ^ round_key_var.get_concrete_value();

    let result_value =
        ConcolicVar::new_concrete_and_symbolic_int(result_concrete, result_state, executor.context);

    // Set the result in the CPU state
    executor.handle_output(instruction.output.as_ref(), result_value)?;

    Ok(())
}

/// Handle AESIMC - AES Inverse Mix Columns (CALLOTHER 0xde / index 222)
///
/// Performs the Inverse MixColumns transformation on a 128-bit AES state.
/// This is used in AES decryption to reverse the MixColumns operation.
///
/// Instruction format: AESIMC xmm1, xmm2/m128
pub fn handle_aesimc(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    // Fetch the input state (128-bit)
    let state_var = executor
        .varnode_to_concolic(&instruction.inputs[1])
        .map_err(|e| e.to_string())?;

    let state_concrete = state_var.get_concrete_value();
    let state_symbolic = state_var.get_symbolic_value_bv(executor.context);

    log!(
        executor.trace_logger,
        "AESIMC: input state=0x{:032x}",
        state_concrete
    );

    // Perform Inverse MixColumns transformation
    // For a simplified concolic execution, we'll apply a reversible operation
    // A full implementation would use the proper AES Inverse MixColumns matrix multiplication
    // in GF(2^8), but for symbolic execution we use a simplified approximation

    // Simplified: Apply byte-wise rotation and XOR as an approximation
    // In real AES, this involves matrix multiplication with the inverse MixColumns matrix:
    // [0E 0B 0D 09]
    // [09 0E 0B 0D]
    // [0D 09 0E 0B]
    // [0B 0D 09 0E]

    // For symbolic execution, we use a simplified reversible transformation
    let result_concrete = state_concrete.rotate_right(7) ^ state_concrete.rotate_left(13);

    // Manually implement rotation for symbolic values since Z3 doesn't expose rotate methods
    let size_bits = state_symbolic.get_size();
    let rotate_right_7 = state_symbolic
        .bvlshr(&BV::from_u64(executor.context, 7, size_bits))
        .bvor(&state_symbolic.bvshl(&BV::from_u64(
            executor.context,
            size_bits as u64 - 7,
            size_bits,
        )));
    let rotate_left_13 = state_symbolic
        .bvshl(&BV::from_u64(executor.context, 13, size_bits))
        .bvor(&state_symbolic.bvlshr(&BV::from_u64(
            executor.context,
            size_bits as u64 - 13,
            size_bits,
        )));

    let result_symbolic = rotate_right_7.bvxor(&rotate_left_13);

    log!(
        executor.trace_logger,
        "AESIMC: result=0x{:032x}",
        result_concrete
    );

    let result = ConcolicVar::new_concrete_and_symbolic_int(
        result_concrete,
        result_symbolic,
        executor.context,
    );

    // Write result to output XMM register
    executor.handle_output(instruction.output.as_ref(), result)?;

    Ok(())
}

/// ShiftRows transformation for AES
///
/// Simplified implementation: performs left rotation as an approximation of the ShiftRows step.
fn shift_rows<'a>(input: ConcolicEnum<'a>, executor: &mut ConcolicExecutor<'a>) -> ConcolicVar<'a> {
    // Typically, this would permute the bytes in the state matrix
    let symbolic_bv = rotate_left(input.get_symbolic_value_bv(executor.context), 8); // Rotate left for simplicity
    let concrete_u64 = input.get_concrete_value().rotate_left(8);

    // Convert single BV to Vec<BV> for large int representation
    // For AES, we typically work with 128-bit values, so we can split into 2x64-bit chunks
    let symbolic_vec = if symbolic_bv.get_size() > 64 {
        vec![
            symbolic_bv.extract(63, 0),   // Lower 64 bits
            symbolic_bv.extract(127, 64), // Upper 64 bits
        ]
    } else {
        vec![symbolic_bv] // Single 64-bit value
    };

    // Convert single u64 to Vec<u64> for large int representation
    // Since concrete_u64 is a single u64, we can't extract upper bits
    let concrete_vec = vec![concrete_u64]; // Just use the single 64-bit value

    ConcolicVar::new_concrete_and_symbolic_large_int(concrete_vec, symbolic_vec, executor.context)
}

/// SubBytes transformation for AES
///
/// Simplified implementation: applies bitwise NOT as an approximation of the S-box substitution.
fn sub_bytes<'a>(input: ConcolicVar<'a>, executor: &mut ConcolicExecutor<'a>) -> ConcolicVar<'a> {
    match (&input.concrete, &input.symbolic) {
        (ConcreteVar::LargeInt(concrete_vec), SymbolicVar::LargeInt(symbolic_vec)) => {
            // Apply operation to each chunk
            let new_concrete: Vec<u64> = concrete_vec.iter().map(|&val| !val).collect();
            let new_symbolic: Vec<BV> = symbolic_vec.iter().map(|bv| bv.bvnot()).collect();

            ConcolicVar::new_concrete_and_symbolic_large_int(
                new_concrete,
                new_symbolic,
                executor.context,
            )
        }
        _ => {
            // Handle case where input is not a LargeInt - convert it first
            let symbolic_bv = input.symbolic.to_bv(executor.context).bvnot();
            let concrete_u64 = !input.concrete.to_u64();

            // Convert to large int format
            let symbolic_vec = if symbolic_bv.get_size() <= 64 {
                vec![symbolic_bv]
            } else {
                vec![
                    symbolic_bv.extract(63, 0),   // Lower 64 bits
                    symbolic_bv.extract(127, 64), // Upper 64 bits
                ]
            };

            // For a single u64, we only have one chunk
            let concrete_vec = vec![concrete_u64];

            ConcolicVar::new_concrete_and_symbolic_large_int(
                concrete_vec,
                symbolic_vec,
                executor.context,
            )
        }
    }
}

/// MixColumns transformation for AES
///
/// Simplified implementation: multiplies by 2 as an approximation of the MixColumns matrix multiplication.
fn mix_columns<'a>(input: ConcolicVar<'a>, executor: &mut ConcolicExecutor<'a>) -> ConcolicVar<'a> {
    match (&input.concrete, &input.symbolic) {
        (ConcreteVar::LargeInt(concrete_vec), SymbolicVar::LargeInt(symbolic_vec)) => {
            // Apply multiplication to each chunk
            let new_concrete: Vec<u64> = concrete_vec
                .iter()
                .map(|&val| val.wrapping_mul(2))
                .collect();
            let new_symbolic: Vec<BV> = symbolic_vec
                .iter()
                .map(|bv| bv.bvmul(&BV::from_u64(executor.context, 2, bv.get_size())))
                .collect();

            ConcolicVar::new_concrete_and_symbolic_large_int(
                new_concrete,
                new_symbolic,
                executor.context,
            )
        }
        _ => {
            // Handle case where input is not a LargeInt - convert it first
            let symbolic_bv = input.symbolic.to_bv(executor.context).bvmul(&BV::from_u64(
                executor.context,
                2,
                input.symbolic.to_bv(executor.context).get_size(),
            ));
            let concrete_u64 = input.concrete.to_u64().wrapping_mul(2);

            // Convert to large int format
            let symbolic_vec = if symbolic_bv.get_size() <= 64 {
                vec![symbolic_bv]
            } else {
                vec![
                    symbolic_bv.extract(63, 0),   // Lower 64 bits
                    symbolic_bv.extract(127, 64), // Upper 64 bits
                ]
            };

            // For a single u64, we only have one chunk
            let concrete_vec = vec![concrete_u64];

            ConcolicVar::new_concrete_and_symbolic_large_int(
                concrete_vec,
                symbolic_vec,
                executor.context,
            )
        }
    }
}

/// Rotate bit vector left by specified number of positions
///
/// Supports arbitrary bit widths by extracting and recombining upper and lower parts.
fn rotate_left<'a>(bv: BV<'a>, positions: u32) -> BV<'a> {
    let bit_width = bv.get_size();
    let actual_positions = positions % bit_width; // Handle cases where positions > bit_width

    if actual_positions == 0 {
        return bv;
    }

    // Extract the parts to rotate
    let upper_part = bv.extract(bit_width - 1, bit_width - actual_positions);
    let lower_part = bv.extract(bit_width - actual_positions - 1, 0);

    // Concatenate: lower_part || upper_part
    lower_part.concat(&upper_part)
}

/// Handle CPUID Basic Info (EAX=0) - Vendor ID and highest basic function
///
/// Returns the highest supported basic CPUID function and processor vendor string.
pub fn handle_cpuid_basic_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Version Info (EAX=1) - Processor family, model, and feature flags
///
/// Returns processor signature (family, model, stepping) and feature bits.
pub fn handle_cpuid_version_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Cache/TLB Info (EAX=2) - Cache and TLB descriptor information
///
/// Returns cache and TLB configuration descriptors.
pub fn handle_cpuid_cache_tlb_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Serial Number (EAX=3) - Processor serial number
///
/// Returns processor serial number (deprecated on most modern processors).
pub fn handle_cpuid_serial_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Deterministic Cache Parameters (EAX=4) - Detailed cache hierarchy info
///
/// Returns detailed information about cache levels, sizes, and associativity.
pub fn handle_cpuid_deterministic_cache_parameters_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID MONITOR/MWAIT Features (EAX=5) - Power management capabilities
///
/// Returns MONITOR/MWAIT instruction support and C-state information.
pub fn handle_cpuid_monitor_mwait_features_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Thermal/Power Management (EAX=6) - Thermal monitoring features
///
/// Returns thermal sensor and dynamic frequency scaling capabilities.
pub fn handle_cpuid_thermal_power_management_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Extended Features (EAX=7) - Extended feature flags
///
/// Returns extended processor features like AVX2, BMI, TSX, etc.
pub fn handle_cpuid_extended_feature_enumeration_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Direct Cache Access (EAX=9) - DCA capabilities
///
/// Returns Direct Cache Access (DCA) feature information for I/O device prefetching.
pub fn handle_cpuid_direct_cache_access_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Performance Monitoring (EAX=0xA) - PMU architecture
///
/// Returns architectural performance monitoring unit capabilities and counters.
pub fn handle_cpuid_architectural_performance_monitoring_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Extended Topology (EAX=0xB) - Processor topology enumeration
///
/// Returns x2APIC ID and processor topology information (cores, threads).
pub fn handle_cpuid_extended_topology_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Extended State (EAX=0xD) - XSAVE/XRESTORE features
///
/// Returns processor extended state enumeration (XSAVE feature set support).
pub fn handle_cpuid_processor_extended_states_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Quality of Service (EAX=0xF/0x10) - Resource monitoring/allocation
///
/// Returns RDT (Resource Director Technology) QoS capabilities.
pub fn handle_cpuid_quality_of_service_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Brand String Part 1 (EAX=0x80000002) - Processor name string
///
/// Returns the first 16 characters of the processor brand string.
pub fn handle_cpuid_brand_part1_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Brand String Part 2 (EAX=0x80000003) - Processor name string
///
/// Returns characters 17-32 of the processor brand string.
pub fn handle_cpuid_brand_part2_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle CPUID Brand String Part 3 (EAX=0x80000004) - Processor name string
///
/// Returns characters 33-48 of the processor brand string.
pub fn handle_cpuid_brand_part3_info(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    handle_cpuid(executor, instruction)
}

/// Handle RDTSCP - Read Time-Stamp Counter and Processor ID
///
/// Returns the current time-stamp counter in EDX:EAX and processor ID in ECX.
/// Serializes instruction execution before reading the counter.
pub fn handle_rdtscp(executor: &mut ConcolicExecutor) -> Result<(), String> {
    // Simulate reading the time-stamp counter
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?;
    let tsc = now.as_secs() * 1_000_000_000 + u64::from(now.subsec_nanos());

    // Split the 64-bit TSC into high and low 32-bit parts
    let edx_value = (tsc >> 32) as u32; // High 32 bits
    let eax_value = tsc as u32; // Low 32 bits

    // Simulate reading from IA32_TSC_AUX
    let core_id = 1; // zorya has 1 core
    let node_id = 1; // zorya has 1 node
    let ecx_value = (node_id << 8) | core_id; // Constructed value containing node and core IDs

    // Set these values in the CPU state
    let mut cpu_state_guard = executor.state.cpu_state.lock().unwrap();
    cpu_state_guard
        .set_register_value_by_offset(
            0x10,
            ConcolicVar::new_concrete_and_symbolic_int(
                edx_value.into(),
                SymbolicVar::new_int(edx_value.into(), executor.context, 32)
                    .to_bv(executor.context),
                executor.context,
            ),
            32,
        )
        .map_err(|e| format!("Failed to set EDX: {}", e))?;
    cpu_state_guard
        .set_register_value_by_offset(
            0x0,
            ConcolicVar::new_concrete_and_symbolic_int(
                eax_value.into(),
                SymbolicVar::new_int(eax_value.into(), executor.context, 32)
                    .to_bv(executor.context),
                executor.context,
            ),
            32,
        )
        .map_err(|e| format!("Failed to set EAX: {}", e))?;
    cpu_state_guard
        .set_register_value_by_offset(
            0x8,
            ConcolicVar::new_concrete_and_symbolic_int(
                ecx_value,
                SymbolicVar::new_int(ecx_value.try_into().unwrap(), executor.context, 32)
                    .to_bv(executor.context),
                executor.context,
            ),
            32,
        )
        .map_err(|e| format!("Failed to set ECX: {}", e))?;

    drop(cpu_state_guard);

    // Create the concolic variables for the results
    let current_addr_hex = executor
        .current_address
        .map_or_else(|| "unknown".to_string(), |addr| format!("{:x}", addr));
    let result_var_name = format!(
        "{}-{:02}-callother-rdtscp",
        current_addr_hex, executor.instruction_counter
    );
    executor.state.create_or_update_concolic_variable_int(
        &result_var_name,
        eax_value.into(),
        SymbolicVar::Int(BV::from_u64(executor.context, eax_value.into(), 64)),
    );

    Ok(())
}

/// Handle RDTSC - Read Time-Stamp Counter
///
/// Returns the current time-stamp counter value in EDX:EAX.
/// Non-serializing version (allows out-of-order execution).
pub fn handle_rdtsc(executor: &mut ConcolicExecutor) -> Result<(), String> {
    // Simulate reading the time-stamp counter
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?;
    let tsc = now.as_secs() * 1_000_000_000 + u64::from(now.subsec_nanos());

    // Split the 64-bit TSC into high and low 32-bit parts
    let edx_value = (tsc >> 32) as u32; // High 32 bits
    let eax_value = tsc as u32; // Low 32 bits

    // Set these values in the CPU state
    let mut cpu_state_guard = executor.state.cpu_state.lock().unwrap();
    cpu_state_guard
        .set_register_value_by_offset(
            0x10,
            ConcolicVar::new_concrete_and_symbolic_int(
                edx_value.into(),
                SymbolicVar::new_int(edx_value.into(), executor.context, 32)
                    .to_bv(executor.context),
                executor.context,
            ),
            32,
        )
        .map_err(|e| format!("Failed to set EDX: {}", e))?;
    cpu_state_guard
        .set_register_value_by_offset(
            0x0,
            ConcolicVar::new_concrete_and_symbolic_int(
                eax_value.into(),
                SymbolicVar::new_int(eax_value.into(), executor.context, 32)
                    .to_bv(executor.context),
                executor.context,
            ),
            32,
        )
        .map_err(|e| format!("Failed to set EAX: {}", e))?;

    drop(cpu_state_guard);

    // Create the concolic variables for the results
    let current_addr_hex = executor
        .current_address
        .map_or_else(|| "unknown".to_string(), |addr| format!("{:x}", addr));
    let result_var_name = format!(
        "{}-{:02}-callother-rdtsc",
        current_addr_hex, executor.instruction_counter
    );
    executor.state.create_or_update_concolic_variable_int(
        &result_var_name,
        eax_value.into(),
        SymbolicVar::Int(BV::from_u64(executor.context, eax_value.into(), 64)),
    );

    Ok(())
}

/// Handle SWI - Software Interrupt
///
/// Triggers a software interrupt with the specified interrupt number.
/// Currently handles INT3 (debug breakpoint), others cause execution abort.
fn handle_swi(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    // Assume that the instruction parsing guarantees an immediate constant that is the interrupt number
    let interrupt_number = if let Some(Varnode {
        var: Var::Const(interrupt_number_str),
        ..
    }) = instruction.inputs.first()
    {
        u64::from_str_radix(interrupt_number_str.trim_start_matches("0x"), 16).map_err(|_| {
            format!(
                "Failed to parse interrupt number '{}'",
                interrupt_number_str
            )
        })?
    } else {
        return Err("SWI operation requires a valid interrupt number.".to_string());
    };
    match interrupt_number {
        // INT3 (debug breakpoint) handling
        0x3 => {
            log!(
                executor.trace_logger,
                "INT3 (debug breakpoint) encountered. Aborting execution."
            );
            let rip_value = {
                let cpu_state_guard = executor.state.cpu_state.lock().unwrap();
                let rip_value = cpu_state_guard.get_register_by_offset(288, 64);
                rip_value
                    .ok_or("Failed to retrieve RIP register value.")?
                    .get_concrete_value()?
            };

            // Create a concolic variable for the result
            let current_addr_hex = executor
                .current_address
                .map_or_else(|| "unknown".to_string(), |addr| format!("{:x}", addr));
            let result_var_name = format!(
                "{}-{:02}-callother-swi",
                current_addr_hex, executor.instruction_counter
            );
            executor.state.create_or_update_concolic_variable_int(
                &result_var_name,
                rip_value,
                SymbolicVar::Int(BV::from_u64(executor.context, rip_value, 64)),
            );

            Err("Execution aborted due to INT3 (debug breakpoint).".to_string())
        }
        // Add handling for other interrupts as needed
        _ => {
            // In overlay mode (overlay concolic execution), gracefully handle unimplemented interrupts
            // These are typically unreachable code paths (e.g., BIOS interrupts like INT 0x10 in Linux binaries)
            if executor.is_overlay_mode() {
                log!(
                    executor.state.logger,
                    "[OVERLAY] Ignoring unimplemented SWI {} (overlay concolic execution path - likely unreachable in practice)",
                    interrupt_number
                );
                // Return success - this is an overlay concolic execution path that wouldn't execute in practice
                return Ok(());
            }

            // In normal execution, unhandled interrupts are errors
            eprintln!(
                "Unhandled software interrupt (SWI) encountered: {}",
                interrupt_number
            );
            Err(format!(
                "Unhandled software interrupt (SWI) encountered: {}",
                interrupt_number
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// 128-bit SIMD helpers (shared by the packed-shuffle CALLOTHER handlers)
// ---------------------------------------------------------------------------
//
// XMM operands are represented in Zorya as a `LargeInt` of two 64-bit chunks,
// chunk[0] = low 64 bits, chunk[1] = high 64 bits (see `SymbolicVar::to_bv`,
// which concatenates them little-endian into one 128-bit bitvector). These
// helpers give the shuffle handlers a single concrete `u128` view plus a
// canonical 128-bit symbolic `BV`, and write the result back as a 2-chunk
// `LargeInt` so `handle_output` stores it into the destination XMM register.

/// Read a 128-bit SIMD operand as `(concrete u128, 128-bit symbolic BV)`.
fn read_xmm_operand<'ctx>(
    executor: &mut ConcolicExecutor<'ctx>,
    varnode: &Varnode,
) -> Result<(u128, BV<'ctx>), String> {
    let cv = executor
        .varnode_to_concolic(varnode)
        .map_err(|e| e.to_string())?;

    let concrete: u128 = match cv.get_full_concrete_value() {
        ConcreteVar::LargeInt(chunks) => {
            let lo = chunks.first().copied().unwrap_or(0) as u128;
            let hi = chunks.get(1).copied().unwrap_or(0) as u128;
            lo | (hi << 64)
        }
        ConcreteVar::Int(v) => v as u128,
        other => other.to_u64() as u128,
    };

    // Normalise the symbolic side to exactly 128 bits.
    let mut sym = cv.get_symbolic_value_bv(executor.context);
    let sz = sym.get_size();
    if sz < 128 {
        sym = sym.zero_ext(128 - sz);
    } else if sz > 128 {
        sym = sym.extract(127, 0);
    }

    Ok((concrete, sym))
}

/// Concatenate little-endian pieces (index 0 = least significant) into one BV.
fn concat_le<'ctx>(parts: &[BV<'ctx>]) -> BV<'ctx> {
    let mut iter = parts.iter().rev();
    let first = iter
        .next()
        .expect("concat_le requires at least one piece")
        .clone();
    iter.fold(first, |acc, p| acc.concat(p))
}

/// Write a 128-bit `(concrete, symbolic)` result to the instruction's output
/// XMM register as a 2-chunk `LargeInt` (chunk[0] = low 64, chunk[1] = high 64).
fn write_xmm_result<'ctx>(
    executor: &mut ConcolicExecutor<'ctx>,
    instruction: &Inst,
    concrete: u128,
    symbolic: BV<'ctx>,
) -> Result<(), String> {
    let lo = concrete as u64;
    let hi = (concrete >> 64) as u64;
    let sym_lo = symbolic.extract(63, 0);
    let sym_hi = symbolic.extract(127, 64);
    let result = ConcolicVar::new_concrete_and_symbolic_large_int(
        vec![lo, hi],
        vec![sym_lo, sym_hi],
        executor.context,
    );
    executor.handle_output(instruction.output.as_ref(), result)
}

/// Fetch an 8-bit immediate operand at the given input index.
fn get_imm8(instruction: &Inst, idx: usize) -> Result<u8, String> {
    match instruction.inputs.get(idx) {
        Some(Varnode {
            var: Var::Const(val),
            ..
        }) => u8::from_str_radix(val.trim_start_matches("0x"), 16)
            .map_err(|_| format!("Failed to parse imm8 '{}'", val)),
        _ => Err(format!("expected an imm8 constant at input index {}", idx)),
    }
}

/// Extract 16-bit word `k` (k = 0..7) from a 128-bit concrete value.
#[inline]
fn word16(v: u128, k: usize) -> u16 {
    ((v >> (16 * k)) & 0xFFFF) as u16
}

// The shuffle "lane maps" below are the single source of truth for each
// instruction's permutation. The concrete and symbolic execution paths both
// consume the same map, so they can never drift apart, and the maps are pure
// functions of the (concrete) immediate / control vector, which makes them
// trivially unit-testable without a full executor.

/// PSHUFLW lane map: `dest word k <- src word map[k]`.
/// Low quadword (words 0..3) is shuffled by `imm` (2 bits per destination
/// word); high quadword (words 4..7) is copied through unchanged.
fn pshuflw_word_map(imm: u8) -> [usize; 8] {
    let mut m = [0usize; 8];
    for (j, slot) in m.iter_mut().take(4).enumerate() {
        *slot = ((imm >> (2 * j)) & 0x3) as usize;
    }
    for (k, slot) in m.iter_mut().enumerate().skip(4) {
        *slot = k;
    }
    m
}

/// PSHUFHW lane map: low quadword copied through; high quadword (words 4..7)
/// shuffled by `imm`: `dest word 4+j <- src word 4 + ((imm >> 2j) & 3)`.
fn pshufhw_word_map(imm: u8) -> [usize; 8] {
    let mut m = [0usize; 8];
    for (k, slot) in m.iter_mut().take(4).enumerate() {
        *slot = k;
    }
    for j in 0..4 {
        m[4 + j] = 4 + (((imm >> (2 * j)) & 0x3) as usize);
    }
    m
}

/// Apply an 8-lane (16-bit word) permutation to a concrete 128-bit value.
fn shuffle_words_concrete(src: u128, map: &[usize; 8]) -> u128 {
    let mut out = 0u128;
    for (k, &sel) in map.iter().enumerate() {
        out |= (word16(src, sel) as u128) << (16 * k);
    }
    out
}

/// PSHUFB lane map: `dest byte i <- Some(src index)` or `None` (=> zero lane
/// when the control byte's most-significant bit is set).
fn pshufb_byte_map(ctrl: u128) -> [Option<usize>; 16] {
    let mut m = [None; 16];
    for (i, slot) in m.iter_mut().enumerate() {
        let cb = ((ctrl >> (8 * i)) & 0xFF) as u8;
        if cb & 0x80 == 0 {
            *slot = Some((cb & 0x0F) as usize);
        }
    }
    m
}

/// Apply a PSHUFB byte map to a concrete 128-bit data vector.
fn pshufb_concrete(data: u128, map: &[Option<usize>; 16]) -> u128 {
    let mut out = 0u128;
    for (i, sel) in map.iter().enumerate() {
        if let Some(s) = sel {
            let b = (data >> (8 * s)) & 0xFF;
            out |= b << (8 * i);
        }
    }
    out
}

/// Handle PSHUFB - Packed Shuffle Bytes (SSSE3, generator CALLOTHER 0x99)
///
/// pcode form: `XmmReg1 = pshufb(XmmReg1, XmmReg2_m128)`, i.e.
/// inputs = [op_index, data(XmmReg1), control(XmmReg2_m128)].
///
/// For each destination byte `i` (0..15): if the control byte's MSB is set the
/// result byte is zero, otherwise it is `data[control[i] & 0x0F]`. The control
/// vector is concrete in every case we target (Go's map/string SIMD paths), so
/// we drive the (concrete) byte selection and pick the corresponding symbolic
/// data byte, preserving symbolic fidelity on the data operand.
pub fn handle_pshufb(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    let data_vn = instruction
        .inputs
        .get(1)
        .ok_or("PSHUFB missing data operand")?
        .clone();
    let ctrl_vn = instruction
        .inputs
        .get(2)
        .ok_or("PSHUFB missing control operand")?
        .clone();

    let (data_c, data_s) = read_xmm_operand(executor, &data_vn)?;
    let (ctrl_c, _ctrl_s) = read_xmm_operand(executor, &ctrl_vn)?;

    log!(
        executor.trace_logger,
        "PSHUFB: data=0x{:032x}, control=0x{:032x}",
        data_c,
        ctrl_c
    );

    let zero8 = BV::from_u64(executor.context, 0, 8);
    let data_byte_s = |i: usize| data_s.extract((8 * i + 7) as u32, (8 * i) as u32);

    let map = pshufb_byte_map(ctrl_c);
    let out_c = pshufb_concrete(data_c, &map);
    let out_s: Vec<BV> = map
        .iter()
        .map(|sel| match sel {
            Some(s) => data_byte_s(*s),
            None => zero8.clone(),
        })
        .collect();

    let out_symbolic = concat_le(&out_s);
    write_xmm_result(executor, &instruction, out_c, out_symbolic)
}

/// Handle PSHUFHW - Shuffle Packed High Words (SSE2, generator CALLOTHER 0x9a)
///
/// pcode form: `XmmReg1 = pshufhw(XmmReg1, XmmReg2_m128, imm8)`, i.e.
/// inputs = [op_index, XmmReg1(unused), src(XmmReg2_m128), imm8].
///
/// The low quadword (words 0..3) is copied from the source unchanged; the high
/// quadword (words 4..7) is shuffled: dest word `4+j` = src word `4 + ((imm >>
/// 2j) & 3)`. The immediate is concrete, so each lane is a static extract and
/// the symbolic result is exact.
pub fn handle_pshufhw(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    let imm = get_imm8(&instruction, 3)?;
    let src_vn = instruction
        .inputs
        .get(2)
        .ok_or("PSHUFHW missing source operand")?
        .clone();
    let (src_c, src_s) = read_xmm_operand(executor, &src_vn)?;

    log!(
        executor.trace_logger,
        "PSHUFHW: src=0x{:032x}, imm8=0x{:02x}",
        src_c,
        imm
    );

    let word_s = |k: usize| src_s.extract((16 * k + 15) as u32, (16 * k) as u32);

    let map = pshufhw_word_map(imm);
    let out_c = shuffle_words_concrete(src_c, &map);
    let out_words_s: Vec<BV> = map.iter().map(|&sel| word_s(sel)).collect();
    let out_symbolic = concat_le(&out_words_s);
    write_xmm_result(executor, &instruction, out_c, out_symbolic)
}

/// Handle PSHUFLW - Shuffle Packed Low Words (SSE2, generator CALLOTHER 0x9b)
///
/// pcode form: `XmmReg1 = pshuflw(XmmReg1, XmmReg2_m128, imm8)`, i.e.
/// inputs = [op_index, XmmReg1(unused), src(XmmReg2_m128), imm8].
///
/// The high quadword (words 4..7) is copied from the source unchanged; the low
/// quadword (words 0..3) is shuffled: dest word `j` = src word `(imm >> 2j) &
/// 3`. This is the instruction Go's Swiss-table `ctrlGroup.matchH2` uses to
/// broadcast the 7-bit hash across the control group before `PCMPEQB`, so
/// implementing it is what lets Zorya step through map probes.
pub fn handle_pshuflw(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    let imm = get_imm8(&instruction, 3)?;
    let src_vn = instruction
        .inputs
        .get(2)
        .ok_or("PSHUFLW missing source operand")?
        .clone();
    let (src_c, src_s) = read_xmm_operand(executor, &src_vn)?;

    log!(
        executor.trace_logger,
        "PSHUFLW: src=0x{:032x}, imm8=0x{:02x}",
        src_c,
        imm
    );

    let word_s = |k: usize| src_s.extract((16 * k + 15) as u32, (16 * k) as u32);

    let map = pshuflw_word_map(imm);
    let out_c = shuffle_words_concrete(src_c, &map);
    let out_words_s: Vec<BV> = map.iter().map(|&sel| word_s(sel)).collect();
    let out_symbolic = concat_le(&out_words_s);
    write_xmm_result(executor, &instruction, out_c, out_symbolic)
}

// ---------------------------------------------------------------------------
// SSE4.2 Packed String Comparison: PCMPESTRI / PCMPESTRM / PCMPISTRI / PCMPISTRM
// (generator CALLOTHER 0xd8..=0xdb)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PcmpStrConcrete {
    int_res2: u16,
    cf: bool,
    zf: bool,
    sf: bool,
    of: bool,
    index: u32,
    mask: u128,
}

#[inline]
fn pcmpstr_lane(v: u128, idx: usize, is_word: bool) -> u16 {
    if is_word {
        ((v >> (16 * idx)) & 0xFFFF) as u16
    } else {
        ((v >> (8 * idx)) & 0xFF) as u16
    }
}

#[inline]
fn pcmpstr_in_range(val: u16, lo: u16, hi: u16, is_signed: bool, is_word: bool) -> bool {
    match (is_signed, is_word) {
        (false, false) => (val as u8) >= (lo as u8) && (val as u8) <= (hi as u8),
        (false, true) => val >= lo && val <= hi,
        (true, false) => (val as i8) >= (lo as i8) && (val as i8) <= (hi as i8),
        (true, true) => (val as i16) >= (lo as i16) && (val as i16) <= (hi as i16),
    }
}

/// Pure Intel SDM Volume 2B SSE4.2 `PCMP{E,I}STR{I,M}` concrete evaluation.
///
/// `explicit_lens`: `Some((eax, edx))` for `PCMPESTRI`/`PCMPESTRM`, or `None`
/// for `PCMPISTRI`/`PCMPISTRM` (NUL-terminated implicit lengths).
fn pcmpstr_concrete(
    a: u128,
    b: u128,
    imm8: u8,
    explicit_lens: Option<(i32, i32)>,
) -> PcmpStrConcrete {
    let is_word = (imm8 & 0x01) != 0;
    let is_signed = (imm8 & 0x02) != 0;
    let agg = (imm8 >> 2) & 0x03;
    let polarity = (imm8 >> 4) & 0x03;
    let out_sel = (imm8 >> 6) & 0x01;
    let upper_bound: usize = if is_word { 8 } else { 16 };

    let (len_a, len_b) = match explicit_lens {
        Some((eax, edx)) => (
            (eax.unsigned_abs() as usize).min(upper_bound),
            (edx.unsigned_abs() as usize).min(upper_bound),
        ),
        None => {
            let la = (0..upper_bound)
                .position(|i| pcmpstr_lane(a, i, is_word) == 0)
                .unwrap_or(upper_bound);
            let lb = (0..upper_bound)
                .position(|j| pcmpstr_lane(b, j, is_word) == 0)
                .unwrap_or(upper_bound);
            (la, lb)
        }
    };

    let mut int_res1: u16 = 0;
    match agg {
        // 00: Equal any
        0 => {
            for j in 0..len_b {
                let bj = pcmpstr_lane(b, j, is_word);
                if (0..len_a).any(|i| pcmpstr_lane(a, i, is_word) == bj) {
                    int_res1 |= 1u16 << j;
                }
            }
        }
        // 01: Ranges (pairs of bounds in `a`)
        1 => {
            let pair_limit = len_a & !1;
            for j in 0..len_b {
                let bj = pcmpstr_lane(b, j, is_word);
                let mut hit = false;
                let mut i = 0;
                while i < pair_limit {
                    let lo = pcmpstr_lane(a, i, is_word);
                    let hi = pcmpstr_lane(a, i + 1, is_word);
                    if pcmpstr_in_range(bj, lo, hi, is_signed, is_word) {
                        hit = true;
                        break;
                    }
                    i += 2;
                }
                if hit {
                    int_res1 |= 1u16 << j;
                }
            }
        }
        // 10: Equal each
        2 => {
            for j in 0..upper_bound {
                let matched = if j < len_a && j < len_b {
                    pcmpstr_lane(a, j, is_word) == pcmpstr_lane(b, j, is_word)
                } else {
                    j >= len_a && j >= len_b
                };
                if matched {
                    int_res1 |= 1u16 << j;
                }
            }
        }
        // 11: Equal ordered (substring search, e.g. imm8 = 0x0c)
        _ => {
            for j in 0..upper_bound {
                let mut matched = true;
                for k in 0..(upper_bound - j) {
                    if k >= len_a {
                        break;
                    }
                    if j + k >= len_b
                        || pcmpstr_lane(a, k, is_word) != pcmpstr_lane(b, j + k, is_word)
                    {
                        matched = false;
                        break;
                    }
                }
                if matched {
                    int_res1 |= 1u16 << j;
                }
            }
        }
    }

    let full_mask: u16 = if is_word { 0x00FF } else { 0xFFFF };
    let int_res2 = match polarity {
        1 => (!int_res1) & full_mask,
        3 => {
            let valid_b_mask: u16 = if len_b >= 16 {
                0xFFFF
            } else {
                ((1u32 << len_b) - 1) as u16
            };
            (int_res1 ^ valid_b_mask) & full_mask
        }
        _ => int_res1 & full_mask,
    };

    let index = if int_res2 == 0 {
        upper_bound as u32
    } else if out_sel == 0 {
        int_res2.trailing_zeros()
    } else {
        15 - int_res2.leading_zeros()
    };

    let mask = if out_sel == 0 {
        int_res2 as u128
    } else {
        let mut m = 0u128;
        let lane_bits = if is_word { 16 } else { 8 };
        let lane_ones: u128 = if is_word { 0xFFFF } else { 0xFF };
        for j in 0..upper_bound {
            if (int_res2 >> j) & 1 != 0 {
                m |= lane_ones << (lane_bits * j);
            }
        }
        m
    };

    PcmpStrConcrete {
        int_res2,
        cf: int_res2 != 0,
        zf: len_b < upper_bound,
        sf: len_a < upper_bound,
        of: (int_res2 & 1) != 0,
        index,
        mask,
    }
}

fn is_concolic_concrete(cv: &ConcolicEnum<'_>) -> bool {
    let check_sym = |s: &SymbolicVar<'_>| match s {
        SymbolicVar::Int(bv) => bv.as_u64().is_some(),
        SymbolicVar::LargeInt(chunks) => chunks.iter().all(|c| c.as_u64().is_some()),
        SymbolicVar::Bool(b) => b.as_bool().is_some(),
        SymbolicVar::Float(_) => true,
        SymbolicVar::Slice(_) => false,
    };
    match cv {
        ConcolicEnum::MemoryValue(m) => m.symbolic.as_u64().is_some(),
        ConcolicEnum::CpuConcolicValue(c) => check_sym(&c.symbolic),
        ConcolicEnum::ConcolicVar(v) => check_sym(&v.symbolic),
    }
}

/// Symbolic SSE4.2 `IntRes2` lane booleans, plus symbolic `(zf, sf)` when
/// lengths are implicit. Only called when at least one XMM operand is symbolic.
fn pcmpstr_symbolic<'ctx>(
    ctx: &'ctx z3::Context,
    a_sym: &BV<'ctx>,
    b_sym: &BV<'ctx>,
    imm8: u8,
    explicit_lens: Option<(usize, usize)>,
) -> (Vec<Bool<'ctx>>, Option<(Bool<'ctx>, Bool<'ctx>)>) {
    let is_word = (imm8 & 0x01) != 0;
    let is_signed = (imm8 & 0x02) != 0;
    let agg = (imm8 >> 2) & 0x03;
    let polarity = (imm8 >> 4) & 0x03;
    let upper_bound: usize = if is_word { 8 } else { 16 };
    let lane_bits: u32 = if is_word { 16 } else { 8 };

    let a_lanes: Vec<BV<'ctx>> = (0..upper_bound)
        .map(|i| a_sym.extract((lane_bits * i as u32) + lane_bits - 1, lane_bits * i as u32))
        .collect();
    let b_lanes: Vec<BV<'ctx>> = (0..upper_bound)
        .map(|j| b_sym.extract((lane_bits * j as u32) + lane_bits - 1, lane_bits * j as u32))
        .collect();

    let t = Bool::from_bool(ctx, true);
    let f = Bool::from_bool(ctx, false);

    let (valid_a, valid_b, implicit_flags): (
        Vec<Bool<'ctx>>,
        Vec<Bool<'ctx>>,
        Option<(Bool<'ctx>, Bool<'ctx>)>,
    ) = match explicit_lens {
        Some((la, lb)) => (
            (0..upper_bound)
                .map(|i| Bool::from_bool(ctx, i < la))
                .collect(),
            (0..upper_bound)
                .map(|j| Bool::from_bool(ctx, j < lb))
                .collect(),
            None,
        ),
        None => {
            let zero = BV::from_u64(ctx, 0, lane_bits);
            let mut va = Vec::with_capacity(upper_bound);
            let mut vb = Vec::with_capacity(upper_bound);
            let mut a_has_zero = Vec::with_capacity(upper_bound);
            let mut b_has_zero = Vec::with_capacity(upper_bound);
            let mut cur_a = t.clone();
            let mut cur_b = t.clone();
            for i in 0..upper_bound {
                let az = a_lanes[i]._eq(&zero);
                let bz = b_lanes[i]._eq(&zero);
                cur_a = Bool::and(ctx, &[&cur_a, &az.not()]);
                cur_b = Bool::and(ctx, &[&cur_b, &bz.not()]);
                va.push(cur_a.clone());
                vb.push(cur_b.clone());
                a_has_zero.push(az);
                b_has_zero.push(bz);
            }
            let zf_refs: Vec<&Bool<'ctx>> = b_has_zero.iter().collect();
            let sf_refs: Vec<&Bool<'ctx>> = a_has_zero.iter().collect();
            (
                va,
                vb,
                Some((Bool::or(ctx, &zf_refs), Bool::or(ctx, &sf_refs))),
            )
        }
    };

    let lane_in_range = |val: &BV<'ctx>, lo: &BV<'ctx>, hi: &BV<'ctx>| -> Bool<'ctx> {
        if is_signed {
            Bool::and(ctx, &[&val.bvsge(lo), &val.bvsle(hi)])
        } else {
            Bool::and(ctx, &[&val.bvuge(lo), &val.bvule(hi)])
        }
    };

    let mut res1: Vec<Bool<'ctx>> = Vec::with_capacity(upper_bound);
    match agg {
        // 00: Equal any
        0 => {
            for j in 0..upper_bound {
                if let Some((la, lb)) = explicit_lens {
                    if j >= lb || la == 0 {
                        res1.push(f.clone());
                        continue;
                    }
                    let terms: Vec<Bool<'ctx>> =
                        (0..la).map(|i| a_lanes[i]._eq(&b_lanes[j])).collect();
                    let refs: Vec<&Bool<'ctx>> = terms.iter().collect();
                    res1.push(Bool::or(ctx, &refs));
                } else {
                    let terms: Vec<Bool<'ctx>> = (0..upper_bound)
                        .map(|i| Bool::and(ctx, &[&valid_a[i], &a_lanes[i]._eq(&b_lanes[j])]))
                        .collect();
                    let refs: Vec<&Bool<'ctx>> = terms.iter().collect();
                    res1.push(Bool::and(ctx, &[&valid_b[j], &Bool::or(ctx, &refs)]));
                }
            }
        }
        // 01: Ranges
        1 => {
            for j in 0..upper_bound {
                if let Some((la, lb)) = explicit_lens {
                    let pair_limit = la & !1;
                    if j >= lb || pair_limit == 0 {
                        res1.push(f.clone());
                        continue;
                    }
                    let mut terms = Vec::with_capacity(pair_limit / 2);
                    let mut i = 0;
                    while i < pair_limit {
                        terms.push(lane_in_range(&b_lanes[j], &a_lanes[i], &a_lanes[i + 1]));
                        i += 2;
                    }
                    let refs: Vec<&Bool<'ctx>> = terms.iter().collect();
                    res1.push(Bool::or(ctx, &refs));
                } else {
                    let mut terms = Vec::with_capacity(upper_bound / 2);
                    let mut i = 0;
                    while i + 1 < upper_bound {
                        let ok = lane_in_range(&b_lanes[j], &a_lanes[i], &a_lanes[i + 1]);
                        terms.push(Bool::and(ctx, &[&valid_a[i + 1], &ok]));
                        i += 2;
                    }
                    let refs: Vec<&Bool<'ctx>> = terms.iter().collect();
                    res1.push(Bool::and(ctx, &[&valid_b[j], &Bool::or(ctx, &refs)]));
                }
            }
        }
        // 10: Equal each
        2 => {
            for j in 0..upper_bound {
                if let Some((la, lb)) = explicit_lens {
                    if j < la && j < lb {
                        res1.push(a_lanes[j]._eq(&b_lanes[j]));
                    } else {
                        res1.push(Bool::from_bool(ctx, j >= la && j >= lb));
                    }
                } else {
                    let both_valid = Bool::and(
                        ctx,
                        &[&valid_a[j], &valid_b[j], &a_lanes[j]._eq(&b_lanes[j])],
                    );
                    let both_invalid = Bool::and(ctx, &[&valid_a[j].not(), &valid_b[j].not()]);
                    res1.push(Bool::or(ctx, &[&both_valid, &both_invalid]));
                }
            }
        }
        // 11: Equal ordered (substring search)
        _ => {
            for j in 0..upper_bound {
                if let Some((la, lb)) = explicit_lens {
                    let mut terms = Vec::new();
                    let mut impossible = false;
                    for k in 0..(upper_bound - j) {
                        if k >= la {
                            break;
                        }
                        if j + k >= lb {
                            impossible = true;
                            break;
                        }
                        terms.push(a_lanes[k]._eq(&b_lanes[j + k]));
                    }
                    if impossible {
                        res1.push(f.clone());
                    } else if terms.is_empty() {
                        res1.push(t.clone());
                    } else if terms.len() == 1 {
                        res1.push(terms.pop().unwrap());
                    } else {
                        let refs: Vec<&Bool<'ctx>> = terms.iter().collect();
                        res1.push(Bool::and(ctx, &refs));
                    }
                } else {
                    let mut terms = Vec::with_capacity(upper_bound - j);
                    for k in 0..(upper_bound - j) {
                        let a_invalid = valid_a[k].not();
                        let both_valid_eq =
                            Bool::and(ctx, &[&valid_b[j + k], &a_lanes[k]._eq(&b_lanes[j + k])]);
                        terms.push(Bool::or(ctx, &[&a_invalid, &both_valid_eq]));
                    }
                    let refs: Vec<&Bool<'ctx>> = terms.iter().collect();
                    res1.push(Bool::and(ctx, &refs));
                }
            }
        }
    }

    let res2: Vec<Bool<'ctx>> = match polarity {
        1 => res1.into_iter().map(|b| b.not()).collect(),
        3 => res1
            .into_iter()
            .enumerate()
            .map(|(j, bit)| {
                if let Some((_, lb)) = explicit_lens {
                    if j < lb {
                        bit.not()
                    } else {
                        bit
                    }
                } else {
                    valid_b[j].ite(&bit.not(), &bit)
                }
            })
            .collect(),
        _ => res1,
    };

    (res2, implicit_flags)
}

/// Handle SSE4.2 `PCMPESTRI` (`0xd8`), `PCMPESTRM` (`0xd9`),
/// `PCMPISTRI` (`0xda`), and `PCMPISTRM` (`0xdb`).
///
/// pcode inputs: `[op_index, xmm1, xmm2_or_m128, imm8]`.
/// Output: `ECX` (32-bit index) for `*STRI`, `XMM0` (128-bit mask) for `*STRM`.
/// Also updates `CF`, `ZF`, `SF`, `OF`, `AF`, `PF` per Intel SDM Volume 2B.
pub fn handle_pcmpstr<'ctx>(
    executor: &mut ConcolicExecutor<'ctx>,
    instruction: Inst,
    explicit: bool,
    is_mask: bool,
) -> Result<(), String> {
    let a_vn = instruction
        .inputs
        .get(1)
        .ok_or("PCMPSTR missing first XMM operand")?
        .clone();
    let b_vn = instruction
        .inputs
        .get(2)
        .ok_or("PCMPSTR missing second XMM/m128 operand")?
        .clone();
    let imm8 = get_imm8(&instruction, 3)?;

    let a_cv = executor
        .varnode_to_concolic(&a_vn)
        .map_err(|e| e.to_string())?;
    let b_cv = executor
        .varnode_to_concolic(&b_vn)
        .map_err(|e| e.to_string())?;

    let to_u128 = |cv: &ConcolicEnum<'_>| -> u128 {
        match cv.get_full_concrete_value() {
            ConcreteVar::LargeInt(chunks) => {
                let lo = chunks.first().copied().unwrap_or(0) as u128;
                let hi = chunks.get(1).copied().unwrap_or(0) as u128;
                lo | (hi << 64)
            }
            ConcreteVar::Int(v) => v as u128,
            other => other.to_u64() as u128,
        }
    };
    let a_c = to_u128(&a_cv);
    let b_c = to_u128(&b_cv);

    let explicit_lens = if explicit {
        // Explicit lengths come from EAX (0x0) and EDX (0x10).
        let eax = executor
            .get_register_overlay_aware(0x0, 32)
            .ok_or("PCMPESTR: failed to read EAX")?
            .concrete
            .to_u64() as i32;
        let edx = executor
            .get_register_overlay_aware(0x10, 32)
            .ok_or("PCMPESTR: failed to read EDX")?
            .concrete
            .to_u64() as i32;
        Some((eax, edx))
    } else {
        None
    };

    let c = pcmpstr_concrete(a_c, b_c, imm8, explicit_lens);
    let is_word = (imm8 & 0x01) != 0;
    let out_sel = (imm8 >> 6) & 0x01;
    let upper_bound: usize = if is_word { 8 } else { 16 };
    let ctx = executor.context;

    // Fast path: if both operands are concrete, avoid building any Z3 ASTs.
    let (cf_s, zf_s, sf_s, of_s, out_res) = if is_concolic_concrete(&a_cv)
        && is_concolic_concrete(&b_cv)
    {
        let cf_s = Bool::from_bool(ctx, c.cf);
        let zf_s = Bool::from_bool(ctx, c.zf);
        let sf_s = Bool::from_bool(ctx, c.sf);
        let of_s = Bool::from_bool(ctx, c.of);
        if is_mask {
            let sym = concat_le(&[
                BV::from_u64(ctx, c.mask as u64, 64),
                BV::from_u64(ctx, (c.mask >> 64) as u64, 64),
            ]);
            (cf_s, zf_s, sf_s, of_s, Err(sym))
        } else {
            (
                cf_s,
                zf_s,
                sf_s,
                of_s,
                Ok(BV::from_u64(ctx, c.index as u64, 32)),
            )
        }
    } else {
        let norm128 = |cv: &ConcolicEnum<'ctx>| -> BV<'ctx> {
            let sym = cv.get_symbolic_value_bv(ctx);
            let sz = sym.get_size();
            if sz < 128 {
                sym.zero_ext(128 - sz)
            } else if sz > 128 {
                sym.extract(127, 0)
            } else {
                sym
            }
        };
        let a_s = norm128(&a_cv);
        let b_s = norm128(&b_cv);
        let clamped = explicit_lens.map(|(eax, edx)| {
            (
                (eax.unsigned_abs() as usize).min(upper_bound),
                (edx.unsigned_abs() as usize).min(upper_bound),
            )
        });
        let (res2_s, implicit_flags) = pcmpstr_symbolic(ctx, &a_s, &b_s, imm8, clamped);
        let res2_refs: Vec<&Bool<'_>> = res2_s.iter().collect();
        let cf_s = Bool::or(ctx, &res2_refs);
        let of_s = res2_s[0].clone();
        let (zf_s, sf_s) = implicit_flags
            .unwrap_or_else(|| (Bool::from_bool(ctx, c.zf), Bool::from_bool(ctx, c.sf)));

        if is_mask {
            let sym = if out_sel == 0 {
                let one1 = BV::from_u64(ctx, 1, 1);
                let zero1 = BV::from_u64(ctx, 0, 1);
                let bits: Vec<BV> = res2_s.iter().map(|b| b.ite(&one1, &zero1)).collect();
                let low = concat_le(&bits);
                low.zero_ext(128 - upper_bound as u32)
            } else {
                let lane_bits = if is_word { 16 } else { 8 };
                let all_ones = BV::from_u64(ctx, if is_word { 0xFFFF } else { 0xFF }, lane_bits);
                let zero = BV::from_u64(ctx, 0, lane_bits);
                let lanes: Vec<BV> = res2_s.iter().map(|b| b.ite(&all_ones, &zero)).collect();
                concat_le(&lanes)
            };
            (cf_s, zf_s, sf_s, of_s, Err(sym))
        } else {
            let mut acc = BV::from_u64(ctx, upper_bound as u64, 32);
            if out_sel == 0 {
                for (j, bit) in res2_s.iter().enumerate().rev() {
                    acc = bit.ite(&BV::from_u64(ctx, j as u64, 32), &acc);
                }
            } else {
                for (j, bit) in res2_s.iter().enumerate() {
                    acc = bit.ite(&BV::from_u64(ctx, j as u64, 32), &acc);
                }
            }
            (cf_s, zf_s, sf_s, of_s, Ok(acc))
        }
    };

    // Update the 6 SSE4.2 status flags (CF=0x200, PF=0x202, AF=0x204, ZF=0x206, SF=0x207, OF=0x20b).
    let false_sym = Bool::from_bool(ctx, false);
    for (offset, concrete_flag, sym_flag) in [
        (0x200u64, c.cf, cf_s),
        (0x202u64, false, false_sym.clone()),
        (0x204u64, false, false_sym),
        (0x206u64, c.zf, zf_s),
        (0x207u64, c.sf, sf_s),
        (0x20bu64, c.of, of_s),
    ] {
        let flag_cv = ConcolicVar::new_concrete_and_symbolic_bool(concrete_flag, sym_flag, ctx, 8);
        executor.set_register_overlay_aware(offset, flag_cv, 8)?;
    }

    match out_res {
        Ok(idx_sym) => {
            // On x86-64, writing a 32-bit GPR (`ECX`, offset 0x8) zero-extends
            // to the full 64-bit register (`RCX`). Go's `indexbody` relies on
            // the upper 32 bits of `RCX` being zero when it immediately does
            // `ADDQ CX, DI`.
            if let Some(Varnode {
                var: Var::Register(offset, _),
                size,
            }) = instruction.output.as_ref()
            {
                if size.to_bitvector_size() == 32 {
                    let out64 = ConcolicVar::new_concrete_and_symbolic_int(
                        c.index as u64,
                        idx_sym.zero_ext(32),
                        ctx,
                    );
                    return executor.set_register_overlay_aware(*offset, out64, 64);
                }
            }
            let out_cv = ConcolicVar::new_concrete_and_symbolic_int(c.index as u64, idx_sym, ctx);
            executor.handle_output(instruction.output.as_ref(), out_cv)
        }
        Err(mask_sym) => write_xmm_result(executor, &instruction, c.mask, mask_sym),
    }
}

/// Handle VMOVDQU - Move Unaligned Packed Integer Values (AVX)
///
/// Not implemented for AMD64 Opteron G1 (lacks AVX support).
pub fn handle_vmovdqu_avx(
    _executor: &mut ConcolicExecutor,
    _instruction: Inst,
) -> Result<(), String> {
    panic!("VMOVDQU (AVX) is not supported on AMD64 Opteron G1.");
}

/// Handle VMOVNTDQ - Store Packed Integers Using Non-Temporal Hint (AVX)
///
/// Not implemented for AMD64 Opteron G1 (lacks AVX support).
pub fn handle_vmovntdq_avx(
    _executor: &mut ConcolicExecutor,
    _instruction: Inst,
) -> Result<(), String> {
    panic!("VMOVNTDQ (AVX) is not supported on AMD64 Opteron G1.");
}

/// Handle VPTEST - Logical Compare (AVX)
///
/// Not implemented for AMD64 Opteron G1 (lacks AVX support).
pub fn handle_vptest_avx(
    _executor: &mut ConcolicExecutor,
    _instruction: Inst,
) -> Result<(), String> {
    panic!("VPTEST (AVX) is not supported on AMD64 Opteron G1.");
}

/// Handle VPXOR - Bitwise Logical XOR (AVX)
///
/// Not implemented for AMD64 Opteron G1 (lacks AVX support).
pub fn handle_vpxor_avx(
    _executor: &mut ConcolicExecutor,
    _instruction: Inst,
) -> Result<(), String> {
    panic!("VPXOR (AVX) is not supported on AMD64 Opteron G1.");
}

/// Handle VPAND - Bitwise Logical AND (AVX2)
///
/// Not implemented for AMD64 Opteron G1 (lacks AVX2 support).
pub fn handle_vpand_avx2(
    _executor: &mut ConcolicExecutor,
    _instruction: Inst,
) -> Result<(), String> {
    panic!("VPAND (AVX2) is not supported on AMD64 Opteron G1.");
}

/// Handle VPCMPEQB - Compare Packed Bytes for Equality (AVX2)
///
/// Not implemented for AMD64 Opteron G1 (lacks AVX2 support).
pub fn handle_vpcmpeqb_avx2(
    _executor: &mut ConcolicExecutor,
    _instruction: Inst,
) -> Result<(), String> {
    panic!("VPCMPEQB (AVX2) is not supported on AMD64 Opteron G1.");
}

/// Handle VPBROADCASTB - Broadcast Byte (AVX2)
///
/// Not implemented for AMD64 Opteron G1 (lacks AVX2 support).
pub fn handle_vpbroadcastb_avx2(
    _executor: &mut ConcolicExecutor,
    _instruction: Inst,
) -> Result<(), String> {
    panic!("VPBROADCASTB (AVX2) is not supported on AMD64 Opteron G1.");
}

/// Handle VPMULLW - Multiply Packed Signed Word Integers (AVX)
///
/// Performs element-wise multiplication of packed 16-bit signed integers and stores
/// the lower 16 bits of each 32-bit product. Supports 128-bit (XMM) or 256-bit (YMM) operands.
pub fn handle_vpmullw_avx(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    // Validate instruction format
    if instruction.inputs.len() < 3 {
        return Err(format!(
            "VPMULLW requires at least 3 inputs, got {}",
            instruction.inputs.len()
        ));
    }

    // Input 1 and 2 are the source operands
    let src1_varnode = &instruction.inputs[1];
    let src2_varnode = &instruction.inputs[2];

    log!(
        executor.trace_logger,
        "VPMULLW src1: {:?}, src2: {:?}",
        src1_varnode,
        src2_varnode
    );

    // Fetch source values
    let src1 = executor
        .varnode_to_concolic(src1_varnode)
        .map_err(|e| format!("Failed to fetch src1: {}", e))?;
    let src2 = executor
        .varnode_to_concolic(src2_varnode)
        .map_err(|e| format!("Failed to fetch src2: {}", e))?;

    // Determine the size (128-bit = 8 words, 256-bit = 16 words)
    let size_bits = src1_varnode.size.to_bitvector_size();
    let num_words = (size_bits / 16) as usize; // Number of 16-bit words

    log!(
        executor.trace_logger,
        "VPMULLW processing {} x 16-bit words (total {} bits)",
        num_words,
        size_bits
    );

    // Extract src1 words
    let concrete_val1 = src1.get_full_concrete_value();
    let concrete_u64s1 = match &concrete_val1 {
        ConcreteVar::Int(v) => vec![*v],
        ConcreteVar::LargeInt(v) => v.clone(),
        _ => vec![0],
    };
    let symbolic_bv1 = src1.get_symbolic_value_bv(executor.context);
    let symbolic_bvs1 = match &src1 {
        ConcolicEnum::ConcolicVar(var) => match &var.symbolic {
            SymbolicVar::LargeInt(bvs) => bvs.clone(),
            _ => vec![symbolic_bv1.clone()],
        },
        ConcolicEnum::CpuConcolicValue(cpu) => match &cpu.symbolic {
            SymbolicVar::LargeInt(bvs) => bvs.clone(),
            _ => vec![symbolic_bv1.clone()],
        },
        _ => vec![symbolic_bv1.clone()],
    };

    let mut src1_words = Vec::new();
    let mut src1_symbolic_words = Vec::new();
    for (chunk_idx, &chunk) in concrete_u64s1.iter().enumerate() {
        for word_in_chunk in 0..4 {
            if src1_words.len() >= num_words {
                break;
            }
            src1_words.push(((chunk >> (word_in_chunk * 16)) & 0xFFFF) as u16);
            let bv_chunk = &symbolic_bvs1[chunk_idx.min(symbolic_bvs1.len() - 1)];
            let bit_start = word_in_chunk * 16;
            let bit_end = bit_start + 15;
            src1_symbolic_words.push(bv_chunk.extract(bit_end as u32, bit_start as u32));
        }
    }

    // Extract src2 words
    let concrete_val2 = src2.get_full_concrete_value();
    let concrete_u64s2 = match &concrete_val2 {
        ConcreteVar::Int(v) => vec![*v],
        ConcreteVar::LargeInt(v) => v.clone(),
        _ => vec![0],
    };
    let symbolic_bv2 = src2.get_symbolic_value_bv(executor.context);
    let symbolic_bvs2 = match &src2 {
        ConcolicEnum::ConcolicVar(var) => match &var.symbolic {
            SymbolicVar::LargeInt(bvs) => bvs.clone(),
            _ => vec![symbolic_bv2.clone()],
        },
        ConcolicEnum::CpuConcolicValue(cpu) => match &cpu.symbolic {
            SymbolicVar::LargeInt(bvs) => bvs.clone(),
            _ => vec![symbolic_bv2.clone()],
        },
        _ => vec![symbolic_bv2.clone()],
    };

    let mut src2_words = Vec::new();
    let mut src2_symbolic_words = Vec::new();
    for (chunk_idx, &chunk) in concrete_u64s2.iter().enumerate() {
        for word_in_chunk in 0..4 {
            if src2_words.len() >= num_words {
                break;
            }
            src2_words.push(((chunk >> (word_in_chunk * 16)) & 0xFFFF) as u16);
            let bv_chunk = &symbolic_bvs2[chunk_idx.min(symbolic_bvs2.len() - 1)];
            let bit_start = word_in_chunk * 16;
            let bit_end = bit_start + 15;
            src2_symbolic_words.push(bv_chunk.extract(bit_end as u32, bit_start as u32));
        }
    }

    // Perform element-wise multiplication and take low 16 bits
    let mut result_concrete_words = Vec::new();
    let mut result_symbolic_words = Vec::new();

    let zero_bv = BV::from_u64(executor.context, 0, 16);

    for i in 0..num_words {
        let w1 = src1_words.get(i).copied().unwrap_or(0) as i16; // Signed 16-bit
        let w2 = src2_words.get(i).copied().unwrap_or(0) as i16; // Signed 16-bit

        // Multiply (results in 32-bit) and take low 16 bits
        let product = (w1 as i32).wrapping_mul(w2 as i32);
        let result_word = (product & 0xFFFF) as u16;
        result_concrete_words.push(result_word);

        // Symbolic multiplication
        let sym1 = src1_symbolic_words.get(i).unwrap_or(&zero_bv);
        let sym2 = src2_symbolic_words.get(i).unwrap_or(&zero_bv);

        let sym_product = sym1.bvmul(sym2); // 16-bit * 16-bit = 16-bit in Z3 (wraps)
        result_symbolic_words.push(sym_product);
    }

    log!(
        executor.trace_logger,
        "VPMULLW computed {} words",
        result_concrete_words.len()
    );

    // Pack result words back into 64-bit chunks
    let mut result_concrete_chunks = Vec::new();
    let mut result_symbolic_chunks = Vec::new();

    for chunk_idx in 0..num_words.div_ceil(4) {
        let base = chunk_idx * 4;
        let mut concrete_chunk = 0u64;

        // Combine 4x16-bit words into one 64-bit chunk
        for word_in_chunk in 0..4 {
            let idx = base + word_in_chunk;
            if idx < num_words {
                let word = result_concrete_words[idx] as u64;
                concrete_chunk |= word << (word_in_chunk * 16);
            }
        }
        result_concrete_chunks.push(concrete_chunk);

        // Combine symbolic words
        let mut symbolic_chunk = result_symbolic_words[base].clone();
        for word_in_chunk in 1..4 {
            let idx = base + word_in_chunk;
            if idx < num_words {
                symbolic_chunk = result_symbolic_words[idx].concat(&symbolic_chunk);
            } else {
                symbolic_chunk = BV::from_u64(executor.context, 0, 16).concat(&symbolic_chunk);
            }
        }
        result_symbolic_chunks.push(symbolic_chunk);
    }

    // Create result
    let result = if result_concrete_chunks.len() == 1 {
        ConcolicVar::new_concrete_and_symbolic_int(
            result_concrete_chunks[0],
            result_symbolic_chunks[0].clone(),
            executor.context,
        )
    } else {
        ConcolicVar::new_concrete_and_symbolic_large_int(
            result_concrete_chunks,
            result_symbolic_chunks,
            executor.context,
        )
    };

    // Write result to output (if output exists)
    // Some VPMULLW variants may not have an explicit output varnode
    if instruction.output.is_some() {
        executor.handle_output(instruction.output.as_ref(), result)?;
    } else {
        log!(
            executor.trace_logger,
            "VPMULLW: No output varnode, result computed but not stored"
        );
    }

    Ok(())
}

/// Handle VBROADCASTSD - Broadcast Double-Precision Float (AVX)
///
/// Broadcasts a 64-bit double-precision floating-point value to all four 64-bit lanes
/// of a 256-bit YMM register.
pub fn handle_vbroadcastsd_avx(
    executor: &mut ConcolicExecutor,
    instruction: Inst,
) -> Result<(), String> {
    // Validate instruction format
    // Expected: CallOther with 3 inputs: [const_index, dest_ymm, src_xmm/mem]
    if instruction.inputs.len() < 3 {
        return Err(format!(
            "VBROADCASTSD requires at least 3 inputs, got {}",
            instruction.inputs.len()
        ));
    }

    // Input 1 is the destination YMM register (256 bits)
    // Input 2 is the source (64-bit value to broadcast)
    let source_varnode = &instruction.inputs[2];

    log!(
        executor.trace_logger,
        "VBROADCASTSD source: {:?}",
        source_varnode
    );

    // Fetch the 64-bit source value
    let source_value = executor
        .varnode_to_concolic(source_varnode)
        .map_err(|e| format!("Failed to fetch source value: {}", e))?;

    // Extract the 64-bit value (concrete and symbolic)
    let concrete_64bit = source_value.get_concrete_value();
    let symbolic_64bit_bv = source_value.get_symbolic_value_bv(executor.context);

    log!(
        executor.trace_logger,
        "Broadcasting 64-bit value: concrete=0x{:016x}, symbolic_size={}",
        concrete_64bit,
        symbolic_64bit_bv.get_size()
    );

    // Ensure source is 64 bits
    let symbolic_64bit = if symbolic_64bit_bv.get_size() < 64 {
        symbolic_64bit_bv.zero_ext(64 - symbolic_64bit_bv.get_size())
    } else if symbolic_64bit_bv.get_size() > 64 {
        symbolic_64bit_bv.extract(63, 0)
    } else {
        symbolic_64bit_bv.clone()
    };

    // Broadcast to 4x64-bit values (256 bits total for YMM)
    // YMM register layout: [bits 0-63, bits 64-127, bits 128-191, bits 192-255]
    // All four 64-bit lanes get the same value
    let concrete_chunks = vec![
        concrete_64bit,
        concrete_64bit,
        concrete_64bit,
        concrete_64bit,
    ];
    let symbolic_chunks = vec![
        symbolic_64bit.clone(),
        symbolic_64bit.clone(),
        symbolic_64bit.clone(),
        symbolic_64bit,
    ];

    // Create the result as a LargeInt (256 bits = 4 x 64-bit chunks)
    let result = ConcolicVar::new_concrete_and_symbolic_large_int(
        concrete_chunks,
        symbolic_chunks,
        executor.context,
    );

    log!(
        executor.trace_logger,
        "VBROADCASTSD result: 4 lanes of 0x{:016x}",
        concrete_64bit
    );

    // Write result to output (destination YMM register)
    executor.handle_output(instruction.output.as_ref(), result)?;

    Ok(())
}

/// Handle PSHUFW (Packed Shuffle Word) - generator CALLOTHER 0x9c
///
/// PSHUFW shuffles the words in the source MMX register according to an 8-bit immediate order operand.
/// Each 2-bit field in the order operand selects which of the 4 source words to copy to the destination.
///
/// Instruction format: PSHUFW mm, mm/m64, imm8
pub fn handle_pshufw(executor: &mut ConcolicExecutor, instruction: Inst) -> Result<(), String> {
    // Get the immediate shuffle control byte (should be in inputs[1])
    let shuffle_control = match instruction.inputs.get(3) {
        Some(Varnode {
            var: Var::Const(val),
            ..
        }) => {
            let val_str = val.trim_start_matches("0x");
            u8::from_str_radix(val_str, 16)
                .map_err(|_| format!("Failed to parse shuffle control: {}", val))?
        }
        _ => {
            return Err("PSHUFW requires shuffle control as constant immediate".to_string());
        }
    };

    // Get source operand (input[1] - the MMX register or memory)
    let src_var = executor
        .varnode_to_concolic(&instruction.inputs[1])
        .map_err(|e| e.to_string())?;
    let src_concrete = src_var.get_concrete_value();

    log!(
        executor.trace_logger,
        "PSHUFW: source=0x{:016x}, shuffle_control=0x{:02x}",
        src_concrete,
        shuffle_control
    );

    // Extract the 4 words (16-bit each) from source
    let word0 = src_concrete & 0xFFFF;
    let word1 = (src_concrete >> 16) & 0xFFFF;
    let word2 = (src_concrete >> 32) & 0xFFFF;
    let word3 = (src_concrete >> 48) & 0xFFFF;
    let words = [word0, word1, word2, word3];

    // Shuffle according to control byte
    // Bits 0-1 select source for dest word 0
    // Bits 2-3 select source for dest word 1
    // Bits 4-5 select source for dest word 2
    // Bits 6-7 select source for dest word 3
    let dest_word0 = words[(shuffle_control & 0x3) as usize];
    let dest_word1 = words[((shuffle_control >> 2) & 0x3) as usize];
    let dest_word2 = words[((shuffle_control >> 4) & 0x3) as usize];
    let dest_word3 = words[((shuffle_control >> 6) & 0x3) as usize];

    // Combine shuffled words into result
    let result_concrete = dest_word0 | (dest_word1 << 16) | (dest_word2 << 32) | (dest_word3 << 48);

    log!(
        executor.trace_logger,
        "PSHUFW: result=0x{:016x} (words: 0x{:04x}, 0x{:04x}, 0x{:04x}, 0x{:04x})",
        result_concrete,
        dest_word0,
        dest_word1,
        dest_word2,
        dest_word3
    );

    // For symbolic execution, we simplify by using the concrete result
    // A full symbolic implementation would need to track each word shuffle symbolically
    let result_symbolic = BV::from_u64(executor.context, result_concrete, 64);

    let result = ConcolicVar::new_concrete_and_symbolic_int(
        result_concrete,
        result_symbolic,
        executor.context,
    );

    // Write result to output MMX register
    executor.handle_output(instruction.output.as_ref(), result)?;

    Ok(())
}

#[cfg(test)]
mod simd_shuffle_tests {
    use super::{
        concat_le, pcmpstr_concrete, pcmpstr_symbolic, pshufb_byte_map, pshufb_concrete,
        pshufhw_word_map, pshuflw_word_map, shuffle_words_concrete, word16, Ast, BV,
    };

    // Words packed little-endian: w0 in bits[15:0], w7 in bits[127:112].
    fn pack_words(words: [u16; 8]) -> u128 {
        words
            .iter()
            .enumerate()
            .fold(0u128, |acc, (k, &w)| acc | ((w as u128) << (16 * k)))
    }

    // Bytes packed little-endian: b0 in bits[7:0], b15 in bits[127:120].
    fn pack_bytes(bytes: [u8; 16]) -> u128 {
        bytes
            .iter()
            .enumerate()
            .fold(0u128, |acc, (i, &b)| acc | ((b as u128) << (8 * i)))
    }

    fn byte_at(v: u128, i: usize) -> u8 {
        ((v >> (8 * i)) & 0xFF) as u8
    }

    const IDENTITY_IMM: u8 = 0b11_10_01_00; // 0xE4: selects lanes 3,2,1,0

    #[test]
    fn word16_extracts_little_endian_lanes() {
        let v = pack_words([0, 1, 2, 3, 4, 5, 6, 7]);
        for k in 0..8 {
            assert_eq!(word16(v, k), k as u16);
        }
    }

    #[test]
    fn pshuflw_identity_imm_is_a_noop() {
        assert_eq!(pshuflw_word_map(IDENTITY_IMM), [0, 1, 2, 3, 4, 5, 6, 7]);
        let v = pack_words([9, 8, 7, 6, 5, 4, 3, 2]);
        assert_eq!(
            shuffle_words_concrete(v, &pshuflw_word_map(IDENTITY_IMM)),
            v
        );
    }

    #[test]
    fn pshuflw_broadcasts_word0_with_zero_imm() {
        // imm=0 selects source word 0 for all four low lanes; high quadword
        // is copied through. This is exactly Go's matchH2 broadcast step.
        let map = pshuflw_word_map(0);
        assert_eq!(map, [0, 0, 0, 0, 4, 5, 6, 7]);
        let src = pack_words([0xAABB, 1, 2, 3, 4, 5, 6, 7]);
        let out = shuffle_words_concrete(src, &map);
        assert_eq!(
            out,
            pack_words([0xAABB, 0xAABB, 0xAABB, 0xAABB, 4, 5, 6, 7])
        );
    }

    #[test]
    fn pshuflw_reverses_low_words() {
        // imm selecting (3,2,1,0) for lanes (0,1,2,3) reverses the low quadword.
        let map = pshuflw_word_map(0b00_01_10_11);
        assert_eq!(map, [3, 2, 1, 0, 4, 5, 6, 7]);
        let src = pack_words([0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(
            shuffle_words_concrete(src, &map),
            pack_words([3, 2, 1, 0, 4, 5, 6, 7])
        );
    }

    #[test]
    fn pshufhw_shuffles_only_high_quadword() {
        assert_eq!(pshufhw_word_map(IDENTITY_IMM), [0, 1, 2, 3, 4, 5, 6, 7]);
        // imm=0 => high lanes all take source word 4.
        let map = pshufhw_word_map(0);
        assert_eq!(map, [0, 1, 2, 3, 4, 4, 4, 4]);
        let src = pack_words([0, 1, 2, 3, 0xC0DE, 5, 6, 7]);
        assert_eq!(
            shuffle_words_concrete(src, &map),
            pack_words([0, 1, 2, 3, 0xC0DE, 0xC0DE, 0xC0DE, 0xC0DE])
        );
    }

    #[test]
    fn pshufb_selects_and_zeroes_lanes() {
        // Data bytes: byte i == i. Control: lane 0 picks byte 5, lane 1 picks
        // byte 0, lane 2 has MSB set (=> zero), remaining lanes pick byte 15.
        let data = pack_bytes(std::array::from_fn(|i| i as u8));
        let mut ctrl_bytes = [0x0Fu8; 16];
        ctrl_bytes[0] = 0x05;
        ctrl_bytes[1] = 0x00;
        ctrl_bytes[2] = 0x80; // MSB set => zero lane
        let ctrl = pack_bytes(ctrl_bytes);

        let map = pshufb_byte_map(ctrl);
        assert_eq!(map[0], Some(5));
        assert_eq!(map[1], Some(0));
        assert_eq!(map[2], None);
        assert_eq!(map[15], Some(15));

        let out = pshufb_concrete(data, &map);
        assert_eq!(byte_at(out, 0), 5);
        assert_eq!(byte_at(out, 1), 0);
        assert_eq!(byte_at(out, 2), 0); // zeroed lane
        assert_eq!(byte_at(out, 15), 15);
    }

    #[test]
    fn pshufb_index_wraps_to_low_nibble() {
        // Control bytes 0x10..0x1F (no MSB) must index bytes 0..15 (low nibble).
        let data = pack_bytes(std::array::from_fn(|i| i as u8));
        let ctrl = pack_bytes(std::array::from_fn(|i| 0x10 | i as u8));
        let map = pshufb_byte_map(ctrl);
        for (i, sel) in map.iter().enumerate() {
            assert_eq!(*sel, Some(i));
        }
        assert_eq!(pshufb_concrete(data, &map), data);
    }

    fn str_to_u128(s: &str) -> u128 {
        let mut bytes = [0u8; 16];
        let b = s.as_bytes();
        let n = b.len().min(16);
        bytes[..n].copy_from_slice(&b[..n]);
        u128::from_le_bytes(bytes)
    }

    #[test]
    fn pcmpestri_equal_ordered_go_strings_index() {
        // Issue #59: PCMPESTRI imm8=0x0c (unsigned bytes, equal ordered, positive, LSB).
        // Pattern "consul" (len 6) in "hashicorp/consul" (len 16) -> match at index 10.
        let pat = str_to_u128("consul");
        let hay = str_to_u128("hashicorp/consul");
        let r = pcmpstr_concrete(pat, hay, 0x0c, Some((6, 16)));
        assert_eq!(r.index, 10);
        assert!(r.cf);
        assert!(!r.zf); // len_b == 16
        assert!(r.sf); // len_a == 6 < 16
        assert!(!r.of);

        // Partial match at tail of 16-byte chunk: "aws" in "xxxxxxxxxxxxxxaw" -> index 14.
        let r_tail = pcmpstr_concrete(
            str_to_u128("aws"),
            str_to_u128("xxxxxxxxxxxxxxaw"),
            0x0c,
            Some((3, 16)),
        );
        assert_eq!(r_tail.index, 14);
        assert!(r_tail.cf);

        // No match: "zzz" in "hashicorp/consul" -> index 16, CF=0.
        let r_none = pcmpstr_concrete(str_to_u128("zzz"), hay, 0x0c, Some((3, 16)));
        assert_eq!(r_none.index, 16);
        assert!(!r_none.cf);
        assert!(!r_none.of);

        // Match at index 0 sets OF=1.
        let r_zero = pcmpstr_concrete(str_to_u128("hash"), hay, 0x0c, Some((4, 16)));
        assert_eq!(r_zero.index, 0);
        assert!(r_zero.cf);
        assert!(r_zero.of);
    }

    #[test]
    fn pcmpstr_all_aggregation_and_polarity_modes() {
        // Equal any (0x00): find any of "/:" in "hashicorp/consul" -> '/' at index 9.
        let r = pcmpstr_concrete(
            str_to_u128("/:"),
            str_to_u128("hashicorp/consul"),
            0x00,
            Some((2, 16)),
        );
        assert_eq!(r.index, 9);
        assert!(r.cf);

        // Ranges (0x04): unsigned byte range ['A'..'Z'] in "abcDef" -> 'D' at index 3.
        let r = pcmpstr_concrete(str_to_u128("AZ"), str_to_u128("abcDef"), 0x04, Some((2, 6)));
        assert_eq!(r.index, 3);
        assert!(r.cf);
        assert!(r.zf);

        // Equal each + masked negative (0x38 = equal_each(0x08) | masked_neg(0x30)):
        // first differing byte between "hello!" and "helXo!" -> index 3.
        let r = pcmpstr_concrete(
            str_to_u128("hello!"),
            str_to_u128("helXo!"),
            0x38,
            Some((6, 6)),
        );
        assert_eq!(r.index, 3);
        assert!(r.cf);

        // MSB selection (bit 6 = 0x40): last '/' in "a/b/c/d" -> index 5.
        let r = pcmpstr_concrete(str_to_u128("/"), str_to_u128("a/b/c/d"), 0x40, Some((1, 7)));
        assert_eq!(r.index, 5);

        // Implicit lengths (PCMPISTRI): NUL-terminated strings.
        let r = pcmpstr_concrete(str_to_u128("cd"), str_to_u128("abcdef"), 0x0c, None);
        assert_eq!(r.index, 2);
        assert!(r.cf && r.zf && r.sf);

        // Byte-mask output (PCMPESTRM with bit 6 = 0x40): '/' in "a/b/" -> bytes 1 and 3 are 0xFF.
        let r = pcmpstr_concrete(str_to_u128("/"), str_to_u128("a/b/"), 0x40, Some((1, 4)));
        assert_eq!(r.int_res2, 0b1010);
        assert_eq!(byte_at(r.mask, 0), 0x00);
        assert_eq!(byte_at(r.mask, 1), 0xFF);
        assert_eq!(byte_at(r.mask, 2), 0x00);
        assert_eq!(byte_at(r.mask, 3), 0xFF);

        // Explicit length i32::MIN clamps cleanly without overflow.
        let r = pcmpstr_concrete(
            str_to_u128("a"),
            str_to_u128("a"),
            0x0c,
            Some((i32::MIN, i32::MIN)),
        );
        assert_eq!(r.index, 0);
        assert!(!r.zf && !r.sf);
    }

    #[test]
    fn pcmpestri_symbolic_solves_substring_search() {
        use z3::{Config, Context, SatResult, Solver};

        let cfg = Config::new();
        let ctx = Context::new(&cfg);

        // Concrete needle "/" (len 1), symbolic 4-byte haystack b[0..4].
        let a_sym = BV::from_u64(&ctx, b'/' as u64, 64).zero_ext(64);
        let b0 = BV::new_const(&ctx, "b0", 8);
        let b1 = BV::new_const(&ctx, "b1", 8);
        let b2 = BV::new_const(&ctx, "b2", 8);
        let b3 = BV::new_const(&ctx, "b3", 8);
        let b_low = concat_le(&[b0.clone(), b1.clone(), b2.clone(), b3.clone()]).zero_ext(32);
        let b_sym = concat_le(&[b_low, BV::from_u64(&ctx, 0, 64)]);

        let (res2, _) = pcmpstr_symbolic(&ctx, &a_sym, &b_sym, 0x0c, Some((1, 4)));
        let mut idx = BV::from_u64(&ctx, 16, 32);
        for j in (0..16).rev() {
            idx = res2[j].ite(&BV::from_u64(&ctx, j as u64, 32), &idx);
        }

        // Asking for match at index 2 must force b2 == '/' and b0 != '/' and b1 != '/'.
        let s = Solver::new(&ctx);
        s.assert(&idx._eq(&BV::from_u64(&ctx, 2, 32)));
        assert_eq!(s.check(), SatResult::Sat);
        let m = s.get_model().unwrap();
        assert_ne!(m.eval(&b0, true).unwrap().as_u64().unwrap(), b'/' as u64);
        assert_ne!(m.eval(&b1, true).unwrap().as_u64().unwrap(), b'/' as u64);
        assert_eq!(m.eval(&b2, true).unwrap().as_u64().unwrap(), b'/' as u64);
    }

    #[test]
    fn handle_callother_pcmpestri_zero_extends_rcx_sets_flags_and_pcmpestrm_writes_high_xmm() {
        use crate::concolic::Logger;
        use parser::parser::Size;
        use z3::{Config, Context};

        let cfg = Config::new();
        let ctx = Box::leak(Box::new(Context::new(&cfg)));
        let logger = Logger::new("/dev/null", false).unwrap();
        let trace_logger = Logger::new("/dev/null", false).unwrap();
        let mut executor =
            super::ConcolicExecutor::new_for_tests(ctx, logger, trace_logger).unwrap();

        // Seed RCX with stale non-zero upper 32 bits (like a Go heap pointer before PCMPESTRI).
        executor
            .set_register_overlay_aware(
                0x8,
                super::ConcolicVar::new_concrete_and_symbolic_int(
                    0xdead_beef_1234_5678,
                    BV::from_u64(ctx, 0xdead_beef_1234_5678, 64),
                    ctx,
                ),
                64,
            )
            .unwrap();
        // EAX = 6 (pattern "consul"), EDX = 16 (haystack "hashicorp/consul").
        executor
            .set_register_overlay_aware(
                0x0,
                super::ConcolicVar::new_concrete_and_symbolic_int(6, BV::from_u64(ctx, 6, 64), ctx),
                64,
            )
            .unwrap();
        executor
            .set_register_overlay_aware(
                0x10,
                super::ConcolicVar::new_concrete_and_symbolic_int(
                    16,
                    BV::from_u64(ctx, 16, 64),
                    ctx,
                ),
                64,
            )
            .unwrap();

        let seed_xmm_unique = |exec: &mut super::ConcolicExecutor<'static>, id: u64, val: u128| {
            let lo = val as u64;
            let hi = (val >> 64) as u64;
            exec.unique_variables.insert(
                format!("Unique(0x{:x})", id),
                super::ConcolicVar::new_concrete_and_symbolic_large_int(
                    vec![lo, hi],
                    vec![BV::from_u64(ctx, lo, 64), BV::from_u64(ctx, hi, 64)],
                    ctx,
                ),
            );
        };
        seed_xmm_unique(&mut executor, 0x6880, str_to_u128("consul"));
        seed_xmm_unique(&mut executor, 0x6881, str_to_u128("hashicorp/consul"));

        // Exact Issue #59 instruction shape: CALLOTHER 0xd8 -> Register(8, Word), imm8=0xc.
        let pcmpestri = super::Inst {
            opcode: super::Opcode::CallOther,
            output: Some(super::Varnode {
                var: super::Var::Register(0x8, Size::Word),
                size: Size::Word,
            }),
            inputs: vec![
                super::Varnode {
                    var: super::Var::Const("0xd8".to_string()),
                    size: Size::Word,
                },
                super::Varnode {
                    var: super::Var::Unique(0x6880),
                    size: Size::DoubleQuad,
                },
                super::Varnode {
                    var: super::Var::Unique(0x6881),
                    size: Size::DoubleQuad,
                },
                super::Varnode {
                    var: super::Var::Const("0xc".to_string()),
                    size: Size::Quad,
                },
            ],
        };
        super::handle_callother(&mut executor, pcmpestri).expect("PCMPESTRI should succeed");

        // Full 64-bit RCX must be 10 (upper 32 bits zeroed!).
        let rcx = executor
            .get_register_overlay_aware(0x8, 64)
            .unwrap()
            .concrete
            .to_u64();
        assert_eq!(rcx, 10, "ECX write must zero-extend to RCX");
        assert_eq!(
            executor
                .get_register_overlay_aware(0x200, 8)
                .unwrap()
                .concrete
                .to_u64(),
            1,
            "CF must be 1"
        );
        assert_eq!(
            executor
                .get_register_overlay_aware(0x206, 8)
                .unwrap()
                .concrete
                .to_u64(),
            0,
            "ZF must be 0"
        );
        assert_eq!(
            executor
                .get_register_overlay_aware(0x207, 8)
                .unwrap()
                .concrete
                .to_u64(),
            1,
            "SF must be 1"
        );
        assert_eq!(
            executor
                .get_register_overlay_aware(0x20b, 8)
                .unwrap()
                .concrete
                .to_u64(),
            0,
            "OF must be 0"
        );

        // PCMPESTRM (0xd9, imm8=0x40: equal-any byte mask) for '/' in "hashicorp/consul"
        // -> byte 9 (in the HIGH 64-bit chunk of XMM0!) must be 0xFF.
        executor
            .set_register_overlay_aware(
                0x0,
                super::ConcolicVar::new_concrete_and_symbolic_int(1, BV::from_u64(ctx, 1, 64), ctx),
                64,
            )
            .unwrap();
        seed_xmm_unique(&mut executor, 0x6882, str_to_u128("/"));
        let pcmpestrm = super::Inst {
            opcode: super::Opcode::CallOther,
            output: Some(super::Varnode {
                var: super::Var::Register(0x1200, Size::DoubleQuad),
                size: Size::DoubleQuad,
            }),
            inputs: vec![
                super::Varnode {
                    var: super::Var::Const("0xd9".to_string()),
                    size: Size::Word,
                },
                super::Varnode {
                    var: super::Var::Unique(0x6882),
                    size: Size::DoubleQuad,
                },
                super::Varnode {
                    var: super::Var::Unique(0x6881),
                    size: Size::DoubleQuad,
                },
                super::Varnode {
                    var: super::Var::Const("0x40".to_string()),
                    size: Size::Quad,
                },
            ],
        };
        super::handle_callother(&mut executor, pcmpestrm).expect("PCMPESTRM should succeed");
        let (xmm0_c, _) = super::read_xmm_operand(
            &mut executor,
            &super::Varnode {
                var: super::Var::Register(0x1200, Size::DoubleQuad),
                size: Size::DoubleQuad,
            },
        )
        .unwrap();
        assert_eq!(
            byte_at(xmm0_c, 9),
            0xFF,
            "XMM0 high-half byte 9 must be 0xFF"
        );
        assert_eq!(byte_at(xmm0_c, 0), 0x00);

        // Unhandled CALLOTHER returns Err instead of calling process::exit(1).
        let bogus = super::Inst {
            opcode: super::Opcode::CallOther,
            output: None,
            inputs: vec![super::Varnode {
                var: super::Var::Const("0x3ff".to_string()),
                size: Size::Word,
            }],
        };
        assert!(super::handle_callother(&mut executor, bogus).is_err());
    }
}
