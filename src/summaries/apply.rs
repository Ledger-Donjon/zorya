// SPDX-FileCopyrightText: 2026 Ledger https://www.ledger.com - INSTITUT MINES TELECOM
//
// SPDX-License-Identifier: Apache-2.0

//! Summary application: implements the register/memory effects of each
//! [`SummaryEffect`] variant.
//!
//! This module contains the logic that the concolic executor invokes when a
//! function call matches a summary table entry. Instead of stepping through
//! thousands of pcode instructions inside a runtime helper, the engine calls
//! [`apply`] to model the observable effects (allocation, return values) and
//! then simulates a function return.

use std::rc::Rc;
use std::sync::Mutex;

use z3::ast::BV;
use z3::Context;

use crate::concolic::ConcolicVar;
use crate::state::cpu_state::CpuState;
use crate::state::memory_x86_64::MemoryX86_64;

use super::SummaryEffect;

/// Outcome of applying a summary effect.
pub enum ApplyOutcome {
    /// Effect applied successfully. The caller should simulate a function return.
    Ok,
    /// A channel was created at `ptr`; the caller should notify the chancheck
    /// plugin with this address and the current thread id.
    ChannelCreated { ptr: u64 },
}

/// Apply the register and memory effects of a summary.
///
/// # Arguments
/// - `effect`: Which effect to apply.
/// - `z3_ctx`: The Z3 context for constructing bitvector constants.
/// - `cpu`: The CPU state (registers).
/// - `memory`: The memory subsystem (for allocation zeroing).
/// - `heap_ptr`: Mutable reference to the synthetic summary heap pointer.
///   Bumped forward on each allocation.
///
/// After this returns [`ApplyOutcome::Ok`] (or `ChannelCreated`), the caller
/// is responsible for simulating the function return (pop RSP, set RIP).
pub fn apply<'ctx>(
    effect: &SummaryEffect,
    z3_ctx: &'ctx Context,
    cpu: &Rc<Mutex<CpuState<'ctx>>>,
    memory: &MemoryX86_64<'ctx>,
    heap_ptr: &mut u64,
) -> ApplyOutcome {
    match effect {
        SummaryEffect::Alloc | SummaryEffect::NewObject => {
            let size = {
                let cpu_lock = cpu.lock().unwrap();
                cpu_lock
                    .get_register_by_offset(0x0, 64)
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(64)
            };
            let alloc_size = if size == 0 { 8 } else { size.min(4096) };
            let ptr = *heap_ptr;
            *heap_ptr += (alloc_size + 15) & !15;
            let zeros = vec![0u8; alloc_size as usize];
            let _ = memory.write_bytes(ptr, &zeros);
            let result_cv = ConcolicVar::new_concrete_and_symbolic_int(
                ptr,
                BV::from_u64(z3_ctx, ptr, 64),
                z3_ctx,
            );
            let _ = cpu
                .lock()
                .unwrap()
                .set_register_value_by_offset(0x0, result_cv, 64);
            ApplyOutcome::Ok
        }

        SummaryEffect::AllocSlice => {
            let len = {
                let cpu_lock = cpu.lock().unwrap();
                cpu_lock
                    .get_register_by_offset(0x18, 64) // BX = input length
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(64)
            };
            let alloc_size = if len == 0 { 1 } else { len.min(4096) };
            let ptr = *heap_ptr;
            *heap_ptr += (alloc_size + 15) & !15;
            let zeros = vec![0u8; alloc_size as usize];
            let _ = memory.write_bytes(ptr, &zeros);
            let ptr_cv = ConcolicVar::new_concrete_and_symbolic_int(
                ptr,
                BV::from_u64(z3_ctx, ptr, 64),
                z3_ctx,
            );
            let len_cv = ConcolicVar::new_concrete_and_symbolic_int(
                alloc_size,
                BV::from_u64(z3_ctx, alloc_size, 64),
                z3_ctx,
            );
            {
                let mut cpu_lock = cpu.lock().unwrap();
                let _ = cpu_lock.set_register_value_by_offset(0x0, ptr_cv, 64); // AX = ptr
                let _ = cpu_lock.set_register_value_by_offset(0x18, len_cv.clone(), 64); // BX = len
                let _ = cpu_lock.set_register_value_by_offset(0x8, len_cv, 64); // CX = cap
            }
            ApplyOutcome::Ok
        }

        SummaryEffect::MakeSlice => {
            // Go ABI for runtime.makeslice(et *_type, len, cap int) unsafe.Pointer:
            //   Input:  RAX=et (*abi.Type, Size_ at offset 0), RBX=len, RCX=cap
            //   Output: RAX=ptr (RBX/RCX/RDI preserved)
            let (et_ptr, len, cap) = {
                let cpu_lock = cpu.lock().unwrap();
                let et_ptr = cpu_lock
                    .get_register_by_offset(0x0, 64) // RAX = et
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                let len = cpu_lock
                    .get_register_by_offset(0x18, 64) // RBX = len
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                let cap = cpu_lock
                    .get_register_by_offset(0x8, 64) // RCX = cap
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                (et_ptr, len, cap)
            };

            let elem_size: u64 = if et_ptr != 0 {
                memory
                    .read_memory(et_ptr, 8)
                    .ok()
                    .and_then(|(bytes, _)| bytes.try_into().ok().map(u64::from_le_bytes))
                    .unwrap_or(1)
            } else {
                1
            };

            const MAX_SLICE_BYTES: u64 = 256 * 1024;
            let elems = cap.max(len).max(1);
            let total_bytes = elems.saturating_mul(elem_size).clamp(16, MAX_SLICE_BYTES);
            let dst_ptr = *heap_ptr;
            *heap_ptr += (total_bytes + 15) & !15;

            let zeros = vec![0u8; total_bytes as usize];
            let _ = memory.write_bytes(dst_ptr, &zeros);

            let ptr_cv = ConcolicVar::new_concrete_and_symbolic_int(
                dst_ptr,
                BV::from_u64(z3_ctx, dst_ptr, 64),
                z3_ctx,
            );
            let _ = cpu
                .lock()
                .unwrap()
                .set_register_value_by_offset(0x0, ptr_cv, 64); // RAX = ptr
            ApplyOutcome::Ok
        }

        SummaryEffect::GrowSlice => {
            // Go 1.20+ ABI for runtime.growslice(oldPtr, newLen, oldCap, num, et):
            //   Input:  RAX=oldPtr, RBX=newLen, RCX=oldCap, RDI=num, RSI=et (*abi.Type)
            //   Output: RAX=newPtr, RBX=newLen, RCX=newCap
            // `et.Size_` is the first 8-byte field of internal/abi.Type.
            let (old_ptr, new_len, old_cap, num, et_ptr) = {
                let cpu_lock = cpu.lock().unwrap();
                let old_ptr = cpu_lock
                    .get_register_by_offset(0x0, 64) // RAX
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                let new_len = cpu_lock
                    .get_register_by_offset(0x18, 64) // RBX
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                let old_cap = cpu_lock
                    .get_register_by_offset(0x8, 64) // RCX
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                let num = cpu_lock
                    .get_register_by_offset(0x38, 64) // RDI
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                let et_ptr = cpu_lock
                    .get_register_by_offset(0x30, 64) // RSI
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                (old_ptr, new_len, old_cap, num, et_ptr)
            };

            let elem_size: u64 = if et_ptr != 0 {
                memory
                    .read_memory(et_ptr, 8)
                    .ok()
                    .and_then(|(bytes, _)| bytes.try_into().ok().map(u64::from_le_bytes))
                    .unwrap_or(1)
            } else {
                1
            };

            const MAX_GROW_BYTES: u64 = 256 * 1024;
            let old_len = new_len.saturating_sub(num);
            let new_cap = if let Some(max_elems) = MAX_GROW_BYTES.checked_div(elem_size) {
                new_len
                    .max(old_cap.saturating_mul(2))
                    .max(1)
                    .min(max_elems.max(1))
            } else {
                new_len
            };

            let total_bytes = new_cap.saturating_mul(elem_size).clamp(16, MAX_GROW_BYTES);
            let dst_ptr = *heap_ptr;
            *heap_ptr += (total_bytes + 15) & !15;

            let zeros = vec![0u8; total_bytes as usize];
            let _ = memory.write_bytes(dst_ptr, &zeros);

            // Preserve existing elements (both concrete and symbolic) from oldPtr.
            if old_ptr != 0 && old_len > 0 && elem_size > 0 {
                let copy_bytes = old_len.saturating_mul(elem_size).min(total_bytes) as usize;
                if let Ok((concrete, symbolic)) = memory.read_memory(old_ptr, copy_bytes) {
                    let _ = memory.write_memory(dst_ptr, &concrete, &symbolic);
                }
            }

            let ptr_cv = ConcolicVar::new_concrete_and_symbolic_int(
                dst_ptr,
                BV::from_u64(z3_ctx, dst_ptr, 64),
                z3_ctx,
            );
            let effective_len = if elem_size == 0 {
                new_len
            } else {
                new_len.min(new_cap)
            };
            let len_cv = ConcolicVar::new_concrete_and_symbolic_int(
                effective_len,
                BV::from_u64(z3_ctx, effective_len, 64),
                z3_ctx,
            );
            let cap_cv = ConcolicVar::new_concrete_and_symbolic_int(
                new_cap,
                BV::from_u64(z3_ctx, new_cap, 64),
                z3_ctx,
            );
            {
                let mut cpu_lock = cpu.lock().unwrap();
                let _ = cpu_lock.set_register_value_by_offset(0x0, ptr_cv, 64); // RAX = ptr
                let _ = cpu_lock.set_register_value_by_offset(0x18, len_cv, 64); // RBX = len
                let _ = cpu_lock.set_register_value_by_offset(0x8, cap_cv, 64); // RCX = cap
            }
            ApplyOutcome::Ok
        }

        SummaryEffect::IndexByteBody => {
            // Go `indexbytebody` asm ABI (entered from IndexByte*.abi0):
            //   Input:  RSI(0x30)=ptr, RBX(0x18)=len, AL(0x0)=needle, R8(0x80)=&ret
            //   Output: *R8 = first index (0..len-1) or -1 (0xffff_ffff_ffff_ffff)
            let (ptr, len, needle, out_ptr) = {
                let cpu_lock = cpu.lock().unwrap();
                let ptr = cpu_lock
                    .get_register_by_offset(0x30, 64) // RSI
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                let len = cpu_lock
                    .get_register_by_offset(0x18, 64) // RBX
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                let needle = (cpu_lock
                    .get_register_by_offset(0x0, 64) // RAX (AL)
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0)
                    & 0xff) as u8;
                let out_ptr = cpu_lock
                    .get_register_by_offset(0x80, 64) // R8
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                (ptr, len, needle, out_ptr)
            };

            let mut found: u64 = u64::MAX; // -1 (not found)
            if ptr != 0 && len > 0 {
                let scan_len = len.min(65536) as usize;
                if let Ok((bytes, _)) = memory.read_memory(ptr, scan_len) {
                    if let Some(pos) = bytes.iter().position(|&b| b == needle) {
                        found = pos as u64;
                    }
                }
            }

            if out_ptr != 0 {
                let _ = memory.write_bytes(out_ptr, &found.to_le_bytes());
            }
            let ret_cv = ConcolicVar::new_concrete_and_symbolic_int(
                found,
                BV::from_u64(z3_ctx, found, 64),
                z3_ctx,
            );
            let _ = cpu
                .lock()
                .unwrap()
                .set_register_value_by_offset(0x0, ret_cv, 64);
            ApplyOutcome::Ok
        }

        SummaryEffect::StringToSliceByte => {
            // Go ABI for stringtoslicebyte:
            //   Input:  RAX=buf (tmpBuf, ignored), BX=string.ptr, CX=string.len
            //   Output: AX=data_ptr, BX=len, CX=cap
            // We allocate a new buffer, copy the source string bytes (preserving
            // symbolic values), and return the slice header.
            let (src_ptr, src_len) = {
                let cpu_lock = cpu.lock().unwrap();
                let sp = cpu_lock
                    .get_register_by_offset(0x18, 64) // BX = string ptr
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                let sl = cpu_lock
                    .get_register_by_offset(0x8, 64) // CX = string len
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(0);
                (sp, sl)
            };
            let alloc_size = if src_len == 0 { 1 } else { src_len.min(4096) };
            let dst_ptr = *heap_ptr;
            *heap_ptr += (alloc_size + 15) & !15;

            // Copy bytes from source string to new buffer, preserving symbolic values
            if src_ptr != 0 && src_len > 0 {
                let copy_len = src_len.min(4096) as usize;
                if let Ok((concrete, symbolic)) = memory.read_memory(src_ptr, copy_len) {
                    let _ = memory.write_memory(dst_ptr, &concrete, &symbolic);
                }
            } else {
                let zeros = vec![0u8; alloc_size as usize];
                let _ = memory.write_bytes(dst_ptr, &zeros);
            }

            let ptr_cv = ConcolicVar::new_concrete_and_symbolic_int(
                dst_ptr,
                BV::from_u64(z3_ctx, dst_ptr, 64),
                z3_ctx,
            );
            let len_cv = ConcolicVar::new_concrete_and_symbolic_int(
                alloc_size,
                BV::from_u64(z3_ctx, alloc_size, 64),
                z3_ctx,
            );
            {
                let mut cpu_lock = cpu.lock().unwrap();
                let _ = cpu_lock.set_register_value_by_offset(0x0, ptr_cv, 64); // AX = ptr
                let _ = cpu_lock.set_register_value_by_offset(0x18, len_cv.clone(), 64); // BX = len
                let _ = cpu_lock.set_register_value_by_offset(0x8, len_cv, 64); // CX = cap
            }
            ApplyOutcome::Ok
        }

        SummaryEffect::MakeChan => {
            // `hchan` is 112 bytes on amd64 in Go 1.25+ (`bubble` at +96,
            // `lock` at +104). Zeroing less leaves `bubble` aliasing the next
            // summary allocation, so `chanrecv`/`chansend` see a non-nil bubble
            // and call `fatal("... synctest channel from outside bubble")`.
            let hchan_size: u64 = 128;
            let ptr = *heap_ptr;
            *heap_ptr += (hchan_size + 15) & !15;
            let zeros = vec![0u8; hchan_size as usize];
            let _ = memory.write_bytes(ptr, &zeros);
            let ptr_cv = ConcolicVar::new_concrete_and_symbolic_int(
                ptr,
                BV::from_u64(z3_ctx, ptr, 64),
                z3_ctx,
            );
            let _ = cpu
                .lock()
                .unwrap()
                .set_register_value_by_offset(0x0, ptr_cv, 64);
            ApplyOutcome::ChannelCreated { ptr }
        }

        SummaryEffect::RoundUpSize => {
            let size = {
                let cpu_lock = cpu.lock().unwrap();
                cpu_lock
                    .get_register_by_offset(0x0, 64)
                    .map(|v| v.concrete.to_u64())
                    .unwrap_or(8)
            };
            let rounded = (size + 7) & !7;
            let result_cv = ConcolicVar::new_concrete_and_symbolic_int(
                rounded,
                BV::from_u64(z3_ctx, rounded, 64),
                z3_ctx,
            );
            let _ = cpu
                .lock()
                .unwrap()
                .set_register_value_by_offset(0x0, result_cv, 64);
            ApplyOutcome::Ok
        }

        SummaryEffect::ChanRecv => {
            let one = || {
                ConcolicVar::new_concrete_and_symbolic_int(1, BV::from_u64(z3_ctx, 1, 64), z3_ctx)
            };
            let mut cpu_lock = cpu.lock().unwrap();
            let _ = cpu_lock.set_register_value_by_offset(0x0, one(), 64); // AL = selected / received
            let _ = cpu_lock.set_register_value_by_offset(0x18, one(), 64); // BL = received
            ApplyOutcome::Ok
        }

        SummaryEffect::Nop => ApplyOutcome::Ok,

        SummaryEffect::ReturnZero => {
            let zero_cv =
                ConcolicVar::new_concrete_and_symbolic_int(0, BV::from_u64(z3_ctx, 0, 64), z3_ctx);
            let _ = cpu
                .lock()
                .unwrap()
                .set_register_value_by_offset(0x0, zero_cv, 64);
            ApplyOutcome::Ok
        }

        // Goroutine spawning is handled by the executor (it needs thread
        // manager / event bus access this function does not have), so the
        // main loop intercepts `SpawnGoroutine` before ever calling `apply`.
        // This arm exists only for exhaustiveness and for the overlay
        // (negated-path) explorer, where a goroutine is intentionally NOT
        // scheduled: there, treating it as a no-op caller-return is correct.
        SummaryEffect::SpawnGoroutine => ApplyOutcome::Ok,
    }
}

/// Clear the Go error return registers appropriate for the given effect.
///
/// Go's register-based ABI uses different registers for the error return
/// depending on the function signature:
/// - `(ptr, error)`: AX=ptr, BX=error_type, CX=error_data
/// - `([]byte, error)`: AX=ptr, BX=len, CX=cap, DI=error_type
///
/// This function zeroes the appropriate error registers so callers don't
/// spuriously take the error path after a summary.
pub fn clear_error_registers<'ctx>(
    effect: &SummaryEffect,
    z3_ctx: &'ctx Context,
    cpu: &Rc<Mutex<CpuState<'ctx>>>,
) {
    match effect {
        SummaryEffect::AllocSlice | SummaryEffect::StringToSliceByte => {
            let zero_di =
                ConcolicVar::new_concrete_and_symbolic_int(0, BV::from_u64(z3_ctx, 0, 64), z3_ctx);
            let _ = cpu
                .lock()
                .unwrap()
                .set_register_value_by_offset(0x38, zero_di, 64); // DI = nil error
        }
        SummaryEffect::Alloc | SummaryEffect::ReturnZero => {
            let zero =
                ConcolicVar::new_concrete_and_symbolic_int(0, BV::from_u64(z3_ctx, 0, 64), z3_ctx);
            let zero2 =
                ConcolicVar::new_concrete_and_symbolic_int(0, BV::from_u64(z3_ctx, 0, 64), z3_ctx);
            let mut cpu_lock = cpu.lock().unwrap();
            let _ = cpu_lock.set_register_value_by_offset(0x18, zero, 64); // BX = nil type
            let _ = cpu_lock.set_register_value_by_offset(0x8, zero2, 64); // CX = nil data
        }
        _ => {
            // Nop, MakeChan, RoundUpSize, NewObject, GrowSlice: don't touch error registers
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::virtual_file_system::VirtualFileSystem;
    use std::sync::RwLock;
    use z3::Config;

    #[test]
    fn growslice_preserves_pointer_elements_and_uses_elem_size() {
        let cfg = Config::new();
        let ctx = Context::new(&cfg);
        let cpu = Rc::new(Mutex::new(CpuState::new(&ctx)));
        let vfs = Rc::new(RwLock::new(VirtualFileSystem::new()));
        let memory = MemoryX86_64::new(&ctx, vfs).unwrap();

        let base: u64 = 0x7000_0000_0000;
        memory
            .mmap(base, 64 * 1024, 0x3, 0x30, -1, 0)
            .expect("mmap synthetic heap");

        // Write fake abi.Type with Size_ = 8 (pointer slice []*T) at `et_ptr`.
        let et_ptr = base;
        memory.write_bytes(et_ptr, &8u64.to_le_bytes()).unwrap();

        // Write an existing slice of 2 pointers at `old_ptr`.
        let old_ptr = base + 0x100;
        let elem0: u64 = 0xdead_beef_cafe_babe;
        let elem1: u64 = 0x1122_3344_5566_7788;
        let mut old_bytes = Vec::new();
        old_bytes.extend_from_slice(&elem0.to_le_bytes());
        old_bytes.extend_from_slice(&elem1.to_le_bytes());
        memory.write_bytes(old_ptr, &old_bytes).unwrap();

        // Set Go 1.20+ growslice(oldPtr, newLen=3, oldCap=2, num=1, et) registers.
        {
            let mut c = cpu.lock().unwrap();
            let mk = |v: u64| {
                ConcolicVar::new_concrete_and_symbolic_int(v, BV::from_u64(&ctx, v, 64), &ctx)
            };
            c.set_register_value_by_offset(0x0, mk(old_ptr), 64)
                .unwrap(); // RAX = oldPtr
            c.set_register_value_by_offset(0x18, mk(3), 64).unwrap(); // RBX = newLen
            c.set_register_value_by_offset(0x8, mk(2), 64).unwrap(); // RCX = oldCap
            c.set_register_value_by_offset(0x38, mk(1), 64).unwrap(); // RDI = num
            c.set_register_value_by_offset(0x30, mk(et_ptr), 64)
                .unwrap(); // RSI = et
        }

        let mut heap_ptr = base + 0x1000;
        let outcome = apply(
            &SummaryEffect::GrowSlice,
            &ctx,
            &cpu,
            &memory,
            &mut heap_ptr,
        );
        assert!(matches!(outcome, ApplyOutcome::Ok));

        let (new_ptr, new_len, new_cap) = {
            let c = cpu.lock().unwrap();
            (
                c.get_register_by_offset(0x0, 64).unwrap().concrete.to_u64(),
                c.get_register_by_offset(0x18, 64)
                    .unwrap()
                    .concrete
                    .to_u64(),
                c.get_register_by_offset(0x8, 64).unwrap().concrete.to_u64(),
            )
        };
        assert_eq!(new_ptr, base + 0x1000);
        assert_eq!(new_len, 3);
        assert_eq!(new_cap, 4); // max(newLen=3, oldCap*2=4)

        // Existing 2 elements must be preserved, 3rd slot zeroed.
        let (copied, _) = memory.read_memory(new_ptr, 24).unwrap();
        assert_eq!(u64::from_le_bytes(copied[0..8].try_into().unwrap()), elem0);
        assert_eq!(u64::from_le_bytes(copied[8..16].try_into().unwrap()), elem1);
        assert_eq!(u64::from_le_bytes(copied[16..24].try_into().unwrap()), 0);
    }

    #[test]
    fn indexbytebody_returns_index_or_minus_one() {
        let cfg = Config::new();
        let ctx = Context::new(&cfg);
        let cpu = Rc::new(Mutex::new(CpuState::new(&ctx)));
        let vfs = Rc::new(RwLock::new(VirtualFileSystem::new()));
        let memory = MemoryX86_64::new(&ctx, vfs).unwrap();

        let base: u64 = 0x7000_0000_0000;
        memory.mmap(base, 4096, 0x3, 0x30, -1, 0).unwrap();

        let path = b"/tmp/tf-zorya-fixture/.terraform.tfstate.lock.info";
        memory.write_bytes(base, path).unwrap();
        let out_ptr = base + 0x200;

        let mk =
            |v: u64| ConcolicVar::new_concrete_and_symbolic_int(v, BV::from_u64(&ctx, v, 64), &ctx);
        let mut heap_ptr = base + 0x400;

        // 1) Search for NUL byte (0x00) -> not found (-1).
        {
            let mut c = cpu.lock().unwrap();
            c.set_register_value_by_offset(0x30, mk(base), 64).unwrap();
            c.set_register_value_by_offset(0x18, mk(path.len() as u64), 64)
                .unwrap();
            c.set_register_value_by_offset(0x0, mk(0), 64).unwrap();
            c.set_register_value_by_offset(0x80, mk(out_ptr), 64)
                .unwrap();
        }
        apply(
            &SummaryEffect::IndexByteBody,
            &ctx,
            &cpu,
            &memory,
            &mut heap_ptr,
        );
        let (out_bytes, _) = memory.read_memory(out_ptr, 8).unwrap();
        assert_eq!(i64::from_le_bytes(out_bytes.try_into().unwrap()), -1);

        // 2) Search for '.' -> index 22.
        {
            let mut c = cpu.lock().unwrap();
            c.set_register_value_by_offset(0x0, mk(b'.' as u64), 64)
                .unwrap();
        }
        apply(
            &SummaryEffect::IndexByteBody,
            &ctx,
            &cpu,
            &memory,
            &mut heap_ptr,
        );
        let (out_bytes, _) = memory.read_memory(out_ptr, 8).unwrap();
        assert_eq!(i64::from_le_bytes(out_bytes.try_into().unwrap()), 22);
    }

    #[test]
    fn makeslice_allocates_cap_times_elem_size_and_preserves_regs() {
        let cfg = Config::new();
        let ctx = Context::new(&cfg);
        let cpu = Rc::new(Mutex::new(CpuState::new(&ctx)));
        let vfs = Rc::new(RwLock::new(VirtualFileSystem::new()));
        let memory = MemoryX86_64::new(&ctx, vfs).unwrap();

        let base: u64 = 0x7000_0000_0000;
        memory.mmap(base, 64 * 1024, 0x3, 0x30, -1, 0).unwrap();

        // Fake abi.Type for `string` (Size_ = 16).
        let et_ptr = base;
        memory.write_bytes(et_ptr, &16u64.to_le_bytes()).unwrap();

        let mk =
            |v: u64| ConcolicVar::new_concrete_and_symbolic_int(v, BV::from_u64(&ctx, v, 64), &ctx);
        {
            let mut c = cpu.lock().unwrap();
            c.set_register_value_by_offset(0x0, mk(et_ptr), 64).unwrap(); // RAX = et
            c.set_register_value_by_offset(0x18, mk(3), 64).unwrap(); // RBX = len
            c.set_register_value_by_offset(0x8, mk(5), 64).unwrap(); // RCX = cap
        }

        let mut heap_ptr = base + 0x1000;
        apply(
            &SummaryEffect::MakeSlice,
            &ctx,
            &cpu,
            &memory,
            &mut heap_ptr,
        );

        // Allocated 5 * 16 = 80 bytes -> heap_ptr advanced by 80 (16-byte aligned).
        assert_eq!(heap_ptr, base + 0x1000 + 80);
        let c = cpu.lock().unwrap();
        assert_eq!(
            c.get_register_by_offset(0x0, 64).unwrap().concrete.to_u64(),
            base + 0x1000
        );
        assert_eq!(
            c.get_register_by_offset(0x18, 64)
                .unwrap()
                .concrete
                .to_u64(),
            3
        );
        assert_eq!(
            c.get_register_by_offset(0x8, 64).unwrap().concrete.to_u64(),
            5
        );
    }
}
