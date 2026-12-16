// SPDX-FileCopyrightText: 2025 Ledger https://www.ledger.com - INSTITUT MINES TELECOM
//
// SPDX-License-Identifier: Apache-2.0

/// Overlay mechanism for concolic exploration of untaken paths
/// This provides copy-on-write semantics for CPU state and memory
/// to enable lightweight exploration without full state cloning
use super::cpu_state::{CpuConcolicValue, SharedCpuState};
use super::memory_x86_64::{MemoryError, MemoryReadResult, MemoryRegion, MemoryX86_64};
use crate::concolic::ConcolicVar;
use std::collections::BTreeMap;
use std::rc::Rc;
use z3::ast::BV;
use z3::Context;

/// Overlay for a single memory region
/// Uses copy-on-write: concrete data is cloned on first write,
/// symbolic data starts empty and falls back to base if not present.
///
/// Stores immutable region metadata directly and takes a borrowed
/// `&MemoryRegion` on each base-fallback access so it never retains a raw
/// pointer into `MemoryX86_64::regions`.
#[derive(Debug)]
pub struct MemoryRegionOverlay<'ctx> {
    /// Start address of the base region
    start_address: u64,
    /// End address of the base region
    end_address: u64,
    /// Size in bytes of the base region
    region_size: usize,
    /// Protection flags of the base region
    prot: i32,
    /// Concrete data overlay (None until first write)
    concrete_overlay: Option<Vec<u8>>,
    /// Symbolic data overlay (only modified entries)
    symbolic_overlay: BTreeMap<usize, Rc<BV<'ctx>>>,
}

impl<'ctx> MemoryRegionOverlay<'ctx> {
    /// Create a new overlay for a memory region
    pub fn new(base_region: &MemoryRegion<'ctx>) -> Self {
        Self {
            start_address: base_region.start_address,
            end_address: base_region.end_address,
            region_size: base_region.concrete_data.len(),
            prot: base_region.prot,
            concrete_overlay: None,
            symbolic_overlay: BTreeMap::new(),
        }
    }

    /// Get the size of this memory region
    pub fn size(&self) -> usize {
        self.region_size
    }

    /// Read concrete byte at offset
    pub fn read_concrete_byte(
        &self,
        offset: usize,
        base_region: &MemoryRegion<'ctx>,
    ) -> Option<u8> {
        if let Some(ref overlay_data) = self.concrete_overlay {
            overlay_data.get(offset).copied()
        } else {
            base_region.concrete_data.get(offset).copied()
        }
    }

    /// Read concrete bytes at offset
    pub fn read_concrete_bytes(
        &self,
        offset: usize,
        size: usize,
        base_region: &MemoryRegion<'ctx>,
    ) -> Option<Vec<u8>> {
        let mut result = Vec::with_capacity(size);
        for i in 0..size {
            result.push(self.read_concrete_byte(offset + i, base_region)?);
        }
        Some(result)
    }

    /// Read symbolic value at offset (checks overlay first, then base)
    pub fn read_symbolic(
        &self,
        offset: usize,
        base_region: &MemoryRegion<'ctx>,
    ) -> Option<Rc<BV<'ctx>>> {
        if let Some(bv) = self.symbolic_overlay.get(&offset) {
            Some(Rc::clone(bv))
        } else {
            base_region.symbolic_data.get(&offset).map(Rc::clone)
        }
    }

    /// Write concrete byte at offset (clones concrete data on first write)
    pub fn write_concrete_byte(
        &mut self,
        offset: usize,
        value: u8,
        base_region: &MemoryRegion<'ctx>,
    ) -> Result<(), String> {
        // Ensure concrete overlay exists
        if self.concrete_overlay.is_none() {
            // First write: clone the base concrete data
            self.concrete_overlay = Some(base_region.concrete_data.clone());
        }

        // Write to the overlay
        if let Some(ref mut overlay_data) = self.concrete_overlay {
            if offset < overlay_data.len() {
                overlay_data[offset] = value;
                Ok(())
            } else {
                Err(format!(
                    "Offset {} out of bounds for concrete overlay (size {})",
                    offset,
                    overlay_data.len()
                ))
            }
        } else {
            unreachable!("Concrete overlay should exist after initialization");
        }
    }

    /// Write concrete bytes at offset
    pub fn write_concrete_bytes(
        &mut self,
        offset: usize,
        data: &[u8],
        base_region: &MemoryRegion<'ctx>,
    ) -> Result<(), String> {
        for (i, &byte) in data.iter().enumerate() {
            self.write_concrete_byte(offset + i, byte, base_region)?;
        }
        Ok(())
    }

    /// Write symbolic value at offset (only modifies overlay)
    pub fn write_symbolic(&mut self, offset: usize, value: Rc<BV<'ctx>>) {
        self.symbolic_overlay.insert(offset, value);
    }

    /// Check if a given address range is within this region
    pub fn contains(&self, address: u64, size: usize) -> bool {
        address >= self.start_address
            && address
                .checked_add(size as u64)
                .is_some_and(|end| end <= self.end_address)
    }

    /// Get start address of the region
    pub fn start_address(&self) -> u64 {
        self.start_address
    }

    /// Get end address of the region
    pub fn end_address(&self) -> u64 {
        self.end_address
    }

    /// Get protection flags
    pub fn prot(&self) -> i32 {
        self.prot
    }
}

/// Overlay for CPU registers
/// Uses copy-on-write: only modified registers are stored.
/// Holds shared ownership (`SharedCpuState`) of the base CPU state and locks it
/// on demand for fallback reads, avoiding raw pointers or unlocked aliasing.
#[derive(Debug)]
pub struct CpuStateOverlay<'ctx> {
    /// Base CPU state (shared, mutex-protected)
    base_state: SharedCpuState<'ctx>,
    /// Overlay for modified registers (offset -> value)
    pub(crate) register_overlay: BTreeMap<u64, CpuConcolicValue<'ctx>>,
    /// Context for Z3
    ctx: &'ctx Context,
}

impl<'ctx> CpuStateOverlay<'ctx> {
    /// Create a new overlay for CPU state
    pub fn new(base_state: SharedCpuState<'ctx>, ctx: &'ctx Context) -> Self {
        Self {
            base_state,
            register_overlay: BTreeMap::new(),
            ctx,
        }
    }

    /// Get register value by offset (checks overlay first, then base)
    pub fn get_register_by_offset(
        &self,
        offset: u64,
        access_size: u32,
    ) -> Option<CpuConcolicValue<'ctx>> {
        // First check if there's an overlay for this register
        if let Some(overlayed_value) = self.register_overlay.get(&offset) {
            // If the access size matches, return directly
            if overlayed_value.get_size() == access_size {
                return Some(overlayed_value.clone());
            }
            // Otherwise, we might need to extract a portion
            // For simplicity, if sizes don't match exactly, fall through to base logic
        }

        // Check base state under lock
        self.base_state
            .lock()
            .ok()
            .and_then(|cpu| cpu.get_register_by_offset(offset, access_size))
    }

    /// Set register value by offset (writes to overlay only)
    pub fn set_register_value_by_offset(
        &mut self,
        offset: u64,
        new_value: ConcolicVar<'ctx>,
        _new_size: u32,
    ) -> Result<(), String> {
        // Create a CpuConcolicValue from the ConcolicVar
        let cpu_value = CpuConcolicValue {
            concrete: new_value.concrete.clone(),
            symbolic: new_value.symbolic.clone(),
            ctx: self.ctx,
        };

        self.register_overlay.insert(offset, cpu_value);
        Ok(())
    }

    /// Get all register offsets and names from the register map
    pub fn get_register_map(&self) -> BTreeMap<u64, (String, u32)> {
        self.base_state
            .lock()
            .map(|cpu| cpu.register_map.clone())
            .unwrap_or_default()
    }

    /// Resolve register offset from name
    pub fn resolve_offset_from_register_name(&self, reg_name: &str) -> Option<u64> {
        self.base_state
            .lock()
            .ok()
            .and_then(|cpu| cpu.resolve_offset_from_register_name(reg_name))
    }

    /// Get a reference to all registers (for iteration, returns overlay entries)
    pub fn iter_registers(&self) -> impl Iterator<Item = (u64, CpuConcolicValue<'ctx>)> + '_ {
        self.register_overlay
            .iter()
            .map(|(&offset, value)| (offset, value.clone()))
    }
}

/// Complete overlay state for exploring untaken paths
#[derive(Debug)]
pub struct OverlayState<'ctx> {
    /// CPU state overlay
    pub cpu_overlay: CpuStateOverlay<'ctx>,
    /// Memory region overlays (start_address -> overlay) for base regions
    pub memory_overlays: BTreeMap<u64, MemoryRegionOverlay<'ctx>>,
    /// Overlay-local memory regions (e.g., from `mmap` or `accept4` during
    /// overlay exploration). Kept separate so base `MemoryX86_64::regions` is
    /// never mutated while an overlay is active.
    pub overlay_regions: BTreeMap<u64, MemoryRegion<'ctx>>,
    /// Standalone memory writes (address -> byte) for syscall handlers
    /// These are not tied to memory regions and are discarded when overlay ends
    pub standalone_memory_writes: BTreeMap<u64, u8>,
    /// Depth of exploration in this overlay
    pub exploration_depth: usize,
    /// Starting address of this overlay exploration
    pub start_address: u64,
}

impl<'ctx> OverlayState<'ctx> {
    /// Create a new overlay state for exploring from a given address
    /// The CPU overlay is initialized with RIP set to the start address
    pub fn new(
        base_cpu_state: SharedCpuState<'ctx>,
        rip_offset: u64,
        start_address: u64,
        ctx: &'ctx Context,
    ) -> Result<Self, String> {
        let mut cpu_overlay = CpuStateOverlay::new(base_cpu_state, ctx);

        // Set RIP to the start address in the overlay
        let rip_value = ConcolicVar::new_concrete_and_symbolic_int(
            start_address,
            BV::from_u64(ctx, start_address, 64),
            ctx,
        );
        cpu_overlay.set_register_value_by_offset(rip_offset, rip_value, 64)?;

        Ok(Self {
            cpu_overlay,
            memory_overlays: BTreeMap::new(),
            overlay_regions: BTreeMap::new(),
            standalone_memory_writes: BTreeMap::new(),
            exploration_depth: 0,
            start_address,
        })
    }

    /// Get or create a memory overlay for a given region
    pub fn get_or_create_memory_overlay(
        &mut self,
        region: &MemoryRegion<'ctx>,
    ) -> &mut MemoryRegionOverlay<'ctx> {
        let start_addr = region.start_address;
        self.memory_overlays
            .entry(start_addr)
            .or_insert_with(|| MemoryRegionOverlay::new(region))
    }

    /// Allocate a new overlay-local memory mapping (emulated `mmap` during
    /// overlay exploration) without mutating `base_memory.regions`.
    #[allow(clippy::too_many_arguments)]
    pub fn mmap_in_overlay(
        &mut self,
        base_memory: &MemoryX86_64<'ctx>,
        addr: u64,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: usize,
    ) -> Result<u64, MemoryError> {
        const MAP_ANONYMOUS: i32 = 0x20;
        const MAP_FIXED: i32 = 0x10;
        const MAX_USER_ADDRESS: u64 = 0x0000_7FFF_FFFF_FFFF;

        let base_regions = base_memory.regions.read().unwrap();

        let start_address = if addr != 0 && (flags & MAP_FIXED) != 0 {
            addr
        } else {
            let mut proposed_address: u64 = 0x1000_0000;
            loop {
                if proposed_address > MAX_USER_ADDRESS {
                    return Err(MemoryError::AddressOverflow);
                }
                let end_address = proposed_address
                    .checked_add(length as u64)
                    .ok_or(MemoryError::AddressOverflow)?;
                if end_address > MAX_USER_ADDRESS {
                    return Err(MemoryError::AddressOverflow);
                }

                let overlaps_base = base_regions.iter().any(|region| {
                    if region.end_address > MAX_USER_ADDRESS {
                        return false;
                    }
                    (proposed_address >= region.start_address
                        && proposed_address < region.end_address)
                        || (end_address > region.start_address && end_address <= region.end_address)
                });
                let overlaps_overlay = self.overlay_regions.values().any(|region| {
                    if region.end_address > MAX_USER_ADDRESS {
                        return false;
                    }
                    (proposed_address >= region.start_address
                        && proposed_address < region.end_address)
                        || (end_address > region.start_address && end_address <= region.end_address)
                });

                if !overlaps_base && !overlaps_overlay {
                    break;
                }
                proposed_address = proposed_address
                    .checked_add(0x10000)
                    .ok_or(MemoryError::AddressOverflow)?;
            }
            proposed_address
        };

        drop(base_regions);

        let end_address = start_address
            .checked_add(length as u64)
            .ok_or(MemoryError::AddressOverflow)?;
        if end_address > MAX_USER_ADDRESS {
            return Err(MemoryError::AddressOverflow);
        }

        let mut concrete_data = vec![0u8; length];
        if (flags & MAP_ANONYMOUS) == 0 {
            base_memory.read_vfs_into(fd, offset, &mut concrete_data)?;
        }

        let region = MemoryRegion {
            start_address,
            end_address,
            concrete_data,
            symbolic_data: BTreeMap::new(),
            prot,
        };
        self.overlay_regions.insert(start_address, region);
        Ok(start_address)
    }

    /// Ensure an overlay-local region covers `[start_addr, start_addr + size)`
    /// without mutating base memory.
    pub fn ensure_overlay_region(&mut self, start_addr: u64, size: usize, prot_flags: i32) {
        let already_covered = self
            .overlay_regions
            .values()
            .any(|r| r.contains(start_addr, size));
        if !already_covered {
            let new_region = MemoryRegion::new(start_addr, size, prot_flags);
            self.overlay_regions.insert(start_addr, new_region);
        }
    }

    /// Read from an overlay-local region if one covers `[address, address + size)`.
    pub fn read_overlay_region(&self, address: u64, size: usize) -> Option<MemoryReadResult<'ctx>> {
        let region = self
            .overlay_regions
            .values()
            .find(|r| r.contains(address, size))?;
        let offset = (address - region.start_address) as usize;
        let concrete_data = region.concrete_data.get(offset..offset + size)?.to_vec();
        let symbolic_per_byte: Vec<Option<Rc<BV<'ctx>>>> = (0..size)
            .map(|i| region.symbolic_data.get(&(offset + i)).map(Rc::clone))
            .collect();
        Some((concrete_data, symbolic_per_byte))
    }

    /// Write to an overlay-local region if one covers `[address, address + concrete_data.len())`.
    pub fn write_overlay_region(
        &mut self,
        address: u64,
        concrete_data: &[u8],
        symbolic_data: Option<Rc<BV<'ctx>>>,
    ) -> Option<Result<(), String>> {
        let region = self
            .overlay_regions
            .values_mut()
            .find(|r| r.contains(address, concrete_data.len()))?;
        let offset = (address - region.start_address) as usize;
        if offset + concrete_data.len() > region.concrete_data.len() {
            return Some(Err(format!(
                "Offset {} out of bounds for overlay region (size {})",
                offset,
                region.concrete_data.len()
            )));
        }
        region.concrete_data[offset..offset + concrete_data.len()].copy_from_slice(concrete_data);
        if let Some(sym_data) = symbolic_data {
            let bv_size = sym_data.get_size();
            for i in 0..concrete_data.len() {
                let low = (i * 8) as u32;
                let high = low + 7;
                let byte_bv = if high < bv_size {
                    sym_data.extract(high, low)
                } else if low < bv_size {
                    sym_data.extract(bv_size - 1, low)
                } else {
                    continue;
                };
                region.symbolic_data.insert(offset + i, Rc::new(byte_bv));
            }
        }
        Some(Ok(()))
    }

    /// Read from memory (checks overlay first, then base)
    /// Returns per-byte symbolic data: one `Option<Rc<BV>>` per byte, each BV being 8 bits.
    /// This mirrors how `MemoryX86_64::read_memory` returns symbolic data and avoids the
    /// byte-fill bug where only the symbolic at the base offset (byte 0) was returned and
    /// then replicated across every byte position, producing patterns like #x0808080808080808.
    pub fn read_memory(
        &mut self,
        address: u64,
        size: usize,
        base_region: &MemoryRegion<'ctx>,
    ) -> Option<MemoryReadResult<'ctx>> {
        if !base_region.contains(address, size) {
            return None;
        }

        let overlay = self.get_or_create_memory_overlay(base_region);
        let offset = (address - overlay.start_address()) as usize;

        let concrete_data = overlay.read_concrete_bytes(offset, size, base_region)?;

        // Read symbolic data per-byte, just like MemoryX86_64::read_memory does.
        let symbolic_per_byte: Vec<Option<Rc<BV<'ctx>>>> = (0..size)
            .map(|i| overlay.read_symbolic(offset + i, base_region))
            .collect();

        Some((concrete_data, symbolic_per_byte))
    }

    /// Write to memory (writes to overlay only)
    /// Symbolic data is stored **per-byte** (8-bit BVs at offset+i), mirroring the storage
    /// convention of `MemoryX86_64::write_value`.
    pub fn write_memory(
        &mut self,
        address: u64,
        concrete_data: &[u8],
        symbolic_data: Option<Rc<BV<'ctx>>>,
        base_region: &MemoryRegion<'ctx>,
    ) -> Result<(), String> {
        if !base_region.contains(address, concrete_data.len()) {
            return Err(format!(
                "Address 0x{:x} with size {} is not contained in region 0x{:x}-0x{:x}",
                address,
                concrete_data.len(),
                base_region.start_address,
                base_region.end_address
            ));
        }

        let overlay = self.get_or_create_memory_overlay(base_region);
        let offset = (address - overlay.start_address()) as usize;

        // Write concrete data
        overlay.write_concrete_bytes(offset, concrete_data, base_region)?;

        // Write symbolic data per-byte by extracting 8-bit slices from the word BV.
        if let Some(sym_data) = symbolic_data {
            let byte_count = concrete_data.len();
            let bv_size = sym_data.get_size();
            for i in 0..byte_count {
                let low = (i * 8) as u32;
                let high = low + 7;
                // Clamp high to the actual BV width in case of narrow symbolics
                let byte_bv = if high < bv_size {
                    sym_data.extract(high, low)
                } else if low < bv_size {
                    sym_data.extract(bv_size - 1, low)
                } else {
                    // Byte is beyond the symbolic width; no symbolic to record
                    continue;
                };
                overlay.write_symbolic(offset + i, Rc::new(byte_bv));
            }
        }

        Ok(())
    }

    /// Write raw bytes to overlay memory storage (for syscall handlers)
    /// This uses a simple standalone storage indexed by address, not tied to memory regions
    /// These writes will be visible to overlay reads but are discarded when overlay ends
    pub fn write_memory_bytes(&mut self, address: u64, data: &[u8]) {
        for (i, byte) in data.iter().enumerate() {
            let addr = address + i as u64;
            self.standalone_memory_writes.insert(addr, *byte);
        }
    }

    /// Read from standalone memory writes (for overlay reads)
    pub fn read_standalone_memory(&self, address: u64, size: usize) -> Option<Vec<u8>> {
        let mut result = Vec::with_capacity(size);
        for i in 0..size {
            let addr = address + i as u64;
            let byte = self.standalone_memory_writes.get(&addr)?; // Not all bytes present in overlay
            result.push(*byte);
        }
        Some(result)
    }

    /// Increment exploration depth
    pub fn increment_depth(&mut self) {
        self.exploration_depth += 1;
    }

    /// Get current exploration depth
    pub fn get_depth(&self) -> usize {
        self.exploration_depth
    }

    /// Get list of modified registers in overlay
    pub fn get_modified_registers(&self) -> Vec<(u64, String)> {
        let base_cpu = self.cpu_overlay.base_state.lock().ok();

        self.cpu_overlay
            .register_overlay
            .iter()
            .map(|(offset, concolic_val)| {
                let reg_name = base_cpu
                    .as_ref()
                    .and_then(|cpu| cpu.register_map.get(offset))
                    .map(|(name, _size)| name.as_str())
                    .unwrap_or("UNKNOWN");

                let value_str = format!("{} = 0x{:x}", reg_name, concolic_val.concrete.to_u64());
                (*offset, value_str)
            })
            .collect()
    }

    /// Get list of modified memory regions and their modified address ranges
    pub fn get_modified_memory_regions(&self) -> Vec<(u64, u64, Vec<u64>)> {
        let mut result = Vec::new();

        for (region_start, overlay) in &self.memory_overlays {
            let mut modified_addrs = Vec::new();

            // Collect addresses from symbolic overlay (these were definitely written)
            for offset in overlay.symbolic_overlay.keys() {
                modified_addrs.push(*region_start + (*offset as u64));
            }

            if overlay.concrete_overlay.is_some() || !modified_addrs.is_empty() {
                let region_end = *region_start + overlay.size() as u64;
                result.push((*region_start, region_end, modified_addrs));
            }
        }

        result
    }

    /// Get count of modified registers
    pub fn get_modified_register_count(&self) -> usize {
        self.cpu_overlay.register_overlay.len()
    }

    /// Get count of modified memory regions
    pub fn get_modified_memory_region_count(&self) -> usize {
        self.memory_overlays.len()
    }
}
