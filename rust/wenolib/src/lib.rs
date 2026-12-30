// SPDX-License-Identifier: MIT OR Apache-2.0
//! WenKernel native SDK safe wrapper (`wenolib`).
//!
//! Built on top of `wenkernel-sys` raw bindings, provides safe API upwards.

#![no_std]

/// Returns the native ABI version.
pub fn abi_version() -> u32 {
    wenkernel_sys::wn_abi_version()
}
