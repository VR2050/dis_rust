pub mod cfg;
pub mod decompile;
pub mod disasm;
pub mod formats;
pub mod function_recovery;
pub mod ir;
pub mod metrics;
pub mod regions;

#[cfg(test)]
mod decompile_tests;
#[cfg(test)]
mod integration_tests;
