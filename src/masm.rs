//! Direct execution of Miden VM's MASM ML-DSA verifiers (`ml_dsa_44/65/87::verify`).
//!
//! Compiles each MASM verifier procedure once against `miden_core_lib::CoreLibrary` and
//! executes it synchronously on `miden_processor::Processor`, inspecting:
//! - whether VM execution succeeded or halted with an assertion/error,
//! - whether the advice stack was completely consumed, and
//! - how many deferred SHAKE256 precompile witness entries were recorded (expected: 3).

use std::sync::OnceLock;

use miden_assembly::{Assembler, Linkage};
use miden_core::{Felt, Word, advice::AdviceInputs};
use miden_core_lib::CoreLibrary;
use miden_processor::{DefaultHost, Processor, Program, StackInputs, advice::AdviceStack};

use crate::params::ParamSet;

/// Outcome of running a Miden MASM ML-DSA verifier program on `miden-processor`.
#[derive(Debug, Clone)]
pub struct MasmExecutionReport {
    pub accepted: bool,
    pub advice_stack_empty: bool,
    pub precompile_witness_count: usize,
    pub error: Option<String>,
}

/// Cached compiled MASM programs for all three ML-DSA parameter sets.
pub struct MasmVerifier {
    core_lib: CoreLibrary,
    prog_44: Program,
    prog_65: Program,
    prog_87: Program,
}

impl MasmVerifier {
    /// Returns a process-wide cached instance with all three MASM verifiers assembled.
    pub fn global() -> &'static Self {
        static INSTANCE: OnceLock<MasmVerifier> = OnceLock::new();
        INSTANCE.get_or_init(Self::new)
    }

    /// Compiles `ml_dsa_44::verify`, `ml_dsa_65::verify`, and `ml_dsa_87::verify`.
    pub fn new() -> Self {
        let core_lib = CoreLibrary::default();
        let prog_44 = compile_verifier(&core_lib, ParamSet::MlDsa44);
        let prog_65 = compile_verifier(&core_lib, ParamSet::MlDsa65);
        let prog_87 = compile_verifier(&core_lib, ParamSet::MlDsa87);
        Self {
            core_lib,
            prog_44,
            prog_65,
            prog_87,
        }
    }

    fn program_for(&self, params: ParamSet) -> &Program {
        match params {
            ParamSet::MlDsa44 => &self.prog_44,
            ParamSet::MlDsa65 => &self.prog_65,
            ParamSet::MlDsa87 => &self.prog_87,
        }
    }

    /// Executes `::miden::core::crypto::dsa::<module>::verify` with the given public-key
    /// commitment, message `Word`, and advice stack elements.
    pub fn execute(
        &self,
        params: ParamSet,
        pk_commitment: Word,
        message: Word,
        advice: &[Felt],
    ) -> MasmExecutionReport {
        let program = self.program_for(params);
        let stack_elements: Vec<Felt> = pk_commitment
            .iter()
            .chain(message.iter())
            .copied()
            .collect();
        let stack_inputs = StackInputs::new(&stack_elements)
            .expect("8 Word elements always fit in Miden StackInputs");

        let mut advice_stack = AdviceStack::new();
        advice_stack.append_elements(advice.iter().copied());
        let advice_inputs = AdviceInputs::default().with_stack(advice_stack);

        let mut host = DefaultHost::default()
            .with_library(&self.core_lib)
            .expect("CoreLibrary must register on DefaultHost");

        match Processor::new(program)
            .with_stack_inputs(stack_inputs)
            .with_advice(advice_inputs)
            .execute()
            .run_sync(&mut host)
        {
            Ok(output) => {
                let advice_stack_empty = output.advice.stack().is_empty();
                let precompile_witness_count = output
                    .precompile_witness
                    .as_ref()
                    .map(|w| w.entries().len())
                    .unwrap_or(0);
                MasmExecutionReport {
                    accepted: true,
                    advice_stack_empty,
                    precompile_witness_count,
                    error: None,
                }
            }
            Err(err) => MasmExecutionReport {
                accepted: false,
                advice_stack_empty: false,
                precompile_witness_count: 0,
                error: Some(err.to_string()),
            },
        }
    }
}

impl Default for MasmVerifier {
    fn default() -> Self {
        Self::new()
    }
}

fn compile_verifier(core_lib: &CoreLibrary, params: ParamSet) -> Program {
    let module = params.masm_module();
    let source = format!("begin exec.::miden::core::crypto::dsa::{module}::verify end");
    Assembler::default()
        .with_package(core_lib.package(), Linkage::Dynamic)
        .expect("CoreLibrary package must link dynamically")
        .assemble_program(format!("miden_pqc_difftest_{module}"), source)
        .expect("ML-DSA MASM verifier wrapper must assemble")
        .unwrap_program()
}
