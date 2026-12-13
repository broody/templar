//! Report the Outis bootloader and base trace dimensions without timing a proof.
//! Usage: path_trace OS.pie.zip
use std::{collections::BTreeMap, error::Error, path::Path, rc::Rc, sync::Arc};

use cairo_program_runner_lib::types::{
    HashFunc, PrivacySimpleBootloaderInput, SimpleBootloaderInput,
};
use cairo_program_runner_lib::{ProgramInput, Task, TaskSpec, cairo_run_program};
use cairo_vm::vm::runners::cairo_pie::CairoPie;
use privacy_common::{consts::CAIRO_PCS_CONFIG, get_privacy_bootloader_program};
use privacy_prove::consts::{CAIRO_PROVER_PARAMS, CAIRO_RUN_CONFIG};
use serde_json::json;
use stwo_cairo_adapter::adapter::adapt;
use stwo_cairo_prover::witness::cairo::create_cairo_claim_generator;

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os().nth(1).ok_or("expected an OS PIE")?;
    let pie = CairoPie::read_zip_file(Path::new(&path))?;
    let output = tempfile::NamedTempFile::new()?;
    let boot = PrivacySimpleBootloaderInput {
        simple_bootloader_input: SimpleBootloaderInput {
            fact_topologies_path: None,
            single_page: true,
            tasks: vec![TaskSpec {
                task: Rc::new(Task::Pie(pie)),
                program_hash_function: HashFunc::Blake,
            }],
        },
        output_preimage_dump_path: output.path().to_path_buf(),
    };
    let runner = cairo_run_program(
        &get_privacy_bootloader_program()?,
        Some(ProgramInput::Value(Box::new(boot))),
        CAIRO_RUN_CONFIG,
        None,
    )?;
    let boot_steps = runner.get_execution_resources()?.n_steps;
    let input = adapt(&runner)?;
    drop(runner);
    let compressions = input
        .state_transitions
        .casm_states_by_opcode
        .blake_compress_opcode
        .len();
    let generator = create_cairo_claim_generator(
        input,
        Arc::new(
            CAIRO_PROVER_PARAMS
                .preprocessed_trace
                .to_preprocessed_trace(),
        ),
    );
    let (base, _, _) = generator.write_trace(CAIRO_PROVER_PARAMS.opt_n_id_to_big_components);
    let mut sizes = BTreeMap::<u32, u64>::new();
    for column in &base {
        *sizes.entry(column.domain.log_size()).or_default() += 1;
    }
    let cells: u64 = sizes.iter().map(|(log, n)| n << log).sum();
    let preimage: Vec<cairo_vm::Felt252> = serde_json::from_reader(output.as_file())?;
    println!(
        "{}",
        json!({
            "preimage": preimage,
            "boot_steps": boot_steps, "blake": compressions, "cells": cells,
            "columns_by_log": sizes, "lifting_log": CAIRO_PCS_CONFIG.trace_lifting_log_size,
        })
    );
    Ok(())
}
