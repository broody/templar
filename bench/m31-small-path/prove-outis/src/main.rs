//! `prove-outis PIE OUT_DIR`: the small privacy-path proof of a virtual-OS PIE through
//! `privacy_recursive_prove_once` (the path the Outis apps prove with: each leg's precomputes built
//! when it starts and freed when it ends, striped commitments), then `verify_recursive_circuit`,
//! plus three tampered copies that must be refused. Writes the proof, preimage and summary.
//! `prove-outis verify PROOF EXPECTED_JSON` checks saved bytes against an independent preimage.
use std::{error::Error, fs, path::Path, time::Instant};

use cairo_vm::vm::runners::cairo_pie::CairoPie;
use privacy_circuit_verify::verify_recursive_circuit;
use privacy_common::{
    PrivacyProofOutput,
    consts::PRIVACY_RECURSION_CIRCUIT_PREPROCESSED_ROOT,
    utils::{ProofHeader, Version},
};
use privacy_prove::privacy_recursive_prove_once;

// The upstream verifier accepts more than one circuit. This tool targets the pinned small one.
fn verify(output: &PrivacyProofOutput) -> Result<(), Box<dyn Error>> {
    let header = ProofHeader {
        version: Version::current(),
        preprocessed_root: std::array::from_fn(|i| {
            PRIVACY_RECURSION_CIRCUIT_PREPROCESSED_ROOT[i / 4].to_le_bytes()[i % 4]
        }),
    };
    if !output.proof.starts_with(&header.serialize()) {
        return Err("unexpected small proof header".into());
    }
    verify_recursive_circuit(output)
}

fn main() -> Result<(), Box<dyn Error>> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() == 4 && a[1] == "verify" {
        return verify(&PrivacyProofOutput {
            proof: fs::read(&a[2])?,
            output_preimage: serde_json::from_slice(&fs::read(&a[3])?)?,
        });
    }
    assert_eq!(a.len(), 3, "prove-outis PIE OUT_DIR");
    let out = Path::new(&a[2]);
    fs::create_dir_all(out)?;
    let pie = CairoPie::read_zip_file(Path::new(&a[1]))?;
    let start = Instant::now();
    let output = privacy_recursive_prove_once(pie)?;
    let prove_seconds = start.elapsed().as_secs_f64();
    let start = Instant::now();
    verify(&output)?;
    let verify_seconds = start.elapsed().as_secs_f64();
    fs::write(out.join("proof.bin"), &output.proof)?;
    fs::write(
        out.join("output-preimage.json"),
        serde_json::to_vec(&output.output_preimage)?,
    )?;
    let copy = |o: &PrivacyProofOutput| PrivacyProofOutput {
        proof: o.proof.clone(),
        output_preimage: o.output_preimage.clone(),
    };
    let mut flipped = copy(&output);
    let mid = flipped.proof.len() / 2;
    flipped.proof[mid] ^= 1;
    let mut truncated = copy(&output);
    truncated.proof.pop();
    let mut changed = copy(&output);
    // The last word of a single-message virtual OS output binds the entire message.
    *changed
        .output_preimage
        .last_mut()
        .ok_or("empty public output")? += cairo_vm::Felt252::ONE;
    let flipped_rejected = verify(&flipped).is_err();
    let truncated_rejected = verify(&truncated).is_err();
    let changed_rejected = verify(&changed).is_err();
    if !(flipped_rejected && truncated_rejected && changed_rejected) {
        return Err("negative proof control accepted".into());
    }
    let summary = serde_json::json!({
        "prove_seconds": prove_seconds,
        "proof_bytes": output.proof.len(),
        "valid": true,
        "verify_seconds": verify_seconds,
        "flipped_byte_rejected": flipped_rejected,
        "truncated_rejected": truncated_rejected,
        "changed_output_rejected": changed_rejected,
    });
    fs::write(
        out.join("summary.json"),
        serde_json::to_vec_pretty(&summary)?,
    )?;
    println!("{summary}");
    Ok(())
}
