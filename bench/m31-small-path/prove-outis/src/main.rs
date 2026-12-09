//! `prove-outis PIE OUT_DIR`: the small privacy-path proof of a virtual-OS PIE through
//! `privacy_recursive_prove_once` (the path the Outis apps prove with: each leg's precomputes built
//! when it starts and freed when it ends, striped commitments), then `verify_recursive_circuit`,
//! plus three tampered copies that must be refused. Writes `proof.bin` and `summary.json`.
use std::{error::Error, fs, path::Path, time::Instant};

use cairo_vm::vm::runners::cairo_pie::CairoPie;
use privacy_circuit_verify::verify_recursive_circuit;
use privacy_common::PrivacyProofOutput;
use privacy_prove::privacy_recursive_prove_once;

fn main() -> Result<(), Box<dyn Error>> {
    let a: Vec<String> = std::env::args().collect();
    assert_eq!(a.len(), 3, "prove-outis PIE OUT_DIR");
    let out = Path::new(&a[2]);
    fs::create_dir_all(out)?;
    let pie = CairoPie::read_zip_file(Path::new(&a[1]))?;
    let start = Instant::now();
    let output = privacy_recursive_prove_once(pie)?;
    let prove_seconds = start.elapsed().as_secs_f64();
    fs::write(out.join("proof.bin"), &output.proof)?;
    let start = Instant::now();
    let valid = verify_recursive_circuit(&output).is_ok();
    let verify_seconds = start.elapsed().as_secs_f64();
    let copy = |o: &PrivacyProofOutput| PrivacyProofOutput { proof: o.proof.clone(), output_preimage: o.output_preimage.clone() };
    let mut flipped = copy(&output);
    let mid = flipped.proof.len() / 2;
    flipped.proof[mid] ^= 1;
    let mut truncated = copy(&output);
    truncated.proof.pop();
    let mut changed = copy(&output);
    changed.output_preimage.reverse();
    let summary = serde_json::json!({
        "prove_seconds": prove_seconds,
        "proof_bytes": output.proof.len(),
        "valid": valid,
        "verify_seconds": verify_seconds,
        "flipped_byte_rejected": verify_recursive_circuit(&flipped).is_err(),
        "truncated_rejected": verify_recursive_circuit(&truncated).is_err(),
        "changed_output_rejected": verify_recursive_circuit(&changed).is_err(),
    });
    fs::write(out.join("summary.json"), serde_json::to_vec_pretty(&summary)?)?;
    println!("{summary}");
    Ok(())
}
