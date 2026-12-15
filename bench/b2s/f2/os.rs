//! Offline bridge from Outis TxSession to the repository's existing PIE proof checks.
use std::io::stdin;
use std::path::Path;

fn main() {
    let serialized = std::io::read_to_string(stdin()).unwrap();
    let pie = os_wasm_probe::run(serialized.as_bytes()).expect("virtual OS run");
    println!("{}", pie.execution_resources.n_steps);
    pie.write_zip_file(Path::new("os.pie.zip"), false).unwrap();
}
