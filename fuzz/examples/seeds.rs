//! Writes the seeds of each target into a folder of its name: `seeds <folder>`.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let Some(folder) = std::env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("usage: seeds <folder>");
        return ExitCode::from(2);
    };
    for (name, _, seeds) in rbw_fuzz::seeds::all() {
        let folder = folder.join(name);
        let written = fs::create_dir_all(&folder).and_then(|()| {
            seeds
                .iter()
                .enumerate()
                .try_for_each(|(i, seed)| fs::write(folder.join(format!("seed-{i}")), seed))
        });
        if let Err(error) = written {
            eprintln!("{name}: {error}");
            return ExitCode::FAILURE;
        }
        println!("{name}: {} seeds", seeds.len());
    }
    ExitCode::SUCCESS
}
