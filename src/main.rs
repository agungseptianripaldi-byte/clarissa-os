use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("install") => {
            let Some(path) = args.get(2) else {
                eprintln!("pakai: clarissa-os install <file.apk>");
                return ExitCode::FAILURE;
            };
            match std::fs::read(path) {
                Ok(data) => {
                    print!("{}", clarissa_os::apk_report(&data));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("gagal baca {path}: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("dex") => {
            // Method DEX: loop 1..100, return hasilnya.
            let code: Vec<u16> = vec![
                0x0012, 0x1112, 0x0090, 0x0100, 0x01D8, 0x0101, 0x0213, 101, 0x2133,
                (-6i16) as u16, 0x000F,
            ];
            match clarissa_os::run_dex_method(&code) {
                Ok(Some(v)) => {
                    println!("Bytecode DEX jalan di VM: 1+2+...+100 = {v}");
                    ExitCode::SUCCESS
                }
                Ok(None) => {
                    println!("Method DEX selesai tanpa nilai balik.");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("DEX gagal: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            let (out, total, steps, _) = clarissa_os::run_demo();
            print!("{out}");
            assert_eq!(total, 5050);
            println!("OK: {steps} instruksi ARM64 dieksekusi interpreter Rust di VM ini.");
            println!("Perintah lain: clarissa-os dex | clarissa-os install <file.apk>");
            ExitCode::SUCCESS
        }
    }
}
