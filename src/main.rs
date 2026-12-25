fn main() {
    let (out, total, steps, _) = clarissa_os::run_demo();
    print!("{out}");
    assert_eq!(total, 5050);
    println!("OK: {steps} instruksi ARM64 dieksekusi interpreter Rust.");
}
