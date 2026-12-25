//! Clarissa OS: interpreter ARM64 kecil + penerjemah syscall Linux/Android,
//! ditulis Rust, dikompilasi ke WebAssembly. Ini fondasi arsitektur yang sama
//! dengan klaim Mungil (Rust + WASM + interpreter ARM64 + rewrite syscall),
//! bukan Android utuh: belum ada ART, Binder, SurfaceFlinger, atau APK.

pub const GUEST_RAM: usize = 64 * 1024;
pub const CODE_BASE: u64 = 0x1000;
pub const DATA_BASE: u64 = 0x8000;

#[derive(Debug, Clone, PartialEq)]
pub enum Trap {
    Exit(u64),
    UnknownInstruction(u32, u64),
    BadMemory(u64),
    UnknownSyscall(u64),
    StepLimit,
}

pub struct Cpu {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub nzcv: u8, // N Z C V
    pub mem: Box<[u8; GUEST_RAM]>,
    pub output: Vec<u8>,
    pub steps: u64,
    pub syscalls: Vec<String>,
}

impl Cpu {
    pub fn new() -> Self {
        Cpu {
            x: [0; 31],
            sp: GUEST_RAM as u64 - 16,
            pc: CODE_BASE,
            nzcv: 0,
            mem: Box::new([0; GUEST_RAM]),
            output: Vec::new(),
            steps: 0,
            syscalls: Vec::new(),
        }
    }

    pub fn load(&mut self, addr: u64, bytes: &[u8]) -> Result<(), Trap> {
        let a = addr as usize;
        if a + bytes.len() > GUEST_RAM {
            return Err(Trap::BadMemory(addr));
        }
        self.mem[a..a + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    fn read32(&self, addr: u64) -> Result<u32, Trap> {
        let a = addr as usize;
        if a + 4 > GUEST_RAM {
            return Err(Trap::BadMemory(addr));
        }
        Ok(u32::from_le_bytes(self.mem[a..a + 4].try_into().unwrap()))
    }
    fn read64(&self, addr: u64) -> Result<u64, Trap> {
        let a = addr as usize;
        if a + 8 > GUEST_RAM {
            return Err(Trap::BadMemory(addr));
        }
        Ok(u64::from_le_bytes(self.mem[a..a + 8].try_into().unwrap()))
    }
    fn write64(&mut self, addr: u64, v: u64) -> Result<(), Trap> {
        let a = addr as usize;
        if a + 8 > GUEST_RAM {
            return Err(Trap::BadMemory(addr));
        }
        self.mem[a..a + 8].copy_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn reg(&self, i: u32) -> u64 {
        if i == 31 { 0 } else { self.x[i as usize] }
    }
    fn set_reg(&mut self, i: u32, v: u64) {
        if i != 31 {
            self.x[i as usize] = v;
        }
    }
    fn set_flags(&mut self, res: u64, a: u64, b: u64, sub: bool) {
        let n = (res >> 63) as u8;
        let z = if res == 0 { 1 } else { 0 };
        let c = if sub {
            if a >= b { 1 } else { 0 }
        } else if res < a {
            1
        } else {
            0
        };
        let v = if sub {
            (((a ^ b) & (a ^ res)) >> 63) as u8
        } else {
            ((!(a ^ b) & (a ^ res)) >> 63) as u8
        };
        self.nzcv = (n << 3) | (z << 2) | (c << 1) | v;
    }
    fn cond(&self, c: u32) -> bool {
        let n = (self.nzcv >> 3) & 1 == 1;
        let z = (self.nzcv >> 2) & 1 == 1;
        let carry = (self.nzcv >> 1) & 1 == 1;
        let v = self.nzcv & 1 == 1;
        match c {
            0 => z,                 // EQ
            1 => !z,                // NE
            2 => carry,             // CS
            3 => !carry,            // CC
            4 => n,                 // MI
            5 => !n,                // PL
            6 => v,                 // VS
            7 => !v,                // VC
            8 => carry && !z,       // HI
            9 => !carry || z,       // LS
            10 => n == v,           // GE
            11 => n != v,           // LT
            12 => !z && (n == v),   // GT
            13 => z || (n != v),    // LE
            _ => true,              // AL
        }
    }

    fn syscall(&mut self) -> Result<(), Trap> {
        // Konvensi Linux ARM64: nomor di x8, argumen x0..x5, hasil x0.
        let nr = self.x[8];
        match nr {
            64 => {
                // write(fd, buf, len)
                let (fd, buf, len) = (self.x[0], self.x[1], self.x[2]);
                let (b, l) = (buf as usize, len as usize);
                if b + l > GUEST_RAM {
                    return Err(Trap::BadMemory(buf));
                }
                let data = self.mem[b..b + l].to_vec();
                self.syscalls.push(format!("write(fd={fd}, len={len})"));
                self.output.extend_from_slice(&data);
                self.x[0] = len;
            }
            172 => {
                self.syscalls.push("getpid()".into());
                self.x[0] = 4242;
            }
            93 | 94 => {
                self.syscalls.push(format!("exit({})", self.x[0]));
                return Err(Trap::Exit(self.x[0]));
            }
            _ => return Err(Trap::UnknownSyscall(nr)),
        }
        Ok(())
    }

    pub fn step(&mut self) -> Result<(), Trap> {
        let insn = self.read32(self.pc)?;
        let pc = self.pc;
        let mut next = pc + 4;
        self.steps += 1;
        let rd = insn & 31;
        let rn = (insn >> 5) & 31;
        match insn {
            0xD503201F => {} // NOP
            0xD65F03C0 => return Err(Trap::Exit(self.x[0])), // RET
            _ if insn & 0xFFE0001F == 0xD4000001 => {
                self.syscall()?; // SVC #0
            }
            _ if insn & 0x7F800000 == 0x52800000 => {
                // MOVZ (32/64)
                let sf = insn >> 31;
                let hw = (insn >> 21) & 3;
                let imm = ((insn >> 5) & 0xFFFF) as u64;
                let v = imm << (hw * 16);
                self.set_reg(rd, if sf == 1 { v } else { v & 0xFFFF_FFFF });
            }
            _ if insn & 0x7F800000 == 0x72800000 => {
                // MOVK
                let hw = (insn >> 21) & 3;
                let imm = ((insn >> 5) & 0xFFFF) as u64;
                let cur = self.reg(rd);
                let mask = !(0xFFFFu64 << (hw * 16));
                self.set_reg(rd, (cur & mask) | (imm << (hw * 16)));
            }
            _ if matches!(insn >> 24, 0x91 | 0x11 | 0xD1 | 0x51 | 0xB1 | 0x31 | 0xF1 | 0x71) => {
                // ADD/SUB imm (+varian S yang set flag), 32/64-bit
                let top = insn >> 24;
                let is_sub = matches!(top, 0xD1 | 0x51 | 0xF1 | 0x71);
                let set_flags = matches!(top, 0xB1 | 0x31 | 0xF1 | 0x71);
                let imm = ((insn >> 10) & 0xFFF) as u64;
                let shift = (insn >> 22) & 3;
                let imm = if shift == 1 { imm << 12 } else { imm };
                let a = if rn == 31 && !set_flags { self.sp } else { self.reg(rn) };
                let v = if is_sub { a.wrapping_sub(imm) } else { a.wrapping_add(imm) };
                if set_flags {
                    self.set_flags(v, a, imm, is_sub);
                }
                if rd == 31 && !set_flags {
                    self.sp = v;
                } else {
                    self.set_reg(rd, v);
                }
            }
            _ if insn & 0x7F200000 == 0x0B000000 => {
                // ADD reg
                let rm = (insn >> 16) & 31;
                let v = self.reg(rn).wrapping_add(self.reg(rm));
                self.set_reg(rd, v);
            }
            _ if insn & 0x7F200000 == 0x4B000000 => {
                // SUB reg
                let rm = (insn >> 16) & 31;
                let v = self.reg(rn).wrapping_sub(self.reg(rm));
                self.set_reg(rd, v);
            }
            _ if insn & 0xFFC00000 == 0xF9400000 => {
                // LDR x, [xn, #imm]
                let imm = (((insn >> 10) & 0xFFF) as u64) * 8;
                let addr = self.reg(rn).wrapping_add(imm);
                let v = self.read64(addr)?;
                self.set_reg(rd, v);
            }
            _ if insn & 0xFFC00000 == 0xF9000000 => {
                // STR x, [xn, #imm]
                let imm = (((insn >> 10) & 0xFFF) as u64) * 8;
                let addr = self.reg(rn).wrapping_add(imm);
                let v = self.reg(rd);
                self.write64(addr, v)?;
            }
            _ if insn & 0xFFC00000 == 0x39400000 => {
                // LDRB w, [xn, #imm]
                let imm = ((insn >> 10) & 0xFFF) as u64;
                let addr = self.reg(rn).wrapping_add(imm);
                if addr as usize >= GUEST_RAM {
                    return Err(Trap::BadMemory(addr));
                }
                self.set_reg(rd, self.mem[addr as usize] as u64);
            }
            _ if insn & 0xFFC00000 == 0x39000000 => {
                // STRB w, [xn, #imm]
                let imm = ((insn >> 10) & 0xFFF) as u64;
                let addr = self.reg(rn).wrapping_add(imm);
                if addr as usize >= GUEST_RAM {
                    return Err(Trap::BadMemory(addr));
                }
                self.mem[addr as usize] = self.reg(rd) as u8;
            }
            _ if insn & 0x7C000000 == 0x14000000 => {
                // B / BL
                let mut off = (insn & 0x03FF_FFFF) as i64;
                if off & 0x0200_0000 != 0 {
                    off -= 0x0400_0000;
                }
                if insn >> 31 == 1 {
                    self.x[30] = pc + 4;
                }
                next = (pc as i64 + off * 4) as u64;
            }
            _ if insn & 0xFF000010 == 0x54000000 => {
                // B.cond
                let mut off = ((insn >> 5) & 0x7FFFF) as i64;
                if off & 0x40000 != 0 {
                    off -= 0x80000;
                }
                if self.cond(insn & 0xF) {
                    next = (pc as i64 + off * 4) as u64;
                }
            }
            _ if insn & 0x7E000000 == 0x34000000 => {
                // CBZ/CBNZ
                let mut off = ((insn >> 5) & 0x7FFFF) as i64;
                if off & 0x40000 != 0 {
                    off -= 0x80000;
                }
                let is_zero = self.reg(rd) == 0;
                let take = if (insn >> 24) & 1 == 1 { !is_zero } else { is_zero };
                if take {
                    next = (pc as i64 + off * 4) as u64;
                }
            }
            _ => return Err(Trap::UnknownInstruction(insn, pc)),
        }
        self.pc = next;
        Ok(())
    }

    pub fn run(&mut self, max_steps: u64) -> Trap {
        loop {
            if self.steps >= max_steps {
                return Trap::StepLimit;
            }
            match self.step() {
                Ok(()) => {}
                Err(t) => return t,
            }
        }
    }
}

// ---- Encoder kecil untuk program demo (assembler mini) ----
pub fn movz(rd: u32, imm: u16, hw: u32) -> u32 {
    0xD2800000 | (hw << 21) | ((imm as u32) << 5) | rd
}
pub fn movk(rd: u32, imm: u16, hw: u32) -> u32 {
    0xF2800000 | (hw << 21) | ((imm as u32) << 5) | rd
}
pub fn add_imm(rd: u32, rn: u32, imm: u32) -> u32 {
    0x91000000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd
}
pub fn sub_imm(rd: u32, rn: u32, imm: u32) -> u32 {
    // SUB imm 64-bit: sf=1 op=1 S=0 -> 0xD1000000
    0xD1000000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd
}
pub fn subs_imm(rd: u32, rn: u32, imm: u32) -> u32 {
    // SUBS imm 64-bit: 0xF1000000 (CMP bila rd=31)
    0xF1000000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd
}
pub fn add_reg(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8B000000 | (rm << 16) | (rn << 5) | rd
}
pub fn svc0() -> u32 {
    0xD4000001
}
pub fn b_cond(cond: u32, offset_insns: i32) -> u32 {
    0x54000000 | (((offset_insns as u32) & 0x7FFFF) << 5) | cond
}
pub fn b(offset_insns: i32) -> u32 {
    0x14000000 | ((offset_insns as u32) & 0x03FF_FFFF)
}

/// Program demo: cetak pesan lewat syscall write, hitung 1+2+...+100 di loop
/// ARM64 asli, simpan hasil ke memori, exit dengan kode hasil/50 = 101.
pub fn demo_program() -> (Vec<u8>, Vec<u8>) {
    let msg = b"Halo kak! Ini kode ARM64 asli jalan di interpreter Rust+WASM.\nSyscall write diterjemahkan ke host, tanpa Android utuh.\n";
    let mut code: Vec<u32> = Vec::new();
    // x0 = 1 (stdout), x1 = DATA_BASE, x2 = len, x8 = 64 (write), svc
    code.push(movz(0, 1, 0));
    code.push(movz(1, DATA_BASE as u16, 0));
    code.push(movz(2, msg.len() as u16, 0));
    code.push(movz(8, 64, 0));
    code.push(svc0());
    // x9 = 0 (total), x10 = 1 (i), x11 = 101 (batas)
    code.push(movz(9, 0, 0));
    code.push(movz(10, 1, 0));
    code.push(movz(11, 101, 0));
    // loop: x9 += x10; x10 += 1; cmp x10, x11 -> pakai subs dengan reg? pakai cmp imm 101
    let loop_start = code.len();
    code.push(add_reg(9, 9, 10));
    code.push(add_imm(10, 10, 1));
    code.push(subs_imm(31, 10, 101)); // cmp x10, #101
    let bpos = code.len();
    code.push(b_cond(1, (loop_start as i32) - (bpos as i32))); // b.ne loop
    // simpan total ke DATA_BASE+0x100: x12 = DATA_BASE+256, str x9, [x12]
    code.push(movz(12, (DATA_BASE + 256) as u16, 0));
    code.push(0xF9000000 | (12 << 5) | 9); // str x9, [x12, #0]
    // x0 = 101 (kode exit bukti loop selesai), x8 = 93, svc
    code.push(movz(0, 101, 0));
    code.push(movz(8, 93, 0));
    code.push(svc0());

    let mut bytes = Vec::new();
    for insn in code {
        bytes.extend_from_slice(&insn.to_le_bytes());
    }
    (bytes, msg.to_vec())
}

pub fn run_demo() -> (String, u64, u64, Vec<String>) {
    let (code, msg) = demo_program();
    let mut cpu = Cpu::new();
    cpu.load(CODE_BASE, &code).unwrap();
    cpu.load(DATA_BASE, &msg).unwrap();
    let trap = cpu.run(1_000_000);
    let exit = match trap {
        Trap::Exit(c) => c,
        _ => u64::MAX,
    };
    let total = cpu.read64(DATA_BASE + 256).unwrap_or(0);
    let mut out = String::from_utf8_lossy(&cpu.output).into_owned();
    out.push_str(&format!(
        "Loop ARM64 selesai: 1+2+...+100 = {total}\nInstruksi dieksekusi: {}\nSyscall: {}\nExit code: {exit}\nRAM tamu: {} KB\n",
        cpu.steps,
        cpu.syscalls.join(", "),
        GUEST_RAM / 1024
    ));
    (out, total, cpu.steps, cpu.syscalls)
}

// ---- Ekspor WASM (tanpa wasm-bindgen, biar kecil) ----
#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    static mut OUT: [u8; 4096] = [0; 4096];
    static mut OUT_LEN: usize = 0;

    #[no_mangle]
    pub extern "C" fn run_demo_wasm() -> usize {
        let (out, _, _, _) = run_demo();
        let bytes = out.as_bytes();
        let n = bytes.len().min(4096);
        unsafe {
            OUT[..n].copy_from_slice(&bytes[..n]);
            OUT_LEN = n;
        }
        n
    }
    #[no_mangle]
    pub extern "C" fn out_ptr() -> *const u8 {
        unsafe { core::ptr::addr_of!(OUT) as *const u8 }
    }
    #[no_mangle]
    pub extern "C" fn guest_ram_kb() -> usize {
        GUEST_RAM / 1024
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_works() {
        let (out, total, steps, syscalls) = run_demo();
        assert_eq!(total, 5050);
        assert!(out.contains("Halo kak"));
        assert!(steps > 300);
        assert_eq!(syscalls.len(), 2);
    }


    #[test]
    fn apk_parser() {
        // ZIP sintetis: satu entri AndroidManifest.xml, metode stored
        let name = b"AndroidManifest.xml";
        let data = b"manifest";
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&[0u8; 26]);
        // perbaiki field local header: nama di offset 30
        zip[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(name);
        zip.extend_from_slice(data);
        let cd_off = zip.len();
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&[0u8; 42]);
        let cd = zip.len() - 46;
        zip[cd + 24..cd + 28].copy_from_slice(&(data.len() as u32).to_le_bytes());
        zip[cd + 28..cd + 30].copy_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(name);
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0u8; 18]);
        let eocd = zip.len() - 22;
        zip[eocd + 10..eocd + 12].copy_from_slice(&1u16.to_le_bytes());
        zip[eocd + 16..eocd + 20].copy_from_slice(&(cd_off as u32).to_le_bytes());
        let info = parse_apk(&zip).unwrap();
        assert!(info.has_manifest);
        assert_eq!(info.entries.len(), 1);
    }


    #[test]
    fn elf_loader() {
        // ELF64 ARM64 sintetis: satu PT_LOAD berisi kode demo di vaddr 0x1000
        let (code, _msg) = demo_program();
        let mut elf = vec![0u8; 64 + 56];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        elf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        let p = 64;
        elf[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[p + 8..p + 16].copy_from_slice(&120u64.to_le_bytes());
        elf[p + 16..p + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[p + 32..p + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
        elf[p + 40..p + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
        elf.extend_from_slice(&code);
        let mut cpu = Cpu::new();
        let info = load_elf(&mut cpu, &elf).unwrap();
        assert_eq!(info.segments, 1);
        assert_eq!(cpu.pc, CODE_BASE);
    }


    #[test]
    fn dex_parser() {
        let mut dex = vec![0u8; 112];
        dex[0..8].copy_from_slice(b"dex\n035\x00");
        dex[56..60].copy_from_slice(&123u32.to_le_bytes());
        dex[64..68].copy_from_slice(&45u32.to_le_bytes());
        dex[88..92].copy_from_slice(&67u32.to_le_bytes());
        dex[96..100].copy_from_slice(&8u32.to_le_bytes());
        let info = parse_dex(&dex).unwrap();
        assert_eq!(info.version, "035");
        assert_eq!(info.string_count, 123);
        assert_eq!(info.class_count, 8);
    }


    #[test]
    fn dex_bytecode() {
        // const/4 v0, 0 ; const/4 v1, 1 ; loop: add-int v0, v0, v1 ;
        // add-int/lit8 v1, v1, 1 ; const/16 v2, 101 ; if-ne v1, v2, loop ; return v0
        let code: Vec<u16> = vec![
            0x0012,             // const/4 v0, 0
            0x1112,             // const/4 v1, 1
            0x0090, 0x0100,     // add-int v0, v0, v1
            0x01D8, 0x0101,     // add-int/lit8 v1, v1, 1
            0x0213, 101,        // const/16 v2, 101
            0x2133, (-6i16) as u16, // if-ne v1, v2, -6 (ke add-int)
            0x000F,             // return v0
        ];
        assert_eq!(run_dex_method(&code).unwrap(), Some(5050));
    }


    #[test]
    fn dex_invoke() {
        // method 1: kuadrat(v0) = v0*v0 ; return v1
        let kuadrat: Vec<u16> = vec![0x0192, 0x0000, 0x010F];
        // method 0: const/16 v0, 71 ; invoke-static {v0}, method@1 ;
        // move-result v2 ; return v2
        let main: Vec<u16> = vec![0x0013, 71, 0x0071, 1, 0x020A, 0x020F];
        let methods: Vec<&[u16]> = vec![&main, &kuadrat];
        assert_eq!(run_dex_program(&methods, 0, 0).unwrap(), Some(5041));
    }


    #[test]
    fn dex_strings_and_classes() {
        // DEX sintetis: 2 string, 1 class
        let mut dex = vec![0u8; 112];
        dex[0..8].copy_from_slice(b"dex\n035\x00");
        dex[56..60].copy_from_slice(&2u32.to_le_bytes()); // string_ids_size
        dex[60..64].copy_from_slice(&112u32.to_le_bytes()); // string_ids_off
        dex[96..100].copy_from_slice(&1u32.to_le_bytes()); // class_defs_size
        dex[100..104].copy_from_slice(&160u32.to_le_bytes()); // class_defs_off
        // string_ids: offset ke data string
        dex.extend_from_slice(&120u32.to_le_bytes());
        dex.extend_from_slice(&128u32.to_le_bytes());
        dex.extend_from_slice(&[5]); dex.extend_from_slice(b"halo!\x00"); // 121..127
        dex.push(0);
        dex.extend_from_slice(&[10]); dex.extend_from_slice(b"ClarissaOS\x00"); // 129..
        while dex.len() < 160 { dex.push(0); }
        let mut class_def = [0u8; 32];
        class_def[0..4].copy_from_slice(&7u32.to_le_bytes());
        class_def[8..12].copy_from_slice(&3u32.to_le_bytes());
        class_def[16..20].copy_from_slice(&1u32.to_le_bytes());
        dex.extend_from_slice(&class_def);
        let strings = dex_strings(&dex).unwrap();
        assert_eq!(strings, vec!["halo!".to_string(), "ClarissaOS".to_string()]);
        let classes = dex_classes(&dex).unwrap();
        assert_eq!(classes.len(), 1);
        assert_eq!(classes[0].class_idx, 7);
        assert_eq!(classes[0].superclass_idx, 3);
    }


    #[test]
    fn activity_lifecycle() {
        let out = demo_activity();
        assert!(out.contains("MainActivity.onCreate()"));
        assert!(out.contains("MainActivity.onResume()"));
        assert!(out.contains("MainActivity.onDestroy()"));
        assert!(out.contains("Halo dari Clarissa OS"));
    }




    #[test]
    fn intent_activity_manager() {
        let mut am = ActivityManager::new();
        am.start_activity(&ClarissaIntent::new("android.intent.action.MAIN").to("MainActivity")).unwrap();
        am.start_activity(&ClarissaIntent::new("android.intent.action.VIEW").to("DetailActivity").put_extra("id","42")).unwrap();
        assert_eq!(am.top(), Some("DetailActivity"));
        assert_eq!(am.finish().as_deref(), Some("DetailActivity"));
        assert_eq!(am.top(), Some("MainActivity"));
    }


    #[test]
    fn dex_opcodes_baru() {
        // const/16 v0,100 ; const/16 v1,7 ; div-int v2,v0,v1 ; rem-int v3,v0,v1 ;
        // add-int v4,v2,v3 ; return v4  => 14+2=16
        let code: Vec<u16> = vec![0x0013,100, 0x0113,7, 0x0293,0x0100, 0x0394,0x0100, 0x0490,0x0302, 0x040F];
        assert_eq!(run_dex_method(&code).unwrap(), Some(16));
    }


    #[test]
    fn notifikasi_dan_provider() {
        let mut nm = NotificationManager::new();
        let id = nm.notify("Clarissa OS", "Aplikasi terpasang");
        assert_eq!(nm.active.len(), 1);
        nm.cancel(id);
        assert!(nm.active.is_empty());
        let mut cp = ContentProvider::new("com.clarissa.catatan");
        let mut row = IntentMap::new();
        row.insert("judul".to_string(), "halo".to_string());
        let uri = cp.insert(row);
        assert_eq!(uri, "content://com.clarissa.catatan/1");
        assert_eq!(cp.query()[0]["judul"], "halo");
        assert!(cp.delete(0));
    }

    #[test]
    fn sub_and_cmp() {
        let mut cpu = Cpu::new();
        let code = [
            movz(0, 10, 0),
            sub_imm(0, 0, 3),
            subs_imm(31, 0, 7),
            b_cond(0, 2), // b.eq +2
            movz(0, 999, 0),
            movz(8, 93, 0),
            svc0(),
        ];
        let mut bytes = Vec::new();
        for i in code {
            bytes.extend_from_slice(&i.to_le_bytes());
        }
        cpu.load(CODE_BASE, &bytes).unwrap();
        assert_eq!(cpu.run(1000), Trap::Exit(7));
    }
}

// ---- Parser APK (ZIP) tanpa dependensi: fondasi installer aplikasi ----
#[derive(Debug, Clone, PartialEq)]
pub struct ApkInfo {
    pub entries: Vec<String>,
    pub has_manifest: bool,
    pub has_dex: bool,
    pub native_libs: Vec<String>,
    pub total_uncompressed: u64,
}

pub fn parse_apk(data: &[u8]) -> Result<ApkInfo, String> {
    // Cari End Of Central Directory (signature PK\x05\x06) dari belakang.
    if data.len() < 22 {
        return Err("file terlalu kecil, bukan APK/ZIP".into());
    }
    let mut eocd = None;
    for i in (0..=data.len() - 22).rev() {
        if &data[i..i + 4] == b"PK\x05\x06" {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd.ok_or("EOCD ZIP tidak ditemukan, bukan APK valid")?;
    let count = u16::from_le_bytes(data[eocd + 10..eocd + 12].try_into().unwrap()) as usize;
    let cd_off = u32::from_le_bytes(data[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let mut entries = Vec::new();
    let mut native_libs = Vec::new();
    let mut total: u64 = 0;
    let mut p = cd_off;
    for _ in 0..count {
        if p + 46 > data.len() || &data[p..p + 4] != b"PK\x01\x02" {
            return Err("central directory ZIP rusak".into());
        }
        let uncomp = u32::from_le_bytes(data[p + 24..p + 28].try_into().unwrap()) as u64;
        let name_len = u16::from_le_bytes(data[p + 28..p + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(data[p + 30..p + 32].try_into().unwrap()) as usize;
        let comment_len = u16::from_le_bytes(data[p + 32..p + 34].try_into().unwrap()) as usize;
        if p + 46 + name_len > data.len() {
            return Err("nama entri ZIP rusak".into());
        }
        let name = String::from_utf8_lossy(&data[p + 46..p + 46 + name_len]).into_owned();
        if name.starts_with("lib/") && name.ends_with(".so") {
            native_libs.push(name.clone());
        }
        total += uncomp;
        entries.push(name);
        p += 46 + name_len + extra_len + comment_len;
    }
    let has_manifest = entries.iter().any(|e| e == "AndroidManifest.xml");
    let has_dex = entries.iter().any(|e| e.starts_with("classes") && e.ends_with(".dex"));
    if !has_manifest {
        return Err("AndroidManifest.xml tidak ada, ini bukan APK".into());
    }
    Ok(ApkInfo { entries, has_manifest, has_dex, native_libs, total_uncompressed: total })
}

pub fn apk_report(data: &[u8]) -> String {
    match parse_apk(data) {
        Ok(info) => format!(
            "APK valid terpasang (tahap parser installer).\nEntri: {}\nAndroidManifest.xml: ada\nclasses.dex: {}\nLibrary native ARM: {}\nUkuran terpasang: {} KB\nCatatan: menjalankan aplikasinya butuh ART/Binder, itu tahap berikutnya di roadmap.\n",
            info.entries.len(),
            if info.has_dex { "ada" } else { "tidak ada" },
            if info.native_libs.is_empty() { "tidak ada".to_string() } else { info.native_libs.join(", ") },
            info.total_uncompressed / 1024
        ),
        Err(e) => format!("Gagal pasang APK: {e}\n"),
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_apk {
    use super::*;
    static mut APK_BUF: [u8; 8 * 1024 * 1024] = [0; 8 * 1024 * 1024];
    static mut APK_OUT: [u8; 4096] = [0; 4096];

    #[no_mangle]
    pub extern "C" fn apk_buf_ptr() -> *mut u8 {
        core::ptr::addr_of_mut!(APK_BUF) as *mut u8
    }
    #[no_mangle]
    pub extern "C" fn apk_buf_cap() -> usize {
        8 * 1024 * 1024
    }
    #[no_mangle]
    pub extern "C" fn install_apk(len: usize) -> usize {
        let data = unsafe { &APK_BUF[..len.min(8 * 1024 * 1024)] };
        let report = apk_report(data);
        let bytes = report.as_bytes();
        let n = bytes.len().min(4096);
        unsafe { APK_OUT[..n].copy_from_slice(&bytes[..n]) };
        n
    }
    #[no_mangle]
    pub extern "C" fn apk_out_ptr() -> *const u8 {
        core::ptr::addr_of!(APK_OUT) as *const u8
    }
}

// ---- Loader ELF64 ARM64: tahap berikutnya biar binary native bisa jalan ----
#[derive(Debug, Clone, PartialEq)]
pub struct ElfInfo {
    pub entry: u64,
    pub segments: usize,
    pub machine: u16,
}

pub fn load_elf(cpu: &mut Cpu, data: &[u8]) -> Result<ElfInfo, String> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return Err("bukan file ELF".into());
    }
    if data[4] != 2 {
        return Err("bukan ELF 64-bit".into());
    }
    let machine = u16::from_le_bytes(data[18..20].try_into().unwrap());
    if machine != 183 {
        return Err(format!("mesin ELF {machine}, bukan ARM64 (183)"));
    }
    let entry = u64::from_le_bytes(data[24..32].try_into().unwrap());
    let phoff = u64::from_le_bytes(data[32..40].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(data[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(data[56..58].try_into().unwrap()) as usize;
    let mut segments = 0;
    for i in 0..phnum {
        let p = phoff + i * phentsize;
        if p + 56 > data.len() {
            return Err("program header ELF rusak".into());
        }
        let p_type = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
        if p_type != 1 {
            continue; // hanya PT_LOAD
        }
        let offset = u64::from_le_bytes(data[p + 8..p + 16].try_into().unwrap()) as usize;
        let vaddr = u64::from_le_bytes(data[p + 16..p + 24].try_into().unwrap());
        let filesz = u64::from_le_bytes(data[p + 32..p + 40].try_into().unwrap()) as usize;
        let memsz = u64::from_le_bytes(data[p + 40..p + 48].try_into().unwrap()) as usize;
        if offset + filesz > data.len() {
            return Err("segmen ELF melewati file".into());
        }
        // Petakan vaddr ke RAM tamu: ambil 16 bit bawah biar muat 64 KB.
        let guest = vaddr & 0xFFFF;
        if guest as usize + memsz > GUEST_RAM {
            return Err("segmen ELF tidak muat di RAM tamu 64 KB".into());
        }
        cpu.load(guest, &data[offset..offset + filesz]).map_err(|_| "gagal memuat segmen")?;
        segments += 1;
    }
    cpu.pc = entry & 0xFFFF;
    Ok(ElfInfo { entry, segments, machine })
}

// ---- Parser DEX: fondasi runtime pengganti ART ----
#[derive(Debug, Clone, PartialEq)]
pub struct DexInfo {
    pub version: String,
    pub string_count: u32,
    pub type_count: u32,
    pub method_count: u32,
    pub class_count: u32,
}

pub fn parse_dex(data: &[u8]) -> Result<DexInfo, String> {
    if data.len() < 112 || &data[0..4] != b"dex\n" {
        return Err("bukan file DEX".into());
    }
    let version = String::from_utf8_lossy(&data[4..7]).into_owned();
    let u32at = |off: usize| u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
    Ok(DexInfo {
        version,
        string_count: u32at(56),
        type_count: u32at(64),
        method_count: u32at(88),
        class_count: u32at(96),
    })
}

// ---- Interpreter bytecode DEX mini: fondasi eksekusi aplikasi ----
/// Jalankan method DEX sederhana. Register file 16 x i32.
/// Opcode yang didukung: nop, move, const/4, const/16, const,
/// add-int, sub-int, mul-int, add-int/lit8, if-eq, if-ne, goto, return, return-void.
pub fn run_dex_method(code: &[u16]) -> Result<Option<i32>, String> {
    let mut regs = [0i32; 16];
    let mut pc: usize = 0;
    let mut steps = 0u64;
    loop {
        steps += 1;
        if steps > 1_000_000 {
            return Err("batas langkah DEX tercapai".into());
        }
        let insn = *code.get(pc).ok_or("pc DEX keluar dari method")?;
        let op = (insn & 0xFF) as u8;
        let a = ((insn >> 8) & 0xF) as usize;
        let b = ((insn >> 12) & 0xF) as usize;
        match op {
            0x00 => pc += 1,                                     // nop
            0x01 => { regs[a] = regs[b]; pc += 1; }              // move
            0x12 => {                                            // const/4
                let v = ((insn >> 12) & 0xF) as i32;
                regs[a] = if v & 8 != 0 { v - 16 } else { v };
                pc += 1;
            }
            0x13 => {                                            // const/16
                let v = *code.get(pc + 1).ok_or("const/16 terpotong")? as i16;
                regs[a] = v as i32;
                pc += 2;
            }
            0x14 => {                                            // const
                let lo = *code.get(pc + 1).ok_or("const terpotong")? as u32;
                let hi = *code.get(pc + 2).ok_or("const terpotong")? as u32;
                regs[a] = ((hi << 16) | lo) as i32;
                pc += 3;
            }
            0x90..=0x97 => {                              // add/sub/mul/div/rem/and/or/xor-int
                let c = *code.get(pc + 1).ok_or("aritmetika terpotong")?;
                let (rb, rc) = ((c & 0xFF) as usize, (c >> 8) as usize);
                regs[a] = match op {
                    0x90 => regs[rb].wrapping_add(regs[rc]),
                    0x91 => regs[rb].wrapping_sub(regs[rc]),
                    0x92 => regs[rb].wrapping_mul(regs[rc]),
                    0x93 => if regs[rc]==0 { return Err("pembagian nol DEX".into()) } else { regs[rb]/regs[rc] },
                    0x94 => if regs[rc]==0 { return Err("pembagian nol DEX".into()) } else { regs[rb]%regs[rc] },
                    0x95 => regs[rb] & regs[rc],
                    0x96 => regs[rb] | regs[rc],
                    _ => regs[rb] ^ regs[rc],
                };
                pc += 2;
            }
            0xD8 => {                                            // add-int/lit8
                let c = *code.get(pc + 1).ok_or("lit8 terpotong")?;
                let rb = (c & 0xFF) as usize;
                let lit = (c >> 8) as u8 as i8 as i32;
                regs[a] = regs[rb].wrapping_add(lit);
                pc += 2;
            }
            0x32..=0x37 => {                                     // if-eq/ne/lt/ge/gt/le
                let off = *code.get(pc + 1).ok_or("if terpotong")? as i16 as i32;
                let take = match op { 0x32=>regs[a]==regs[b], 0x33=>regs[a]!=regs[b], 0x34=>regs[a]<regs[b], 0x35=>regs[a]>=regs[b], 0x36=>regs[a]>regs[b], _=>regs[a]<=regs[b] };
                if take {
                    pc = (pc as i32 + off) as usize;
                } else {
                    pc += 2;
                }
            }
            0x28 => {                                            // goto
                let off = ((insn >> 8) & 0xFF) as u8 as i8 as i32;
                pc = (pc as i32 + off) as usize;
            }
            0x0F => return Ok(Some(regs[a])),                    // return
            0x0E => return Ok(None),                             // return-void
            _ => return Err(format!("opcode DEX 0x{op:02x} belum didukung")),
        }
    }
}

// ---- Pemanggilan method DEX: invoke-static + move-result ----
/// Jalankan program DEX berisi beberapa method. Method 0 adalah entry.
/// invoke-static {vC}, method@idx memakai format 35c sederhana versi Clarissa:
/// kata pertama 0x1071 | (reg<<8), kata kedua indeks method tujuan.
/// move-result vA = 0x0A | (vA<<8).
pub fn run_dex_program(methods: &[&[u16]], entry: usize, depth: usize) -> Result<Option<i32>, String> {
    if depth > 64 {
        return Err("rekursi DEX terlalu dalam".into());
    }
    let code = methods.get(entry).ok_or("method DEX tidak ditemukan")?;
    let mut regs = [0i32; 16];
    let mut result: Option<i32> = None;
    let mut pc: usize = 0;
    let mut steps = 0u64;
    loop {
        steps += 1;
        if steps > 1_000_000 {
            return Err("batas langkah DEX tercapai".into());
        }
        let insn = *code.get(pc).ok_or("pc DEX keluar dari method")?;
        let op = (insn & 0xFF) as u8;
        let a = ((insn >> 8) & 0xF) as usize;
        let b = ((insn >> 12) & 0xF) as usize;
        match op {
            0x71 => {
                // invoke-static {vA}, method@idx
                let idx = *code.get(pc + 1).ok_or("invoke terpotong")? as usize;
                let arg = regs[a];
                // Method tujuan menerima argumen di v0 lewat salinan register:
                // jalankan dengan trik const tidak bisa, jadi pakai jalur khusus
                // bila method tujuan membaca v0: kita simpan argumen global.
                result = run_dex_method_with_arg(methods, idx, arg, depth + 1)?;
                pc += 2;
            }
            0x0A => {
                regs[a] = result.unwrap_or(0);
                pc += 1;
            }
            _ => {
                // Delegasikan satu instruksi ke interpreter dasar dengan
                // menjalankan sisa method sebagai potongan: untuk kesederhanaan
                // prototipe, instruksi non-invoke dieksekusi inline di sini.
                match op {
                    0x00 => pc += 1,
                    0x01 => { regs[a] = regs[b]; pc += 1; }
                    0x12 => {
                        let v = ((insn >> 12) & 0xF) as i32;
                        regs[a] = if v & 8 != 0 { v - 16 } else { v };
                        pc += 1;
                    }
                    0x13 => {
                        regs[a] = *code.get(pc + 1).ok_or("const/16 terpotong")? as i16 as i32;
                        pc += 2;
                    }
                    0x90 | 0x91 | 0x92 => {
                        let c = *code.get(pc + 1).ok_or("aritmetika terpotong")?;
                        let (rb, rc) = ((c & 0xFF) as usize, (c >> 8) as usize);
                        regs[a] = match op {
                            0x90 => regs[rb].wrapping_add(regs[rc]),
                            0x91 => regs[rb].wrapping_sub(regs[rc]),
                            _ => regs[rb].wrapping_mul(regs[rc]),
                        };
                        pc += 2;
                    }
                    0xD8 => {
                        let c = *code.get(pc + 1).ok_or("lit8 terpotong")?;
                        regs[a] = regs[(c & 0xFF) as usize].wrapping_add((c >> 8) as u8 as i8 as i32);
                        pc += 2;
                    }
                    0x32 | 0x33 => {
                        let off = *code.get(pc + 1).ok_or("if terpotong")? as i16 as i32;
                        let eq = regs[a] == regs[b];
                        if (op == 0x32) == eq { pc = (pc as i32 + off) as usize; } else { pc += 2; }
                    }
                    0x28 => {
                        let off = ((insn >> 8) & 0xFF) as u8 as i8 as i32;
                        pc = (pc as i32 + off) as usize;
                    }
                    0x0F => return Ok(Some(regs[a])),
                    0x0E => return Ok(None),
                    _ => return Err(format!("opcode DEX 0x{op:02x} belum didukung")),
                }
            }
        }
    }
}

fn run_dex_method_with_arg(methods: &[&[u16]], idx: usize, arg: i32, depth: usize) -> Result<Option<i32>, String> {
    // Sisipkan const v0, arg di depan method tujuan (const/16 bila muat,
    // selain itu const 32-bit), lalu jalankan sebagai program.
    let target = methods.get(idx).ok_or("method tujuan tidak ditemukan")?;
    let mut wrapped: Vec<u16> = Vec::new();
    if arg >= -32768 && arg <= 32767 {
        wrapped.push(0x0013);
        wrapped.push(arg as i16 as u16);
    } else {
        wrapped.push(0x0014);
        wrapped.push((arg as u32 & 0xFFFF) as u16);
        wrapped.push((arg as u32 >> 16) as u16);
    }
    // Geser target lompatan relatif tidak diperlukan: offset if/goto relatif
    // terhadap pc sendiri, dan sisipan hanya menggeser semuanya seragam.
    wrapped.extend_from_slice(target);
    let mut all: Vec<&[u16]> = methods.to_vec();
    all[idx] = &wrapped;
    // const 32-bit (0x14) belum ada di jalur program, tangani lewat interpreter dasar
    if !(arg >= -32768 && arg <= 32767) {
        return run_dex_method(&wrapped);
    }
    run_dex_program(&all, idx, depth)
}

// ---- String pool + class loading DEX ----
fn read_uleb128(data: &[u8], mut off: usize) -> Result<(u32, usize), String> {
    let mut result: u32 = 0;
    let mut shift = 0;
    loop {
        let byte = *data.get(off).ok_or("uleb128 terpotong")?;
        off += 1;
        result |= ((byte & 0x7F) as u32) << shift;
        if byte & 0x80 == 0 {
            return Ok((result, off));
        }
        shift += 7;
        if shift >= 35 {
            return Err("uleb128 terlalu panjang".into());
        }
    }
}

pub fn dex_strings(data: &[u8]) -> Result<Vec<String>, String> {
    let info = parse_dex(data)?;
    let ids_off = u32::from_le_bytes(data[60..64].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    for i in 0..info.string_count as usize {
        let p = ids_off + i * 4;
        if p + 4 > data.len() {
            return Err("string_ids DEX rusak".into());
        }
        let str_off = u32::from_le_bytes(data[p..p + 4].try_into().unwrap()) as usize;
        let (_len, start) = read_uleb128(data, str_off)?;
        let mut end = start;
        while end < data.len() && data[end] != 0 {
            end += 1;
        }
        out.push(String::from_utf8_lossy(&data[start..end]).into_owned());
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
pub struct DexClass {
    pub class_idx: u32,
    pub superclass_idx: u32,
    pub source_file_idx: u32,
}

pub fn dex_classes(data: &[u8]) -> Result<Vec<DexClass>, String> {
    let info = parse_dex(data)?;
    let defs_off = u32::from_le_bytes(data[100..104].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    for i in 0..info.class_count as usize {
        let p = defs_off + i * 32;
        if p + 32 > data.len() {
            return Err("class_defs DEX rusak".into());
        }
        let u32at = |off: usize| u32::from_le_bytes(data[p + off..p + off + 4].try_into().unwrap());
        out.push(DexClass { class_idx: u32at(0), superclass_idx: u32at(8), source_file_idx: u32at(16) });
    }
    Ok(out)
}

// ---- Framework mini: Activity lifecycle + View (fondasi tampilan aplikasi) ----
#[derive(Debug, Clone, PartialEq)]
pub enum Lifecycle {
    Created,
    Started,
    Resumed,
    Paused,
    Stopped,
    Destroyed,
}

#[derive(Debug, Clone)]
pub struct TextView {
    pub text: String,
    pub size_sp: u32,
}

#[derive(Debug, Clone)]
pub struct Activity {
    pub name: String,
    pub state: Lifecycle,
    pub views: Vec<TextView>,
    pub log: Vec<String>,
}

impl Activity {
    pub fn new(name: &str) -> Self {
        Activity { name: name.into(), state: Lifecycle::Created, views: Vec::new(), log: vec![format!("{name}.onCreate()")] }
    }
    pub fn start(&mut self) {
        self.state = Lifecycle::Started;
        self.log.push(format!("{}.onStart()", self.name));
    }
    pub fn resume(&mut self) {
        self.state = Lifecycle::Resumed;
        self.log.push(format!("{}.onResume()", self.name));
    }
    pub fn pause(&mut self) {
        self.state = Lifecycle::Paused;
        self.log.push(format!("{}.onPause()", self.name));
    }
    pub fn stop(&mut self) {
        self.state = Lifecycle::Stopped;
        self.log.push(format!("{}.onStop()", self.name));
    }
    pub fn destroy(&mut self) {
        self.state = Lifecycle::Destroyed;
        self.log.push(format!("{}.onDestroy()", self.name));
    }
    pub fn set_content(&mut self, views: Vec<TextView>) {
        self.views = views;
    }
    /// Render tampilan jadi teks, pengganti SurfaceFlinger tahap awal.
    pub fn render(&self) -> String {
        let mut out = format!("[{} · {:?}]\n", self.name, self.state);
        for v in &self.views {
            out.push_str(&format!("  ({}) {}\n", v.size_sp, v.text));
        }
        out
    }
}

pub fn demo_activity() -> String {
    let mut act = Activity::new("MainActivity");
    act.set_content(vec![
        TextView { text: "Halo dari Clarissa OS".into(), size_sp: 24 },
        TextView { text: "Activity dan View pertama yang jalan di framework Rust.".into(), size_sp: 14 },
    ]);
    act.start();
    act.resume();
    let mut out = act.render();
    act.pause();
    act.stop();
    act.destroy();
    out.push_str(&act.log.join("\n"));
    out.push('\n');
    out
}

// ---- Binder mini: IPC aplikasi <-> layanan sistem (fondasi Android) ----
// Di Android asli, aplikasi tidak memanggil PackageManager/ActivityManager
// secara langsung: mereka mengirim Parcel lewat Binder ke proses system_server.
// Versi mini ini meniru bentuknya persis secukupnya buat Clarissa: Parcel
// (marshalling), ServiceManager (daftar layanan + handle), transact(code),
// dan interface token yang dicek di awal tiap transaksi. Semua satu proses
// dan tanpa dependensi, jadi tetap ringan; batas proses/keamanan kernel
// Binder asli belum ditiru.
use std::collections::BTreeMap;

pub const BINDER_CONTEXT_MANAGER_HANDLE: u32 = 0;
/// Kode transaksi khusus Binder untuk menanyakan descriptor antarmuka.
pub const INTERFACE_TRANSACTION: u32 = 0x5f4e_5446; // '_NTF'
/// Kode transaksi khusus Binder untuk ping.
pub const PING_TRANSACTION: u32 = 0x5f50_4e47; // '_PNG'

/// Parcel: buffer marshalling ala android.os.Parcel. Semua nilai ditulis
/// little-endian dan disejajarkan ke batas 4 byte.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Parcel {
    data: Vec<u8>,
    pos: usize,
}

impl Parcel {
    pub fn new() -> Self {
        Parcel { data: Vec::new(), pos: 0 }
    }
    pub fn from_bytes(data: Vec<u8>) -> Self {
        Parcel { data, pos: 0 }
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }
    pub fn data_size(&self) -> usize {
        self.data.len()
    }
    pub fn data_position(&self) -> usize {
        self.pos
    }
    pub fn set_data_position(&mut self, pos: usize) {
        self.pos = pos.min(self.data.len());
    }
    fn pad4(&mut self) {
        while self.data.len() % 4 != 0 {
            self.data.push(0);
        }
    }
    fn skip_pad4(&mut self) {
        self.pos = (self.pos + 3) & !3;
    }
    pub fn write_i32(&mut self, v: i32) {
        self.data.extend_from_slice(&v.to_le_bytes());
    }
    pub fn read_i32(&mut self) -> Result<i32, String> {
        if self.pos + 4 > self.data.len() {
            return Err("Parcel habis saat membaca i32".into());
        }
        let v = i32::from_le_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }
    pub fn write_i64(&mut self, v: i64) {
        // Android menyejajarkan i64 ke 8 byte di Parcel 64-bit.
        while self.data.len() % 8 != 0 {
            self.data.push(0);
        }
        self.data.extend_from_slice(&v.to_le_bytes());
    }
    pub fn read_i64(&mut self) -> Result<i64, String> {
        self.pos = (self.pos + 7) & !7;
        if self.pos + 8 > self.data.len() {
            return Err("Parcel habis saat membaca i64".into());
        }
        let v = i64::from_le_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }
    pub fn write_bool(&mut self, v: bool) {
        self.write_i32(if v { 1 } else { 0 });
    }
    pub fn read_bool(&mut self) -> Result<bool, String> {
        Ok(self.read_i32()? != 0)
    }
    pub fn write_string(&mut self, s: &str) {
        self.write_i32(s.len() as i32);
        self.data.extend_from_slice(s.as_bytes());
        self.pad4();
    }
    pub fn read_string(&mut self) -> Result<String, String> {
        let len = self.read_i32()?;
        if len < 0 {
            return Err("panjang string Parcel negatif".into());
        }
        let len = len as usize;
        if self.pos + len > self.data.len() {
            return Err("string Parcel terpotong".into());
        }
        let s = String::from_utf8_lossy(&self.data[self.pos..self.pos + len]).into_owned();
        self.pos += len;
        self.skip_pad4();
        Ok(s)
    }
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_i32(bytes.len() as i32);
        self.data.extend_from_slice(bytes);
        self.pad4();
    }
    pub fn read_bytes(&mut self) -> Result<Vec<u8>, String> {
        let len = self.read_i32()?;
        if len < 0 {
            return Err("panjang byte Parcel negatif".into());
        }
        let len = len as usize;
        if self.pos + len > self.data.len() {
            return Err("byte Parcel terpotong".into());
        }
        let out = self.data[self.pos..self.pos + len].to_vec();
        self.pos += len;
        self.skip_pad4();
        Ok(out)
    }
    /// Token antarmuka wajib di awal Parcel, persis writeInterfaceToken Android.
    pub fn write_interface_token(&mut self, descriptor: &str) {
        self.write_string(descriptor);
    }
    pub fn enforce_interface(&mut self, descriptor: &str) -> Result<(), String> {
        let token = self.read_string()?;
        if token != descriptor {
            return Err(format!("interface token salah: {token}, harusnya {descriptor}"));
        }
        Ok(())
    }
}

/// Layanan sistem yang bisa dipanggil lewat Binder.
pub trait BinderService {
    fn descriptor(&self) -> &'static str;
    fn on_transact(&mut self, code: u32, data: &mut Parcel, reply: &mut Parcel) -> Result<(), String>;
}

/// ServiceManager + driver Binder mini: layanan didaftarkan dengan nama,
/// klien memegang handle (u32) lalu transact dengan kode + Parcel.
pub struct BinderDriver {
    services: BTreeMap<u32, Box<dyn BinderService>>,
    names: BTreeMap<String, u32>,
    next_handle: u32,
}

impl Default for BinderDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl BinderDriver {
    pub fn new() -> Self {
        BinderDriver { services: BTreeMap::new(), names: BTreeMap::new(), next_handle: 1 }
    }
    pub fn add_service(&mut self, name: &str, service: Box<dyn BinderService>) -> Result<u32, String> {
        if self.names.contains_key(name) {
            return Err(format!("layanan {name} sudah terdaftar"));
        }
        let handle = self.next_handle;
        self.next_handle += 1;
        self.services.insert(handle, service);
        self.names.insert(name.to_string(), handle);
        Ok(handle)
    }
    pub fn get_service(&self, name: &str) -> Option<u32> {
        self.names.get(name).copied()
    }
    pub fn list_services(&self) -> Vec<String> {
        self.names.keys().cloned().collect()
    }
    pub fn transact(&mut self, handle: u32, code: u32, mut data: Parcel) -> Result<Parcel, String> {
        let service = self
            .services
            .get_mut(&handle)
            .ok_or_else(|| format!("handle Binder {handle} tidak dikenal"))?;
        let mut reply = Parcel::new();
        match code {
            INTERFACE_TRANSACTION => {
                reply.write_string(service.descriptor());
                Ok(reply)
            }
            PING_TRANSACTION => {
                reply.write_i32(1);
                Ok(reply)
            }
            _ => {
                service.on_transact(code, &mut data, &mut reply)?;
                Ok(reply)
            }
        }
    }
    pub fn transact_by_name(&mut self, name: &str, code: u32, data: Parcel) -> Result<Parcel, String> {
        let handle = self.get_service(name).ok_or_else(|| format!("layanan {name} tidak ditemukan"))?;
        self.transact(handle, code, data)
    }
}

// ---- PackageManager di atas Binder: jalur pasang/daftar aplikasi ----
pub const PACKAGE_MANAGER_DESCRIPTOR: &str = "android.content.pm.IPackageManager";
pub const PM_INSTALL_PACKAGE: u32 = 1;
pub const PM_LIST_PACKAGES: u32 = 2;
pub const PM_GET_PACKAGE: u32 = 3;

#[derive(Debug, Clone, PartialEq)]
pub struct InstalledPackage {
    pub name: String,
    pub version_code: i32,
    pub size_bytes: i64,
}

#[derive(Debug, Default)]
pub struct PackageManagerService {
    packages: BTreeMap<String, InstalledPackage>,
}

impl PackageManagerService {
    pub fn new() -> Self {
        PackageManagerService { packages: BTreeMap::new() }
    }
    pub fn installed(&self) -> Vec<InstalledPackage> {
        self.packages.values().cloned().collect()
    }
}

impl BinderService for PackageManagerService {
    fn descriptor(&self) -> &'static str {
        PACKAGE_MANAGER_DESCRIPTOR
    }
    fn on_transact(&mut self, code: u32, data: &mut Parcel, reply: &mut Parcel) -> Result<(), String> {
        data.enforce_interface(PACKAGE_MANAGER_DESCRIPTOR)?;
        match code {
            PM_INSTALL_PACKAGE => {
                let name = data.read_string()?;
                let version_code = data.read_i32()?;
                let size_bytes = data.read_i64()?;
                if name.is_empty() {
                    return Err("nama paket kosong".into());
                }
                let is_new = !self.packages.contains_key(&name);
                self.packages.insert(
                    name.clone(),
                    InstalledPackage { name: name.clone(), version_code, size_bytes },
                );
                reply.write_bool(is_new);
                reply.write_string(&name);
                Ok(())
            }
            PM_LIST_PACKAGES => {
                reply.write_i32(self.packages.len() as i32);
                for pkg in self.packages.values() {
                    reply.write_string(&pkg.name);
                    reply.write_i32(pkg.version_code);
                    reply.write_i64(pkg.size_bytes);
                }
                Ok(())
            }
            PM_GET_PACKAGE => {
                let name = data.read_string()?;
                match self.packages.get(&name) {
                    Some(pkg) => {
                        reply.write_bool(true);
                        reply.write_i32(pkg.version_code);
                        reply.write_i64(pkg.size_bytes);
                    }
                    None => reply.write_bool(false),
                }
                Ok(())
            }
            _ => Err(format!("kode transaksi PackageManager {code} tidak dikenal")),
        }
    }
}

/// System server mini: Binder + layanan bawaan yang sudah ada.
pub fn system_server() -> BinderDriver {
    let mut driver = BinderDriver::new();
    let _ = driver.add_service("package", Box::new(PackageManagerService::new()));
    driver
}

/// Demo ujung-ke-ujung: pasang paket lewat Binder, lalu daftar kembali.
pub fn demo_binder() -> Result<String, String> {
    let mut driver = system_server();
    let handle = driver.get_service("package").ok_or("layanan package hilang")?;
    let mut install = Parcel::new();
    install.write_interface_token(PACKAGE_MANAGER_DESCRIPTOR);
    install.write_string("com.contoh.halo");
    install.write_i32(1);
    install.write_i64(48 * 1024);
    let mut reply = driver.transact(handle, PM_INSTALL_PACKAGE, install)?;
    let is_new = reply.read_bool()?;
    let name = reply.read_string()?;

    let mut list = Parcel::new();
    list.write_interface_token(PACKAGE_MANAGER_DESCRIPTOR);
    let mut reply = driver.transact(handle, PM_LIST_PACKAGES, list)?;
    let count = reply.read_i32()?;
    let mut out = format!(
        "Binder mini jalan. Layanan: {}.\nPasang {name} lewat transact: {}.\nPaket terpasang: {count}\n",
        driver.list_services().join(", "),
        if is_new { "baru" } else { "perbarui" }
    );
    for _ in 0..count {
        let pkg = reply.read_string()?;
        let version = reply.read_i32()?;
        let size = reply.read_i64()?;
        out.push_str(&format!("  {pkg} v{version} ({} KB)\n", size / 1024));
    }
    Ok(out)
}

#[cfg(test)]
mod binder_tests {
    use super::*;

    #[test]
    fn parcel_roundtrip() {
        let mut p = Parcel::new();
        p.write_interface_token("android.test.IEcho");
        p.write_i32(-42);
        p.write_string("halo kak");
        p.write_i64(9_000_000_000);
        p.write_bytes(&[1, 2, 3, 4, 5]);
        p.write_bool(true);
        p.set_data_position(0);
        p.enforce_interface("android.test.IEcho").unwrap();
        assert_eq!(p.read_i32().unwrap(), -42);
        assert_eq!(p.read_string().unwrap(), "halo kak");
        assert_eq!(p.read_i64().unwrap(), 9_000_000_000);
        assert_eq!(p.read_bytes().unwrap(), vec![1, 2, 3, 4, 5]);
        assert!(p.read_bool().unwrap());
        // Token yang salah harus ditolak.
        let mut bad = Parcel::new();
        bad.write_interface_token("android.test.ILain");
        assert!(bad.enforce_interface("android.test.IEcho").is_err());
    }

    #[test]
    fn binder_package_manager() {
        let out = demo_binder().unwrap();
        assert!(out.contains("com.contoh.halo"));
        assert!(out.contains("Paket terpasang: 1"));

        let mut driver = system_server();
        let handle = driver.get_service("package").unwrap();
        // Ping + descriptor lewat kode transaksi khusus Binder.
        let mut reply = driver.transact(handle, PING_TRANSACTION, Parcel::new()).unwrap();
        assert_eq!(reply.read_i32().unwrap(), 1);
        let mut reply = driver.transact(handle, INTERFACE_TRANSACTION, Parcel::new()).unwrap();
        assert_eq!(reply.read_string().unwrap(), PACKAGE_MANAGER_DESCRIPTOR);
        // Paket yang belum terpasang: jawaban false, bukan error.
        let mut get = Parcel::new();
        get.write_interface_token(PACKAGE_MANAGER_DESCRIPTOR);
        get.write_string("com.belum.ada");
        let mut reply = driver.transact(handle, PM_GET_PACKAGE, get).unwrap();
        assert!(!reply.read_bool().unwrap());
        // Handle dan layanan tak dikenal harus error jelas.
        assert!(driver.transact(999, PING_TRANSACTION, Parcel::new()).is_err());
        assert!(driver.transact_by_name("tidak-ada", PING_TRANSACTION, Parcel::new()).is_err());
    }
}

// ---- Intent + ActivityManager mini ----
use std::collections::HashMap as IntentMap;

#[derive(Debug, Clone, PartialEq)]
pub struct ClarissaIntent {
    pub action: String,
    pub target: Option<String>,
    pub extras: IntentMap<String, String>,
}
impl ClarissaIntent {
    pub fn new(action: &str) -> Self { ClarissaIntent { action: action.into(), target: None, extras: IntentMap::new() } }
    pub fn to(mut self, target: &str) -> Self { self.target = Some(target.into()); self }
    pub fn put_extra(mut self, k: &str, v: &str) -> Self { self.extras.insert(k.into(), v.into()); self }
}

pub struct ActivityManager {
    pub stack: Vec<Activity>,
    pub log: Vec<String>,
}
impl ActivityManager {
    pub fn new() -> Self { ActivityManager { stack: Vec::new(), log: Vec::new() } }
    pub fn start_activity(&mut self, intent: &ClarissaIntent) -> Result<String, String> {
        let name = intent.target.clone().ok_or("intent implisit belum didukung")?;
        if let Some(top) = self.stack.last_mut() { top.pause(); }
        let mut act = Activity::new(&name);
        act.start(); act.resume();
        self.log.push(format!("startActivity {} aksi {}", name, intent.action));
        self.stack.push(act);
        Ok(name)
    }
    pub fn finish(&mut self) -> Option<String> {
        let mut act = self.stack.pop()?;
        act.pause(); act.stop(); act.destroy();
        if let Some(top) = self.stack.last_mut() { top.resume(); }
        Some(act.name)
    }
    pub fn top(&self) -> Option<&str> { self.stack.last().map(|a| a.name.as_str()) }
}

// ---- NotificationManager + ContentProvider mini ----
#[derive(Debug, Clone, PartialEq)]
pub struct Notification { pub id: u32, pub title: String, pub text: String }

pub struct NotificationManager { pub active: Vec<Notification>, next_id: u32 }
impl NotificationManager {
    pub fn new() -> Self { NotificationManager { active: Vec::new(), next_id: 1 } }
    pub fn notify(&mut self, title: &str, text: &str) -> u32 {
        let id = self.next_id; self.next_id += 1;
        self.active.push(Notification { id, title: title.into(), text: text.into() });
        id
    }
    pub fn cancel(&mut self, id: u32) { self.active.retain(|n| n.id != id); }
    pub fn cancel_all(&mut self) { self.active.clear(); }
}

pub struct ContentProvider {
    pub authority: String,
    rows: Vec<IntentMap<String, String>>,
}
impl ContentProvider {
    pub fn new(authority: &str) -> Self { ContentProvider { authority: authority.into(), rows: Vec::new() } }
    pub fn insert(&mut self, row: IntentMap<String, String>) -> String {
        self.rows.push(row);
        format!("content://{}/{}", self.authority, self.rows.len())
    }
    pub fn query(&self) -> &[IntentMap<String, String>] { &self.rows }
    pub fn delete(&mut self, index: usize) -> bool {
        if index < self.rows.len() { self.rows.remove(index); true } else { false }
    }
}

// ---- Class loading + method resolution DEX asli ----
// Jembatan parser -> interpreter: baca type_ids, method_ids, class_data
// (ULEB128) dan code_item dari classes.dex sungguhan, cari method pakai
// nama kelas + nama method, lalu jalankan. invoke-static memakai format
// 35c asli DEX (3 code unit), bukan format sederhana run_dex_program.
// Batas jujur: baru method static berargumen/return int, tanpa objek,
// tanpa method framework (mis. android.util.Log) — itu tahap berikutnya.
pub const DEX_ACC_STATIC: u32 = 0x0008;

#[derive(Debug, Clone, PartialEq)]
pub struct DexMethod {
    pub method_idx: u32,
    pub class: String,
    pub name: String,
    pub access_flags: u32,
    pub registers: u16,
    pub ins: u16,
    pub code: Vec<u16>,
}

fn dex_u16(data: &[u8], off: usize) -> Result<u16, String> {
    data.get(off..off + 2)
        .map(|s| u16::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| "DEX terpotong (u16)".into())
}

fn dex_u32(data: &[u8], off: usize) -> Result<u32, String> {
    data.get(off..off + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| "DEX terpotong (u32)".into())
}

/// Nama tipe dari type_idx, mis. "Lcom/contoh/Halo;".
fn dex_type_name(data: &[u8], strings: &[String], type_idx: u32) -> Result<String, String> {
    let type_ids_off = dex_u32(data, 68)? as usize;
    let descriptor_idx = dex_u32(data, type_ids_off + type_idx as usize * 4)?;
    strings
        .get(descriptor_idx as usize)
        .cloned()
        .ok_or_else(|| format!("type_idx {type_idx} di luar string pool"))
}

/// (kelas, nama) dari method_idx di tabel method_ids, termasuk method
/// eksternal/framework yang tidak punya code di DEX ini.
pub fn dex_method_ref(data: &[u8], method_idx: u32) -> Result<(String, String), String> {
    let info = parse_dex(data)?;
    if method_idx >= info.method_count {
        return Err(format!("method_idx {method_idx} di luar tabel method_ids"));
    }
    let strings = dex_strings(data)?;
    let method_ids_off = dex_u32(data, 92)? as usize;
    let p = method_ids_off + method_idx as usize * 8;
    let class_idx = dex_u16(data, p)? as u32;
    let name_idx = dex_u32(data, p + 4)?;
    let class = dex_type_name(data, &strings, class_idx)?;
    let name = strings
        .get(name_idx as usize)
        .cloned()
        .ok_or_else(|| "nama method di luar string pool".to_string())?;
    Ok((class, name))
}

/// Semua method yang terdefinisi di DEX ini (direct + virtual dari
/// class_data tiap class_def), lengkap dengan bytecode code_item-nya.
/// Method abstrak/native (code_off = 0) ikut terdaftar dengan code kosong.
pub fn dex_methods(data: &[u8]) -> Result<Vec<DexMethod>, String> {
    let info = parse_dex(data)?;
    let defs_off = dex_u32(data, 100)? as usize;
    let mut out = Vec::new();
    for i in 0..info.class_count as usize {
        let p = defs_off + i * 32;
        let class_data_off = dex_u32(data, p + 24)? as usize;
        if class_data_off == 0 {
            continue;
        }
        let mut off = class_data_off;
        let (static_fields, n) = read_uleb128(data, off)?;
        off = n;
        let (instance_fields, n) = read_uleb128(data, off)?;
        off = n;
        let (direct_methods, n) = read_uleb128(data, off)?;
        off = n;
        let (virtual_methods, n) = read_uleb128(data, off)?;
        off = n;
        for _ in 0..static_fields + instance_fields {
            let (_, n) = read_uleb128(data, off)?; // field_idx_diff
            off = n;
            let (_, n) = read_uleb128(data, off)?; // access_flags
            off = n;
        }
        // direct_methods lalu virtual_methods; method_idx_diff
        // diakumulasi ulang dari 0 di tiap daftar.
        for count in [direct_methods, virtual_methods] {
            let mut method_idx: u32 = 0;
            for _ in 0..count {
                let (diff, n) = read_uleb128(data, off)?;
                off = n;
                method_idx += diff;
                let (access_flags, n) = read_uleb128(data, off)?;
                off = n;
                let (code_off, n) = read_uleb128(data, off)?;
                off = n;
                let (class, name) = dex_method_ref(data, method_idx)?;
                let (registers, ins, code) = if code_off == 0 {
                    (0, 0, Vec::new())
                } else {
                    let c = code_off as usize;
                    let registers = dex_u16(data, c)?;
                    let ins = dex_u16(data, c + 2)?;
                    let insns_size = dex_u32(data, c + 12)? as usize;
                    let mut code = Vec::with_capacity(insns_size);
                    for k in 0..insns_size {
                        code.push(dex_u16(data, c + 16 + k * 2)?);
                    }
                    (registers, ins, code)
                };
                out.push(DexMethod {
                    method_idx,
                    class,
                    name,
                    access_flags,
                    registers,
                    ins,
                    code,
                });
            }
        }
    }
    Ok(out)
}

/// Cari method terdefinisi pakai descriptor kelas + nama, mis.
/// dex_resolve_method(dex, "Lcom/contoh/Halo;", "hitung").
pub fn dex_resolve_method(data: &[u8], class: &str, name: &str) -> Result<DexMethod, String> {
    dex_methods(data)?
        .into_iter()
        .find(|m| m.class == class && m.name == name)
        .ok_or_else(|| format!("method {class}->{name} tidak terdefinisi di DEX ini"))
}

/// Jalankan method static dari classes.dex asli. Argumen int ditaruh di
/// register parameter terakhir sesuai konvensi DEX (registers - ins).
pub fn dex_run_static(
    data: &[u8],
    class: &str,
    name: &str,
    args: &[i32],
) -> Result<Option<i32>, String> {
    let methods = dex_methods(data)?;
    let entry = methods
        .iter()
        .find(|m| m.class == class && m.name == name)
        .ok_or_else(|| format!("method {class}->{name} tidak terdefinisi di DEX ini"))?
        .clone();
    if entry.access_flags & DEX_ACC_STATIC == 0 {
        return Err(format!("{class}->{name} bukan method static"));
    }
    dex_exec(data, &methods, &entry, args, 0)
}

fn dex_exec(
    data: &[u8],
    methods: &[DexMethod],
    method: &DexMethod,
    args: &[i32],
    depth: usize,
) -> Result<Option<i32>, String> {
    if depth > 64 {
        return Err("rekursi DEX terlalu dalam".into());
    }
    if method.code.is_empty() {
        return Err(format!(
            "method {}->{} tidak punya bytecode (abstrak/native)",
            method.class, method.name
        ));
    }
    if args.len() > method.ins as usize {
        return Err(format!(
            "{}->{} menerima {} register parameter, diberi {} argumen",
            method.class,
            method.name,
            method.ins,
            args.len()
        ));
    }
    let nregs = (method.registers as usize).max(method.ins as usize).max(1);
    let mut regs = vec![0i32; nregs];
    let param_base = nregs - method.ins as usize;
    for (i, arg) in args.iter().enumerate() {
        regs[param_base + i] = *arg;
    }
    let code = &method.code;
    let mut result: Option<i32> = None;
    let mut pc: usize = 0;
    let mut steps = 0u64;
    macro_rules! reg {
        ($i:expr) => {
            *regs
                .get($i)
                .ok_or_else(|| format!("register v{} di luar frame", $i))?
        };
    }
    macro_rules! set_reg {
        ($i:expr, $v:expr) => {
            match regs.get_mut($i) {
                Some(slot) => *slot = $v,
                None => return Err(format!("register v{} di luar frame", $i)),
            }
        };
    }
    loop {
        steps += 1;
        if steps > 1_000_000 {
            return Err("batas langkah DEX tercapai".into());
        }
        let insn = *code.get(pc).ok_or("pc DEX keluar dari method")?;
        let op = (insn & 0xFF) as u8;
        let a = ((insn >> 8) & 0xF) as usize;
        let b = ((insn >> 12) & 0xF) as usize;
        match op {
            0x00 => pc += 1, // nop
            0x01 => {
                let v = reg!(b);
                set_reg!(a, v);
                pc += 1;
            } // move
            0x0A => {
                set_reg!(a, result.unwrap_or(0));
                pc += 1;
            } // move-result
            0x0E => return Ok(None), // return-void
            0x0F => return Ok(Some(reg!(a))), // return
            0x12 => {
                let v = b as i32;
                set_reg!(a, if v & 8 != 0 { v - 16 } else { v });
                pc += 1;
            } // const/4
            0x13 => {
                let v = *code.get(pc + 1).ok_or("const/16 terpotong")? as i16 as i32;
                set_reg!(a, v);
                pc += 2;
            }
            0x14 => {
                let lo = *code.get(pc + 1).ok_or("const terpotong")? as u32;
                let hi = *code.get(pc + 2).ok_or("const terpotong")? as u32;
                set_reg!(a, ((hi << 16) | lo) as i32);
                pc += 3;
            }
            0x28 => {
                let off = ((insn >> 8) & 0xFF) as u8 as i8 as i32;
                pc = (pc as i32 + off) as usize;
            } // goto
            0x32..=0x37 => {
                let off = *code.get(pc + 1).ok_or("if terpotong")? as i16 as i32;
                let (x, y) = (reg!(a), reg!(b));
                let take = match op {
                    0x32 => x == y,
                    0x33 => x != y,
                    0x34 => x < y,
                    0x35 => x >= y,
                    0x36 => x > y,
                    _ => x <= y,
                };
                pc = if take { (pc as i32 + off) as usize } else { pc + 2 };
            }
            0x71 | 0x77 => {
                // invoke-static {vC..vG}, method@idx (35c) /
                // invoke-static/range {vCCCC..}, method@idx (3rc)
                let method_idx = *code.get(pc + 1).ok_or("invoke terpotong")? as u32;
                let arg_regs: Vec<usize> = if op == 0x71 {
                    let count = a;
                    let regs_word = *code.get(pc + 2).ok_or("invoke terpotong")?;
                    let mut v: Vec<usize> = (0..4)
                        .map(|k| ((regs_word >> (k * 4)) & 0xF) as usize)
                        .collect();
                    v.push(b); // vG
                    v.truncate(count);
                    v
                } else {
                    let count = ((insn >> 8) & 0xFF) as usize;
                    let first = *code.get(pc + 2).ok_or("invoke terpotong")? as usize;
                    (0..count).map(|k| first + k).collect()
                };
                let mut call_args = Vec::with_capacity(arg_regs.len());
                for r in arg_regs {
                    call_args.push(reg!(r));
                }
                let target = methods
                    .iter()
                    .find(|m| m.method_idx == method_idx)
                    .ok_or_else(|| {
                        let (c, n) = dex_method_ref(data, method_idx)
                            .unwrap_or_else(|_| ("?".into(), "?".into()));
                        format!("method eksternal {c}->{n} belum ada framework-nya")
                    })?;
                if target.access_flags & DEX_ACC_STATIC == 0 {
                    return Err(format!(
                        "invoke-static ke {}->{} yang bukan static",
                        target.class, target.name
                    ));
                }
                result = dex_exec(data, methods, target, &call_args, depth + 1)?;
                pc += 3;
            }
            0x90..=0x97 => {
                let c = *code.get(pc + 1).ok_or("aritmetika terpotong")?;
                let (x, y) = (reg!((c & 0xFF) as usize), reg!((c >> 8) as usize));
                let v = match op {
                    0x90 => x.wrapping_add(y),
                    0x91 => x.wrapping_sub(y),
                    0x92 => x.wrapping_mul(y),
                    0x93 => {
                        if y == 0 {
                            return Err("pembagian nol DEX".into());
                        }
                        x / y
                    }
                    0x94 => {
                        if y == 0 {
                            return Err("pembagian nol DEX".into());
                        }
                        x % y
                    }
                    0x95 => x & y,
                    0x96 => x | y,
                    _ => x ^ y,
                };
                set_reg!(a, v);
                pc += 2;
            }
            0xB0..=0xB7 => {
                // add/sub/mul/div/rem/and/or/xor-int/2addr vA, vB
                let (x, y) = (reg!(a), reg!(b));
                let v = match op {
                    0xB0 => x.wrapping_add(y),
                    0xB1 => x.wrapping_sub(y),
                    0xB2 => x.wrapping_mul(y),
                    0xB3 => {
                        if y == 0 {
                            return Err("pembagian nol DEX".into());
                        }
                        x / y
                    }
                    0xB4 => {
                        if y == 0 {
                            return Err("pembagian nol DEX".into());
                        }
                        x % y
                    }
                    0xB5 => x & y,
                    0xB6 => x | y,
                    _ => x ^ y,
                };
                set_reg!(a, v);
                pc += 1;
            }
            0xD8 => {
                let c = *code.get(pc + 1).ok_or("lit8 terpotong")?;
                let v = reg!((c & 0xFF) as usize).wrapping_add((c >> 8) as u8 as i8 as i32);
                set_reg!(a, v);
                pc += 2;
            } // add-int/lit8
            _ => return Err(format!("opcode DEX 0x{op:02x} belum didukung")),
        }
    }
}

#[cfg(test)]
mod dex_class_loading_tests {
    use super::*;

    /// Bangun classes.dex minimal tapi sah secara struktur:
    /// Lcom/contoh/Halo; dengan static kuadrat(I)I dan hitung()I.
    /// hitung: const/16 v0, 71; invoke-static {v0}, kuadrat;
    ///         move-result v0; return v0  -> 5041
    /// kuadrat: mul-int v0, v1, v1; return v0 (param di v1)
    fn synthetic_dex() -> Vec<u8> {
        let strings = ["Lcom/contoh/Halo;", "I", "hitung", "kuadrat"];
        // Tata letak: header 112 | string_ids | type_ids | proto_ids |
        // method_ids | class_defs | data string | class_data | code_items
        let header = 112usize;
        let string_ids_off = header;
        let type_ids_off = string_ids_off + strings.len() * 4;
        let proto_ids_off = type_ids_off + 2 * 4; // tipe: Halo, I
        let method_ids_off = proto_ids_off + 12; // 1 proto
        let class_defs_off = method_ids_off + 2 * 8; // 2 method
        let mut data_off = class_defs_off + 32;
        let mut string_data_offs = Vec::new();
        for s in strings {
            string_data_offs.push(data_off);
            data_off += 1 + s.len() + 1; // uleb len + utf8 + NUL
        }
        let class_data_off = data_off;
        // class_data: 0 static, 0 instance, 2 direct, 0 virtual,
        // lalu per method: idx_diff, access (public static=0x9), code_off.
        // code_off belum tahu: hitung ukurannya dulu (uleb < 128 = 1 byte,
        // code_off bisa 2 byte; pakai padding biar pasti 2 byte).
        let code_hitung_off = class_data_off + 4 + 2 * (1 + 1 + 2);
        let code_kuadrat_off = code_hitung_off + 16 + 7 * 2;
        let total = code_kuadrat_off + 16 + 3 * 2;
        let mut dex = vec![0u8; total];
        let put32 = |dex: &mut Vec<u8>, off: usize, v: u32| {
            dex[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        let put16 = |dex: &mut Vec<u8>, off: usize, v: u16| {
            dex[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        dex[0..8].copy_from_slice(b"dex\n035\0");
        put32(&mut dex, 32, total as u32); // file_size
        put32(&mut dex, 36, 112); // header_size
        put32(&mut dex, 40, 0x1234_5678); // endian_tag
        put32(&mut dex, 56, strings.len() as u32);
        put32(&mut dex, 60, string_ids_off as u32);
        put32(&mut dex, 64, 2);
        put32(&mut dex, 68, type_ids_off as u32);
        put32(&mut dex, 72, 1);
        put32(&mut dex, 76, proto_ids_off as u32);
        put32(&mut dex, 88, 2);
        put32(&mut dex, 92, method_ids_off as u32);
        put32(&mut dex, 96, 1);
        put32(&mut dex, 100, class_defs_off as u32);
        for (i, off) in string_data_offs.iter().enumerate() {
            put32(&mut dex, string_ids_off + i * 4, *off as u32);
            dex[*off] = strings[i].len() as u8;
            dex[*off + 1..*off + 1 + strings[i].len()].copy_from_slice(strings[i].as_bytes());
        }
        put32(&mut dex, type_ids_off, 0); // tipe 0 = Lcom/contoh/Halo;
        put32(&mut dex, type_ids_off + 4, 1); // tipe 1 = I
        // proto 0: shorty "I"(1), return I(1), params 0
        put32(&mut dex, proto_ids_off, 1);
        put32(&mut dex, proto_ids_off + 4, 1);
        // method 0 = hitung (nama idx 2), method 1 = kuadrat (nama idx 3)
        put16(&mut dex, method_ids_off, 0);
        put16(&mut dex, method_ids_off + 2, 0);
        put32(&mut dex, method_ids_off + 4, 2);
        put16(&mut dex, method_ids_off + 8, 0);
        put16(&mut dex, method_ids_off + 10, 0);
        put32(&mut dex, method_ids_off + 12, 3);
        // class_def: class_idx 0, access public, superclass none,
        // class_data_off di +24
        put32(&mut dex, class_defs_off, 0);
        put32(&mut dex, class_defs_off + 4, 1);
        put32(&mut dex, class_defs_off + 8, u32::MAX);
        put32(&mut dex, class_defs_off + 16, u32::MAX);
        put32(&mut dex, class_defs_off + 24, class_data_off as u32);
        // class_data
        let mut p = class_data_off;
        for v in [0u8, 0, 2, 0] {
            dex[p] = v;
            p += 1;
        }
        let put_uleb = |dex: &mut Vec<u8>, p: &mut usize, mut v: u32| {
            loop {
                let mut byte = (v & 0x7F) as u8;
                v >>= 7;
                if v != 0 {
                    byte |= 0x80;
                }
                dex[*p] = byte;
                *p += 1;
                if v == 0 {
                    break;
                }
            }
        };
        put_uleb(&mut dex, &mut p, 0); // hitung idx_diff 0
        put_uleb(&mut dex, &mut p, 0x9);
        put_uleb(&mut dex, &mut p, code_hitung_off as u32);
        put_uleb(&mut dex, &mut p, 1); // kuadrat idx_diff 1
        put_uleb(&mut dex, &mut p, 0x9);
        put_uleb(&mut dex, &mut p, code_kuadrat_off as u32);
        assert_eq!(p, code_hitung_off);
        // code_item hitung: registers 2, ins 0, outs 1
        put16(&mut dex, code_hitung_off, 2);
        put16(&mut dex, code_hitung_off + 4, 1);
        put32(&mut dex, code_hitung_off + 12, 7);
        let hitung: [u16; 7] = [
            0x0013, 71, // const/16 v0, 71
            0x0171, 1, 0x0000, // invoke-static {v0}, method@1 (kuadrat)
            0x000A, // move-result v0
            0x000F, // return v0
        ];
        for (i, unit) in hitung.iter().enumerate() {
            put16(&mut dex, code_hitung_off + 16 + i * 2, *unit);
        }
        // code_item kuadrat: registers 2, ins 1 (param v1), outs 0
        put16(&mut dex, code_kuadrat_off, 2);
        put16(&mut dex, code_kuadrat_off + 2, 1);
        put32(&mut dex, code_kuadrat_off + 12, 3);
        let kuadrat: [u16; 3] = [0x0092, 0x0101, 0x000F]; // mul-int v0,v1,v1; return v0
        for (i, unit) in kuadrat.iter().enumerate() {
            put16(&mut dex, code_kuadrat_off + 16 + i * 2, *unit);
        }
        dex
    }

    #[test]
    fn dex_method_resolution_dan_run_static() {
        let dex = synthetic_dex();
        let methods = dex_methods(&dex).unwrap();
        assert_eq!(methods.len(), 2);
        assert_eq!(methods[0].class, "Lcom/contoh/Halo;");
        assert_eq!(methods[0].name, "hitung");
        assert_eq!(methods[1].name, "kuadrat");
        assert_eq!(methods[1].ins, 1);

        let m = dex_resolve_method(&dex, "Lcom/contoh/Halo;", "kuadrat").unwrap();
        assert_eq!(m.method_idx, 1);
        assert_eq!(m.access_flags & DEX_ACC_STATIC, DEX_ACC_STATIC);

        // Entry tanpa argumen memanggil kuadrat(71) lewat invoke-static 35c.
        assert_eq!(
            dex_run_static(&dex, "Lcom/contoh/Halo;", "hitung", &[]).unwrap(),
            Some(5041)
        );
        // Entry langsung dengan argumen: param masuk register terakhir.
        assert_eq!(
            dex_run_static(&dex, "Lcom/contoh/Halo;", "kuadrat", &[12]).unwrap(),
            Some(144)
        );
        // Method yang tidak ada: error jelas, bukan panik.
        assert!(dex_run_static(&dex, "Lcom/contoh/Halo;", "tidakAda", &[]).is_err());
        assert!(dex_resolve_method(&dex, "Lcom/lain/X;", "hitung").is_err());
        // Argumen kebanyakan ditolak.
        assert!(dex_run_static(&dex, "Lcom/contoh/Halo;", "kuadrat", &[1, 2]).is_err());
    }
}
