#[path = "../../kernel/src/elf_parse.rs"]
mod elf_parse;

use elf_parse::{parse, Segment};
use std::{
    env, fs,
    panic::{catch_unwind, AssertUnwindSafe},
    path::PathBuf,
};

const USER_BASE: u64 = 0x4000_0000_0000;
const USER_END: u64 = 0x4000_2000_0000;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn index(&mut self, upper: usize) -> usize {
        if upper == 0 { 0 } else { (self.next() as usize) % upper }
    }
}

fn put16(data: &mut [u8], at: usize, value: u16) {
    if let Some(dst) = data.get_mut(at..at.saturating_add(2)) {
        dst.copy_from_slice(&value.to_le_bytes());
    }
}

fn put32(data: &mut [u8], at: usize, value: u32) {
    if let Some(dst) = data.get_mut(at..at.saturating_add(4)) {
        dst.copy_from_slice(&value.to_le_bytes());
    }
}

fn put64(data: &mut [u8], at: usize, value: u64) {
    if let Some(dst) = data.get_mut(at..at.saturating_add(8)) {
        dst.copy_from_slice(&value.to_le_bytes());
    }
}

fn image(segments: &[(u64, u32)]) -> Vec<u8> {
    let phoff = 64usize;
    let dataoff = 0x1000usize;
    let mut data = vec![0u8; dataoff + segments.len() * 16];
    data[0..4].copy_from_slice(b"\x7fELF");
    data[4] = 2;
    data[5] = 1;
    data[6] = 1;
    put16(&mut data, 16, 2);
    put16(&mut data, 18, 62);
    put32(&mut data, 20, 1);
    put64(&mut data, 24, segments[0].0);
    put64(&mut data, 32, phoff as u64);
    put16(&mut data, 52, 64);
    put16(&mut data, 54, 56);
    put16(&mut data, 56, segments.len() as u16);

    for (index, (address, flags)) in segments.iter().enumerate() {
        let at = phoff + index * 56;
        put32(&mut data, at, 1);
        put32(&mut data, at + 4, *flags);
        put64(&mut data, at + 8, (dataoff + index * 16) as u64);
        put64(&mut data, at + 16, *address);
        put64(&mut data, at + 32, 16);
        put64(&mut data, at + 40, 4096);
        put64(&mut data, at + 48, 4096);
    }
    data
}

fn invariant_failure(data: &[u8], entry: u64, segments: &[Segment]) -> Option<String> {
    for (i, segment) in segments.iter().enumerate() {
        let Some(end) = segment.vaddr.checked_add(segment.memsz) else {
            return Some("segment address overflow".into());
        };
        let Some(file_end) = segment.file_offset.checked_add(segment.filesz) else {
            return Some("segment file range overflow".into());
        };
        if segment.vaddr < USER_BASE || end > USER_END {
            return Some("segment outside user bounds".into());
        }
        if file_end > data.len() as u64 {
            return Some("segment file range outside input".into());
        }
        if segment.writable && segment.executable {
            return Some("writable executable segment".into());
        }
        let page_start = segment.vaddr & !4095;
        let Some(page_end) = end.checked_add(4095).map(|v| v & !4095) else {
            return Some("rounded page range overflow".into());
        };
        for other in segments.iter().take(i) {
            let Some(other_end) = other.vaddr.checked_add(other.memsz) else {
                return Some("other segment address overflow".into());
            };
            let other_start_page = other.vaddr & !4095;
            let Some(other_end_page) = other_end.checked_add(4095).map(|v| v & !4095) else {
                return Some("other rounded page range overflow".into());
            };
            if page_start < other_end_page && other_start_page < page_end {
                return Some("overlapping segment page ranges".into());
            }
        }
        if segment.executable && entry >= segment.vaddr && entry < end {
            return None;
        }
    }
    Some("entry outside executable segment".into())
}

fn save_crash(iteration: u64, data: &[u8]) {
    let dir = PathBuf::from("fuzz/crashes");
    if let Err(error) = fs::create_dir_all(&dir) {
        eprintln!("could not create {}: {}", dir.display(), error);
        return;
    }
    if let Err(error) = fs::write(dir.join(format!("{}.bin", iteration)), data) {
        eprintln!("could not save crash input: {}", error);
    }
}

fn mutate(rng: &mut Rng, input: &mut Vec<u8>) {
    match rng.next() % 5 {
        0 => {
            if !input.is_empty() {
                let at = rng.index(input.len());
                if let Some(byte) = input.get_mut(at) {
                    *byte ^= 1u8 << (rng.next() % 8);
                }
            }
        }
        1 => {
            if !input.is_empty() {
                let at = rng.index(input.len());
                let value = [0, 0xff, 0x7f, 0x80][rng.index(4)];
                if let Some(byte) = input.get_mut(at) { *byte = value; }
            }
        }
        2 => {
            let fields = [16usize, 18, 24, 32, 54, 56, 64, 68, 72, 80, 88, 96, 104, 112];
            let at = fields[rng.index(fields.len())];
            let values = [0, u64::MAX, u64::MAX - 0xfff, USER_END, USER_BASE - 1, 1 << 63];
            put64(input, at, values[rng.index(values.len())]);
        }
        3 => {
            if !input.is_empty() {
                input.truncate(rng.index(input.len() + 1));
            }
        }
        _ => {
            let amount = rng.index(64);
            if input.len().checked_add(amount).is_some_and(|len| len < 1_000_000) {
                input.resize(input.len() + amount, [0, 0xff, 0x7f, 0x80][rng.index(4)]);
            }
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let iterations = args.get(1).and_then(|v| v.parse().ok()).unwrap_or(2_000_000u64);
    let seed = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(1u64);
    let mut rng = Rng(if seed == 0 { 1 } else { seed });
    let mut corpus = vec![
        image(&[(USER_BASE + 0x1000, 5)]),
        image(&[(USER_BASE + 0x1000, 5), (USER_BASE + 0x3000, 6)]),
        image(&[(USER_BASE + 0x1000, 4), (USER_BASE + 0x3000, 5), (USER_BASE + 0x5000, 4)]),
    ];
    for path in args.iter().skip(3) {
        match fs::read(path) {
            Ok(bytes) => corpus.push(bytes),
            Err(error) => eprintln!("could not read {}: {}", path, error),
        }
    }

    let mut accepted = 0u64;
    let mut rejected = 0u64;
    let mut crashes = 0u64;
    let mut violations = 0u64;

    for iteration in 0..iterations {
        let mut input = corpus[rng.index(corpus.len())].clone();
        let mutations = 1 + rng.index(8);
        for _ in 0..mutations { mutate(&mut rng, &mut input); }

        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut output = [Segment {
                vaddr: 0, memsz: 0, file_offset: 0, filesz: 0,
                writable: false, executable: false,
            }; 32];
            let parsed = parse(&input, USER_BASE, USER_END, &mut output);
            (parsed, output)
        }));

        match result {
            Err(_) => {
                crashes += 1;
                eprintln!("panic at iteration {}", iteration);
                save_crash(iteration, &input);
            }
            Ok((Err(_), _)) => rejected += 1,
            Ok((Ok((entry, count)), output)) => {
                accepted += 1;
                let checked = output.get(..count)
                    .and_then(|parts| invariant_failure(&input, entry, parts));
                if let Some(reason) = checked {
                    violations += 1;
                    eprintln!("invariant violation at iteration {}: {}", iteration, reason);
                    save_crash(iteration, &input);
                }
            }
        }

        let completed = iteration + 1;
        if completed % 250_000 == 0 {
            println!(
                "iterations={} accepted={} rejected={} crashes={} violations={}",
                completed, accepted, rejected, crashes, violations
            );
        }
    }

    println!(
        "iterations={} accepted={} rejected={} crashes={} violations={}",
        iterations, accepted, rejected, crashes, violations
    );
    if crashes != 0 || violations != 0 {
        std::process::exit(1);
    }
}
