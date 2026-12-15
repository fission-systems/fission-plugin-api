#![allow(dead_code)]

use std::hint::black_box;
use std::io::{self, Write};
use std::time::Instant;

pub struct Sink;

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn time<T>(name: &str, iters: u64, mut f: impl FnMut() -> T) {
    let warmup = (iters / 10).max(1);
    for _ in 0..warmup {
        black_box(f());
    }
    let start = Instant::now();
    for _ in 0..iters {
        black_box(f());
    }
    let elapsed = start.elapsed();
    let ns = elapsed.as_nanos() as f64 / iters as f64;
    let per_sec = if elapsed.as_secs_f64() > 0.0 {
        iters as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    println!("{name:<44} {ns:>10.1} ns/op {per_sec:>14.0} ops/s ({iters} iters)");
}

pub fn time_scaled<T>(label: &str, items: usize, iters: u64, mut f: impl FnMut() -> T) {
    let warmup = (iters / 10).max(1);
    for _ in 0..warmup {
        black_box(f());
    }
    let start = Instant::now();
    for _ in 0..iters {
        black_box(f());
    }
    let elapsed = start.elapsed();
    let ns = elapsed.as_nanos() as f64 / iters as f64;
    let per_item = ns / items.max(1) as f64;
    println!("{label:<28} n={items:<6} {ns:>10.1} ns/op {per_item:>9.2} ns/item ({iters} iters)");
}
