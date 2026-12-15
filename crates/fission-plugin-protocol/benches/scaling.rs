mod common;

use fission_plugin_protocol::{address, Function};

fn functions_json(count: usize) -> Vec<u8> {
    let functions: Vec<Function> = (0..count)
        .map(|index| {
            Function::new(
                address(0x401000 + index as u64 * 0x10),
                format!("fn_{index}"),
                16,
            )
        })
        .collect();
    serde_json::to_vec(&functions).unwrap()
}

fn main() {
    for count in [10usize, 100, 1000, 5000] {
        let functions: Vec<Function> = (0..count)
            .map(|index| {
                Function::new(
                    address(0x401000 + index as u64 * 0x10),
                    format!("fn_{index}"),
                    16,
                )
            })
            .collect();
        let encoded = functions_json(count);
        let iters = match count {
            0..=100 => 1000,
            101..=1000 => 100,
            _ => 20,
        };
        common::time_scaled("serialize functions.list", count, iters, || {
            serde_json::to_vec(&functions).unwrap()
        });
        common::time_scaled("deserialize functions.list", count, iters, || {
            serde_json::from_slice::<Vec<Function>>(&encoded).unwrap()
        });
    }
}
