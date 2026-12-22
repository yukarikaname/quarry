//! Small deterministic scoped-thread parallel map for independent binary files.

use crate::error::{QuarryError, Result};

pub fn try_map<T: Sync, R: Send>(
    items: &[T],
    function: impl Fn(&T) -> Result<R> + Sync,
) -> Result<Vec<R>> {
    if std::env::var_os("QUARRY_SEQUENTIAL").is_some() {
        return items.iter().map(function).collect();
    }
    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(items.len());
    if threads <= 1 || items.len() < 4 {
        return items.iter().map(function).collect();
    }
    // One task per item while the fan-out stays modest: binaries vary
    // wildly in size, so the OS scheduler balances better than fixed
    // contiguous chunks (16 DEX files over 12 threads must not degrade
    // to 8 lanes of 2 serial files each).
    let chunk_size = if items.len() <= 4 * threads {
        1
    } else {
        items.len().div_ceil(threads)
    };
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in items.chunks(chunk_size) {
            let function = &function;
            handles
                .push(scope.spawn(move || chunk.iter().map(function).collect::<Result<Vec<_>>>()));
        }
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .map_err(|_| QuarryError("parallel parser worker panicked".into()))
            })
            .collect::<Result<Vec<_>>>()
    })?;
    let results = results.into_iter().collect::<Result<Vec<_>>>()?;
    Ok(results.into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_input_order_and_errors() {
        let values = (0..100).collect::<Vec<_>>();
        let output = try_map(&values, |value| Ok(value * value)).unwrap();
        assert_eq!(output, values.iter().map(|v| v * v).collect::<Vec<_>>());

        let error = try_map(&values, |value| {
            if *value == 17 {
                return Err(QuarryError("expected error".into()));
            }
            Ok(*value)
        });
        assert!(error.is_err());
    }
}
