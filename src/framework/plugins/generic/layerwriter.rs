//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::io::Write;
use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::{Configuration, Context};
use crate::framework::layers::{DataLayer, LayerContainer};
use crate::framework::plugins::{Plugin, Requirement, RequirementKind};
use crate::framework::renderers::{Column, TreeGrid, Value};

/// Runs the automagics and writes out the primary layer produced by the
/// stacker.
pub struct LayerWriter;

/// Copy in blocks rather than reading a whole image into memory.
const DEFAULT_BLOCK_SIZE: usize = 0x500000;

impl Plugin for LayerWriter {
    fn name(&self) -> &'static str {
        "layerwriter.LayerWriter"
    }

    fn description(&self) -> &'static str {
        "Runs the automagics and writes out the primary layer produced by the stacker."
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![
            Requirement::new(
                "primary",
                "Memory layer for the kernel",
                RequirementKind::TranslationLayer,
            ),
            Requirement::new(
                "block_size",
                "Size of blocks to copy over",
                RequirementKind::Int,
            )
            .with_default(crate::framework::context::ConfigValue::Int(
                DEFAULT_BLOCK_SIZE as i64,
            )),
            Requirement::new("list", "List available layers", RequirementKind::Bool)
                .with_default(crate::framework::context::ConfigValue::Bool(false)),
            Requirement::new(
                "layers",
                "Names of layers to write (defaults to the highest non-mapped layer)",
                RequirementKind::List(Box::new(RequirementKind::String)),
            ),
        ]
    }

    fn needs_kernel(&self) -> bool {
        // The layer this writes out is the one the kernel's paging describes,
        // so the whole stack has to be built before it can be named.
        true
    }

    fn columns(&self) -> Vec<Column> {
        // The listing and the writing report different things entirely.
        vec![Column::string("Status")]
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        if config.get_bool("list").unwrap_or(false) {
            let mut grid = TreeGrid::new(vec![
                Column::string("Layer name"),
                Column::string("Layer type"),
            ]);
            for name in context.layers.names() {
                let Ok(layer) = context.layers.get(&name) else {
                    continue;
                };
                grid.push(0, vec![Value::string(name), Value::string(layer.kind())])?;
            }
            return Ok(grid);
        }

        let block_size = configured_block_size(config.get_int("block_size"))?;

        // Choose the most recently added layer that isn't virtual. Check the
        // layer exists and validate the output file.
        let requested: Vec<String> = config
            .get("layers")
            .and_then(|value| {
                value.as_list().map(|list| {
                    list.iter()
                        .filter_map(|entry| entry.as_str().map(str::to_string))
                        .collect::<Vec<String>>()
                })
            })
            .filter(|names| !names.is_empty())
            .unwrap_or_else(|| {
                context
                    .layers
                    .names()
                    .into_iter()
                    // A layer that maps another is a view of it, not a thing
                    // to write out.
                    .rfind(|name| {
                        context
                            .layers
                            .get(name)
                            .map(|layer| !layer.metadata().contains_key("mapped"))
                            .unwrap_or(false)
                    })
                    .into_iter()
                    .collect()
            });

        let mut grid = TreeGrid::new(self.columns());
        for name in requested {
            let layer = context.layers.get(&name)?;

            let output = write_layer(&context, layer.as_ref(), &format!("{name}.raw"), block_size)?;
            grid.push(
                0,
                vec![Value::string(format!("Layer has been written to {output}"))],
            )?;
        }
        Ok(grid)
    }
}

/// Copy a layer into an atomically reserved output file. Report its actual
/// filename only after the entire layer has been written successfully.
fn write_layer(
    context: &Arc<Context>,
    layer: &dyn DataLayer,
    preferred_name: &str,
    block_size: usize,
) -> Result<String> {
    let (output, mut file) = crate::framework::plugins::open_extracted(preferred_name)?;
    copy_layer(&context.layers, layer, &mut file, block_size).map_err(|error| {
        VolatilityError::Io(format!(
            "Layer '{}' could not be written completely to {output}: {error}",
            layer.name()
        ))
    })?;
    Ok(output)
}

fn configured_block_size(value: Option<i64>) -> Result<usize> {
    let value = value.unwrap_or(DEFAULT_BLOCK_SIZE as i64);
    usize::try_from(value)
        .ok()
        .filter(|&size| size > 0 && size <= isize::MAX as usize)
        .ok_or_else(|| {
            VolatilityError::PluginRequirement(format!(
                "block_size must be a positive addressable buffer size, got {value}"
            ))
        })
}

/// Copy into any writer so boundary and I/O failures can be checked without
/// changing the process-wide extraction directory.
fn copy_layer(
    layers: &LayerContainer,
    layer: &dyn DataLayer,
    output: &mut impl Write,
    block_size: usize,
) -> Result<()> {
    if block_size == 0 || block_size > isize::MAX as usize {
        return Err(VolatilityError::PluginRequirement(
            "block_size must be a positive addressable buffer size".to_string(),
        ));
    }
    // maximum_address is inclusive. A layer ending at zero contains one
    // address; a layer ending at u64::MAX cannot be represented as a file's
    // u64 byte length and must fail rather than wrapping the copy boundary.
    let end = layer.maximum_address().checked_add(1).ok_or_else(|| {
        VolatilityError::layer(layer.name(), "The layer is too large to write to a file")
    })?;
    let mut offset = 0u64;
    while offset < end {
        let length = (end - offset).min(block_size as u64) as usize;
        // Holes in the address space are written as zeros rather than ending
        // the copy.
        let data = layer.read(layers, offset, length, true)?;
        if data.len() != length {
            return Err(VolatilityError::layer(
                layer.name(),
                format!(
                    "Short read at {offset:#x}: expected {length} bytes, got {}",
                    data.len()
                ),
            ));
        }
        output.write_all(&data)?;
        offset += length as u64;
    }
    output.flush()?;
    Ok(())
}


