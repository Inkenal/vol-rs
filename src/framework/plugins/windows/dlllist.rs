//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::sync::Arc;

use crate::error::Result;
use crate::framework::context::{Configuration, Context, Module};
use crate::framework::objects::Object;
use crate::framework::objects::utility::{unicode_string, walk_list};
use crate::framework::plugins::windows::{kernel_module, physical_layer};
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement};
use crate::framework::renderers::conversion::wintime_value;
use crate::framework::renderers::{Column, ColumnType, TreeGrid, Value};
use crate::framework::symbols::windows::WOW64_TABLE;

/// Lists the loaded DLLs in a particular windows memory image.
pub struct DllList;

impl Plugin for DllList {
    fn name(&self) -> &'static str {
        "windows.dlllist.DllList"
    }

    fn description(&self) -> &'static str {
        "Lists the loaded DLLs in a particular windows memory image."
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![
            Requirement::kernel(),
            Requirement::pid_filter("Process IDs to include (all other processes are excluded)"),
            Requirement::new(
                "offset",
                "Process offset in the physical address space",
                crate::framework::plugins::RequirementKind::Int,
            ),
            Requirement::new(
                "base",
                "Specify a base virtual address in process memory",
                crate::framework::plugins::RequirementKind::Int,
            ),
            Requirement::new(
                "name",
                "Specify a regular expression to match dll name(s)",
                crate::framework::plugins::RequirementKind::String,
            ),
            Requirement::new(
                "ignore-case",
                "Specify case insensitivity for the regular expression name matching",
                crate::framework::plugins::RequirementKind::Bool,
            )
            .with_default(crate::framework::context::ConfigValue::Bool(false)),
            Requirement::new(
                "dump",
                "Extract listed DLLs",
                crate::framework::plugins::RequirementKind::Bool,
            )
            .with_default(crate::framework::context::ConfigValue::Bool(false)),
        ]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::int("PID"),
            Column::string("Process"),
            Column::new("Base", ColumnType::UInt),
            Column::new("Size", ColumnType::UInt),
            Column::string("Name"),
            Column::string("Path"),
            Column::int("LoadCount"),
            Column::datetime("LoadTime"),
            Column::string("File output"),
        ]
    }

    fn timeline(
        &self,
        context: Arc<Context>,
        config: &Configuration,
    ) -> Option<crate::framework::plugins::Timeline> {
        Some(module_timeline(&self.run(context, config).ok()?))
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        let physical = physical_layer(config);
        let dump = config.get_bool("dump").unwrap_or(false);
        let wanted_base = config
            .get_int("base")
            .filter(|base| *base != 0)
            .map(|base| base as u64);
        // Check if a name regex was passed and apply it to only show matches.
        // If Base or Full Dll Name are invalid, move on, and if the regex does
        // not match either of them, move on.
        let pattern = match config.get_string("name") {
            Some(text) => {
                let text = if config.get_bool("ignore-case").unwrap_or(false) {
                    format!("(?i){text}")
                } else {
                    text
                };
                match regex::Regex::new(&text) {
                    Ok(pattern) => Some(pattern),
                    Err(error) => {
                        log::debug!("Error parsing regular expression: {error}");
                        return Ok(TreeGrid::new(self.columns()));
                    }
                }
            }
            None => None,
        };
        let mut grid = TreeGrid::new(self.columns());

        // LoadTime only applies to versions higher or equal to Window 7
        // (6.1 and higher). Which release this is comes from the shared user
        // data rather than from whether the symbols happen to describe the
        // member.
        let records_load_time =
            match crate::framework::plugins::windows::info::windows_version(&context, &kernel) {
                Some((major, minor)) => major > 6 || (major == 6 && minor >= 1),
                None => false,
            };

        // Upstream pulls the processes while the grid is being rendered, so a
        // failure in choosing them is reported under the header rather than
        // instead of it.
        let selected =
            match crate::framework::plugins::windows::selected_processes(&context, &kernel, config)
            {
                Ok(selected) => selected,
                Err(error) => {
                    grid.mark_failed(error);
                    return Ok(grid);
                }
            };

        for process in selected {
            let Ok(pid) = process.pid() else { continue };
            let name = process.image_file_name().unwrap_or_default();

            let Ok(layer) = process.address_space(&physical) else {
                continue;
            };
            let entries =
                load_order_modules(&context, &kernel, &process, &layer, "InLoadOrderModuleList");

            for entry in entries {
                // The short name is read first, and keeps its value even
                // where the full name cannot be read. A short name that
                // cannot be read leaves both unreported, since upstream never
                // reaches the full one in that case.
                let short = entry
                    .member("BaseDllName")
                    .and_then(|value| unicode_string(&value))
                    .ok();
                let full = match &short {
                    Some(_) => entry
                        .member("FullDllName")
                        .and_then(|value| unicode_string(&value))
                        .ok(),
                    None => None,
                };
                if let Some(pattern) = &pattern {
                    // A module whose names cannot be read cannot be matched.
                    let (Some(short), Some(full)) = (&short, &full) else {
                        continue;
                    };
                    if !pattern.is_match(short) && !pattern.is_match(full) {
                        continue;
                    }
                }
                if let Some(wanted) = wanted_base {
                    let base = entry
                        .member("DllBase")
                        .and_then(|base| base.pointer_value())
                        .unwrap_or(0);
                    if base != wanted {
                        continue;
                    }
                }

                let file_output = if dump {
                    let base = entry
                        .member("DllBase")
                        .and_then(|base| base.pointer_value());
                    match base {
                        Ok(base) => {
                            dump_ldr_entry(&context, &layer, &entry, base, &format!("pid.{pid}."))
                                .unwrap_or_else(|| "Error outputting file".to_string())
                        }
                        Err(_) => "Error outputting file".to_string(),
                    }
                } else {
                    "Disabled".to_string()
                };
                grid.push(
                    0,
                    vec![
                        Value::int(pid as i64),
                        Value::string(name.clone()),
                        entry
                            .member("DllBase")
                            .and_then(|base| base.pointer_value())
                            .map(Value::hex)
                            .unwrap_or_else(|_| Value::unreadable()),
                        entry
                            .member("SizeOfImage")
                            .and_then(|size| size.as_u64())
                            .map(Value::hex)
                            .unwrap_or_else(|_| Value::unreadable()),
                        match &short {
                            Some(short) => Value::string(short.clone()),
                            None => Value::unreadable(),
                        },
                        match &full {
                            Some(full) => Value::string(full.clone()),
                            None => Value::unreadable(),
                        },
                        module_load_count(&entry),
                        module_load_time(&entry, records_load_time),
                        Value::string(file_output),
                    ],
                )?;
            }
        }
        Ok(grid)
    }
}

/// The 16-bit loader count keeps its signed sentinel (-1) when it is pinned.
fn module_load_count(entry: &Object) -> Value {
    entry
        .member("LoadCount")
        .or_else(|_| entry.member("ObsoleteLoadCount"))
        .and_then(|value| value.as_u64())
        .map(|value| Value::int(value as u16 as i16 as i64))
        .unwrap_or_else(|_| Value::not_available())
}

/// Read the timestamp using the entry's architecture and release-specific type.
fn module_load_time(entry: &Object, records_load_time: bool) -> Value {
    if !records_load_time {
        return Value::not_applicable();
    }
    entry
        .member("LoadTime")
        .and_then(|load_time| {
            load_time
                .member("QuadPart")
                .or_else(|_| Ok(load_time.clone()))
        })
        .and_then(|value| value.as_u64())
        .map(wintime_value)
        .unwrap_or_else(|_| Value::unreadable())
}

/// A module's load count is not a timestamp: LoadTime is column seven.
fn module_timeline(grid: &TreeGrid) -> crate::framework::plugins::Timeline {
    use crate::framework::plugins::timeline_helpers::{is_time, number, text};
    use crate::framework::plugins::{TimeKind, Timeline};

    let mut timeline = Timeline::new();
    timeline.failed = grid.failure().is_some() || grid.aborted();
    for row in grid.rows() {
        let values = &row.values;
        if !is_time(&values[7]) {
            continue;
        }
        let description = format!(
            "DLL Load: Process {} {} Loaded {} ({}) Size {} Offset {}",
            number(&values[0]),
            text(&values[1]),
            text(&values[4]),
            text(&values[5]),
            number(&values[3]),
            number(&values[2])
        );
        timeline.push(description, TimeKind::Created, values[7].clone());
    }
    timeline
}

/// Windows 8 moved the 32-bit loader timestamp from 0x70 to 0x88.
/// The common list links and name fields retain their offsets.
fn wow64_module_type(version: Option<(u64, u64)>) -> &'static str {
    match version {
        Some((major, minor)) if major < 6 || (major == 6 && minor < 2) => {
            "wow64!_LDR_DATA_TABLE_ENTRY_WIN7"
        }
        _ => "wow64!_LDR_DATA_TABLE_ENTRY",
    }
}

/// The modules a process has loaded, in the order the list names.
///
/// A process running under WoW64 keeps a second, 32-bit list of its modules,
/// described by its own types, and both are walked.
pub fn load_order_modules(
    context: &Arc<Context>,
    kernel: &Module,
    process: &crate::framework::symbols::windows::Process,
    layer: &str,
    list_member: &str,
) -> Vec<Object> {
    let mut lists: Vec<(Object, String)> = Vec::new();
    if let Ok(head) = process
        .peb(layer)
        .and_then(|peb| peb.member("Ldr"))
        .and_then(|ldr| ldr.dereference())
        .and_then(|ldr| ldr.member(list_member))
    {
        lists.push((head, kernel.qualified("_LDR_DATA_TABLE_ENTRY")));
    }
    if context
        .ensure_table(WOW64_TABLE, "windows", "wow64")
        .is_ok()
    {
        if let Ok(Some(peb)) = process.peb32(layer) {
            // In the 32-bit view the pointer is a plain word, so the list head
            // is built at the address it holds.
            let head = peb
                .member("Ldr")
                .and_then(|ldr| ldr.as_u64())
                .and_then(|address| {
                    context.object(&format!("{WOW64_TABLE}!_PEB_LDR_DATA"), layer, address)
                })
                .and_then(|ldr| ldr.member(list_member));
            if let Ok(head) = head {
                let version =
                    crate::framework::plugins::windows::info::windows_version(context, kernel);
                lists.push((head, wow64_module_type(version).to_string()));
            }
        }
    }

    let mut entries = Vec::new();
    for (head, entry_type) in lists {
        if let Ok(found) = walk_list(&head, &entry_type, list_link(list_member), true) {
            // We assume that if BaseDllName points to an invalid buffer, so
            // will FullDllName, so an entry whose base cannot be read is left
            // out.
            entries.extend(found.into_iter().filter(|entry| {
                entry
                    .member("DllBase")
                    .and_then(|base| base.pointer_value())
                    .is_ok()
            }));
        }
    }
    entries
}

/// The link member that pairs with a list head.
fn list_link(list_member: &str) -> &'static str {
    match list_member {
        "InInitializationOrderModuleList" => "InInitializationOrderLinks",
        "InMemoryOrderModuleList" => "InMemoryOrderLinks",
        _ => "InLoadOrderLinks",
    }
}

/// Write out the image a module entry describes, named after the entry.
///
/// The name records both where the entry sits and where the image is loaded,
/// so two processes sharing a library still produce distinct files.
pub fn dump_ldr_entry(
    context: &Arc<Context>,
    layer: &str,
    entry: &crate::framework::objects::Object,
    base: u64,
    prefix: &str,
) -> Option<String> {
    let full_name = entry
        .member("FullDllName")
        .and_then(|value| unicode_string(&value))
        .unwrap_or_else(|_| "UnreadableDLLName".to_string());
    let file = full_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&full_name)
        .to_string();
    let name = crate::framework::plugins::windows::pslist::sanitize_filename(&format!(
        "{prefix}{file}.{:#x}.{base:#x}.dmp",
        entry.offset()
    ));

    // The file is produced even when the image could not be rebuilt in full,
    // which is what upstream leaves behind. Only a complete rebuild is
    // reported as a successful extraction.
    let rebuilt = crate::framework::symbols::windows::pe::reconstruct(context, layer, base);
    let data = match &rebuilt {
        Ok(data) => data.clone(),
        Err(error) => {
            log::debug!("Unable to dump PE file at offset {base}: {error}");
            Vec::new()
        }
    };
    crate::framework::plugins::write_extracted(&name, &data).ok()?;
    rebuilt.ok().map(|_| name)
}


