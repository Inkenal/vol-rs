//! GUI data and argument conversion. The plugin registry remains the source of
//! truth for every option; this module never performs analysis itself.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::framework::context::ConfigValue;
use crate::framework::plugins::{PluginRegistry, RequirementKind};

pub type FieldValues = BTreeMap<String, String>;
pub const MAX_PREVIEW_ROWS: usize = 100_000;

#[derive(Debug, Clone)]
pub struct FieldSpec {
    pub name: String,
    pub description: String,
    pub kind: RequirementKind,
    pub required: bool,
    pub default: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PluginSpec {
    pub name: String,
    pub description: String,
    pub os: String,
    pub fields: Vec<FieldSpec>,
    pub columns: Vec<String>,
    pub help: String,
    pub needs_image: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    pub image_path: String,
    pub output_dir: String,
    /// The CLI separates these paths with semicolons on every platform.
    pub symbol_dirs: String,
    pub offline: bool,
    pub verbose: bool,
}

pub fn catalog() -> Vec<PluginSpec> {
    PluginRegistry::new()
        .all()
        .iter()
        .map(|plugin| {
            let requirements = plugin.requirements();
            let needs_image = plugin.needs_kernel()
                || requirements.iter().any(|field| {
                    matches!(
                        field.kind,
                        RequirementKind::Kernel | RequirementKind::TranslationLayer
                    )
                });
            PluginSpec {
                name: plugin.name().to_string(),
                description: plugin.description().to_string(),
                os: plugin.operating_system().as_str().to_string(),
                fields: requirements
                    .into_iter()
                    .filter(|field| {
                        !matches!(
                            field.kind,
                            RequirementKind::Kernel | RequirementKind::TranslationLayer
                        )
                    })
                    .map(|field| FieldSpec {
                        name: field.name,
                        description: field.description,
                        kind: field.kind,
                        required: !field.optional && field.default.is_none(),
                        default: field.default.as_ref().map(config_text),
                    })
                    .collect(),
                columns: plugin
                    .columns()
                    .into_iter()
                    .map(|column| column.name)
                    .collect(),
                help: crate::cli::help::plugin_help(plugin.as_ref()),
                needs_image,
            }
        })
        .collect()
}

fn config_text(value: &ConfigValue) -> String {
    match value {
        ConfigValue::Int(value) => value.to_string(),
        ConfigValue::UInt(value) => value.to_string(),
        ConfigValue::Str(value) => value.clone(),
        ConfigValue::Bool(value) => value.to_string(),
        ConfigValue::Bytes(value) => hex::encode(value),
        ConfigValue::List(values) => values.iter().map(config_text).collect::<Vec<_>>().join(","),
    }
}

impl PluginSpec {
    pub fn initial_values(&self) -> FieldValues {
        self.fields
            .iter()
            .map(|field| {
                let value = field.default.clone().unwrap_or_else(|| {
                    if field.kind == RequirementKind::Bool {
                        "false".to_string()
                    } else {
                        String::new()
                    }
                });
                (field.name.clone(), value)
            })
            .collect()
    }

    /// Build literal argument tokens, never a shell command. Equals forms also
    /// preserve a value beginning with a dash (negative numbers, regexes, etc.).
    /// This method has no filesystem write side effects and is safe for previews.
    pub fn build_args(
        &self,
        options: &RunOptions,
        values: &FieldValues,
    ) -> Result<Vec<String>, String> {
        let registry = PluginRegistry::new();
        let plugin = registry
            .get(&self.name)
            .ok_or_else(|| format!("Plugin '{}' is no longer available", self.name))?;
        let mut raw = Vec::new();
        for field in &self.fields {
            let Some(value) = values.get(&field.name) else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            let value = if matches!(
                &field.kind,
                RequirementKind::List(inner) if **inner == RequirementKind::Int
            ) {
                value
                    .split(|character: char| character == ',' || character.is_whitespace())
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join(",")
            } else {
                value.clone()
            };
            // The CLI intentionally accepts some permissive boolean spellings;
            // reject a malformed GUI value rather than silently treating it as false.
            if field.kind == RequirementKind::Bool && !matches!(value.as_str(), "true" | "false") {
                return Err(format!("{} must be true or false", field.name));
            }
            raw.push((field.name.clone(), value));
        }
        crate::cli::args::build_plugin_config(plugin.as_ref(), &raw)
            .map_err(|error| error.to_string())?;

        if self.needs_image && options.image_path.is_empty() {
            return Err("Choose a memory image before running this plugin".to_string());
        }
        if !options.image_path.is_empty() && !Path::new(&options.image_path).is_file() {
            return Err(format!(
                "Memory image is not a regular file: {}",
                options.image_path
            ));
        }
        if !options.output_dir.is_empty() {
            let output = Path::new(&options.output_dir);
            if output.exists() && !output.is_dir() {
                return Err("The output path must be a directory".to_string());
            }
        }

        let mut arguments = vec!["-r=json".to_string()];
        if options.verbose {
            arguments.push("-v".to_string());
        }
        if !options.image_path.is_empty() {
            arguments.push(format!("-f={}", options.image_path));
        }
        if !options.output_dir.is_empty() {
            arguments.push(format!("-o={}", options.output_dir));
        }
        if !options.symbol_dirs.is_empty() {
            arguments.push(format!("-s={}", options.symbol_dirs));
        }
        if options.offline {
            arguments.push("--offline".to_string());
        }
        arguments.push(self.name.clone());
        arguments.extend(
            raw.into_iter()
                .map(|(name, value)| format!("--{}={value}", name.replace('_', "-"))),
        );
        Ok(arguments)
    }
}

#[derive(Debug, Clone)]
pub struct TableRow {
    pub depth: usize,
    pub values: Vec<Value>,
}

#[derive(Debug, Clone)]
pub struct TableData {
    pub columns: Vec<String>,
    pub rows: Vec<TableRow>,
    pub total_rows: usize,
    pub truncated: bool,
    /// Worker-backed tables can export the full original JSON, including rows
    /// outside the on-screen preview. The ScanResult owns this file's lifetime.
    pub(crate) source_path: Option<PathBuf>,
}

pub fn display_value(value: &Value) -> String {
    match value {
        Value::Null => "—".to_string(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// MalFind's byte and instruction columns belong underneath each finding, as
/// in the text renderer. Other plugins retain the compact tabular preview.
/// This changes only the Output pane; the table and original JSON stay intact.
pub fn format_plugin_text_preview(
    plugin_name: &str,
    table: &TableData,
    max_bytes: usize,
) -> String {
    if matches!(
        plugin_name,
        "windows.malware.malfind.Malfind" | "windows.malfind.Malfind"
    ) {
        format_malfind_text_preview(table, max_bytes)
    } else {
        format_text_preview(table, max_bytes)
    }
}

fn format_malfind_text_preview(table: &TableData, max_bytes: usize) -> String {
    const FOOTER_RESERVE: usize = 192;
    if max_bytes < FOOTER_RESERVE {
        return format_text_preview(table, max_bytes);
    }
    let content_limit = max_bytes - FOOTER_RESERVE;
    let mut output = String::new();
    let mut shown = 0;
    for row in &table.rows {
        let Some(block) = malfind_block(table, row, content_limit - output.len()) else {
            break;
        };
        output.push_str(&block);
        shown += 1;
    }
    if shown < table.rows.len() || table.truncated {
        output.push_str(&format!(
            "\n[Text preview: {shown} of {} findings shown. Export JSON for the complete results.]\n",
            table.total_rows
        ));
    } else if table.total_rows == 0 {
        output.push_str("(No rows returned.)\n");
    }
    debug_assert!(output.len() <= max_bytes);
    output
}

/// Build an entire finding within the remaining budget, or omit it as a unit.
/// Never leave a process header separated from its bytes or instructions by
/// preview truncation.
fn malfind_block(table: &TableData, row: &TableRow, limit: usize) -> Option<String> {
    let value = |name: &str| {
        table
            .columns
            .iter()
            .position(|column| column == name)
            .and_then(|index| row.values.get(index))
            .unwrap_or(&Value::Null)
    };
    let mut block = String::new();
    append_malfind_field(&mut block, "PID", value("PID"), limit)?;
    append_limited(&mut block, "    ", limit).then_some(())?;
    append_malfind_field(&mut block, "Process", value("Process"), limit)?;
    append_limited(&mut block, "\n", limit).then_some(())?;

    // Two fields per line keep the region details readable in a normal window.
    // Include any additional metadata columns rather than silently dropping them.
    let mut fields = 0;
    for name in &table.columns {
        if matches!(name.as_str(), "PID" | "Process" | "Hexdump" | "Disasm") {
            continue;
        }
        if fields % 2 == 1 {
            append_limited(&mut block, "    ", limit).then_some(())?;
        }
        append_malfind_field(&mut block, name, value(name), limit)?;
        fields += 1;
        if fields % 2 == 0 {
            append_limited(&mut block, "\n", limit).then_some(())?;
        }
    }
    if fields % 2 == 1 {
        append_limited(&mut block, "\n", limit).then_some(())?;
    }
    append_limited(&mut block, "\nHexdump (hex / ASCII):\n", limit).then_some(())?;
    append_hex_preview(&mut block, value("Hexdump"), limit)?;
    append_limited(&mut block, "\nDisassembly:\n", limit).then_some(())?;
    append_disassembly_preview(&mut block, value("Disasm"), limit)?;
    append_limited(&mut block, "\n\n", limit).then_some(())?;
    Some(block)
}

fn append_malfind_field(
    output: &mut String,
    name: &str,
    value: &Value,
    limit: usize,
) -> Option<()> {
    append_escaped(output, name, limit).then_some(())?;
    append_limited(output, ": ", limit).then_some(())?;
    if matches!(name, "Start VPN" | "End VPN") {
        if let Some(address) = value.as_u64() {
            return append_limited(output, &format!("{address:#x}"), limit).then_some(());
        }
    }
    match value {
        Value::String(text) => append_escaped(output, text, limit),
        other => append_escaped(output, &display_value(other), limit),
    }
    .then_some(())
}

fn append_hex_preview(output: &mut String, value: &Value, limit: usize) -> Option<()> {
    let text = value.as_str().unwrap_or("");
    if text.trim().is_empty() {
        return append_limited(output, "(Unavailable)\n", limit).then_some(());
    }
    // JSON byte columns contain pairs separated by spaces. Preserve an absent
    // or unexpected value verbatim instead of interpreting it as zero bytes.
    if !text.split_ascii_whitespace().all(|pair| {
        pair == "__" || (pair.len() == 2 && pair.bytes().all(|byte| byte.is_ascii_hexdigit()))
    }) {
        append_escaped(output, text, limit).then_some(())?;
        return append_limited(output, "\n", limit).then_some(());
    }
    let mut pairs = text.split_ascii_whitespace().peekable();
    while pairs.peek().is_some() {
        let line: Vec<_> = pairs.by_ref().take(16).collect();
        let mut hex = String::new();
        let mut ascii = String::new();
        for pair in line {
            hex.push_str(&pair.to_ascii_lowercase());
            hex.push(' ');
            ascii.push(match u8::from_str_radix(pair, 16) {
                Ok(byte @ 0x20..=0x7e) => byte as char,
                _ => '.',
            });
        }
        let line = format!("{hex:48} |{ascii}|\n");
        append_limited(output, &line, limit).then_some(())?;
    }
    Some(())
}

fn append_disassembly_preview(output: &mut String, value: &Value, limit: usize) -> Option<()> {
    let text = value.as_str().unwrap_or("");
    // The engine's JSON renderer adds one literal quote pair around this cell.
    // Remove only that wrapper, without unescaping or decoding the text again.
    let text = text
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(text)
        .trim_matches(['\r', '\n']);
    if text.is_empty() {
        return append_limited(output, "(Unavailable)", limit).then_some(());
    }
    for (index, line) in text.lines().enumerate() {
        if index > 0 {
            append_limited(output, "\n", limit).then_some(())?;
        }
        for (column, part) in line.split('\t').enumerate() {
            if column > 0 {
                append_limited(output, "    ", limit).then_some(())?;
            }
            append_escaped(output, part, limit).then_some(())?;
        }
    }
    Some(())
}

/// Build the lightweight text pane once when a run completes. Tab-separated
/// fields remain on one line, while explicit depth retains the original tree.
/// A row that exceeds the budget is omitted as a whole, never silently clipped.
pub fn format_text_preview(table: &TableData, max_bytes: usize) -> String {
    const SHORT_NOTICE: &str = "[Text preview limited. Export JSON for complete results.]\n";
    const FOOTER_RESERVE: usize = 192;
    if max_bytes < FOOTER_RESERVE {
        let mut end = max_bytes.min(SHORT_NOTICE.len());
        while !SHORT_NOTICE.is_char_boundary(end) {
            end -= 1;
        }
        return SHORT_NOTICE[..end].to_string();
    }
    let content_limit = max_bytes - FOOTER_RESERVE;
    let mut output = String::new();
    let mut header = "Depth".to_string();
    let mut limited = false;
    for column in &table.columns {
        if !append_limited(&mut header, "\t", content_limit)
            || !append_escaped(&mut header, column, content_limit)
        {
            limited = true;
            break;
        }
    }
    if !limited && append_limited(&mut header, "\n", content_limit) {
        output.push_str(&header);
    } else {
        limited = true;
    }

    let mut shown = 0;
    if !limited {
        for row in &table.rows {
            let available = content_limit.saturating_sub(output.len());
            let mut line = row.depth.to_string();
            let mut fits = line.len() <= available;
            for value in &row.values {
                if !fits || !append_limited(&mut line, "\t", available) {
                    fits = false;
                    break;
                }
                fits = match value {
                    Value::String(text) => append_escaped(&mut line, text, available),
                    other => append_escaped(&mut line, &display_value(other), available),
                };
            }
            if !fits || !append_limited(&mut line, "\n", available) {
                limited = true;
                break;
            }
            output.push_str(&line);
            shown += 1;
        }
    }

    if limited || table.truncated {
        output.push_str(&format!(
            "\n[Text preview: {shown} of {} rows shown. Export JSON for the complete results.]\n",
            table.total_rows
        ));
    } else if table.total_rows == 0 {
        output.push_str("\n(No rows returned.)\n");
    }
    debug_assert!(output.len() <= max_bytes);
    output
}

fn append_limited(output: &mut String, text: &str, max_bytes: usize) -> bool {
    if output.len().saturating_add(text.len()) > max_bytes {
        return false;
    }
    output.push_str(text);
    true
}

fn append_escaped(output: &mut String, text: &str, max_bytes: usize) -> bool {
    for character in text.chars() {
        let mut encoded = [0_u8; 4];
        let control;
        let text = match character {
            '\\' => "\\\\",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            character if character.is_control() => {
                control = character.escape_default().to_string();
                &control
            }
            character => character.encode_utf8(&mut encoded),
        };
        if !append_limited(output, text, max_bytes) {
            return false;
        }
    }
    true
}

impl TableData {
    pub fn parse(text: &str, declared_columns: &[String]) -> Result<Self, String> {
        let document: Value =
            serde_json::from_str(text).map_err(|error| format!("Invalid JSON results: {error}"))?;
        let roots = document
            .as_array()
            .ok_or_else(|| "The analysis did not return a JSON array of rows".to_string())?;
        let mut actual = BTreeSet::new();
        let mut total_rows = 0;
        collect_columns(roots, &mut actual, &mut total_rows)?;
        // Retain the engine's column order where possible, while allowing
        // option-dependent columns and preserving headers on empty results.
        let mut columns = if total_rows == 0 {
            declared_columns.to_vec()
        } else {
            declared_columns
                .iter()
                .filter(|name| actual.remove(*name))
                .cloned()
                .collect::<Vec<_>>()
        };
        columns.extend(actual);
        let mut rows = Vec::with_capacity(total_rows.min(MAX_PREVIEW_ROWS));
        flatten_rows(roots, 0, &columns, &mut rows);
        Ok(Self {
            columns,
            rows,
            total_rows,
            truncated: total_rows > MAX_PREVIEW_ROWS,
            source_path: None,
        })
    }

    /// JSON exports retain exact integers and the original tree hierarchy.
    pub fn write_json(&self, path: &Path) -> Result<(), String> {
        if let Some(source) = &self.source_path {
            return copy_json(source, path);
        }
        if self.truncated {
            return Err(
                "This is a limited preview; export the original JSON for all rows".to_string(),
            );
        }
        let document = self.as_json();
        let file = File::create(path).map_err(|error| format!("Could not create JSON: {error}"))?;
        let mut output = BufWriter::new(file);
        serde_json::to_writer_pretty(&mut output, &document)
            .map_err(|error| format!("Could not export JSON: {error}"))?;
        writeln!(output)
            .and_then(|_| output.flush())
            .map_err(|error| error.to_string())
    }

    /// CSV exports include an explicit tree-depth column. Cell text is escaped
    /// structurally, without altering forensic values or rounding addresses.
    pub fn write_csv(&self, path: &Path) -> Result<(), String> {
        if self.truncated {
            return Err(
                "This preview is limited to 100,000 rows. Export raw JSON for the complete results"
                    .to_string(),
            );
        }
        if let Some(source) = &self.source_path {
            validate_export_destination(path, &[source])?;
        }
        let file = File::create(path).map_err(|error| format!("Could not create CSV: {error}"))?;
        let mut output = BufWriter::new(file);
        let mut header = vec!["__depth".to_string()];
        header.extend(self.columns.iter().cloned());
        write_csv_record(&mut output, &header).map_err(|error| error.to_string())?;
        for row in &self.rows {
            let mut cells = vec![row.depth.to_string()];
            cells.extend(row.values.iter().map(|value| match value {
                Value::Null => String::new(),
                Value::String(text) => text.clone(),
                other => other.to_string(),
            }));
            write_csv_record(&mut output, &cells).map_err(|error| error.to_string())?;
        }
        output.flush().map_err(|error| error.to_string())
    }

    fn as_json(&self) -> Value {
        let mut nodes = Vec::with_capacity(self.rows.len());
        let mut parents = Vec::with_capacity(self.rows.len());
        let mut ancestry: Vec<usize> = Vec::new();
        for row in &self.rows {
            let mut object = Map::new();
            for (column, value) in self.columns.iter().zip(&row.values) {
                object.insert(column.clone(), value.clone());
            }
            object.insert("__children".to_string(), Value::Array(Vec::new()));
            while ancestry.len() > row.depth {
                ancestry.pop();
            }
            parents.push(ancestry.last().copied());
            nodes.push(Value::Object(object));
            ancestry.push(nodes.len() - 1);
        }
        for index in (0..nodes.len()).rev() {
            if let Some(parent) = parents[index] {
                let child = nodes[index].take();
                nodes[parent]["__children"]
                    .as_array_mut()
                    .unwrap()
                    .push(child);
            }
        }
        // Children were attached backwards; restore sibling order at every level.
        fn restore(value: &mut Value) {
            if let Some(children) = value.get_mut("__children").and_then(Value::as_array_mut) {
                children.reverse();
                for child in children {
                    restore(child);
                }
            }
        }
        let mut roots = Vec::new();
        for (index, mut node) in nodes.into_iter().enumerate() {
            if parents[index].is_none() {
                restore(&mut node);
                roots.push(node);
            }
        }
        Value::Array(roots)
    }
}

/// Compare file identity, including hard links and Windows path aliases. The
/// textual/canonical checks also cover a destination that does not yet exist.
pub fn same_path(left: &Path, right: &Path) -> bool {
    left == right
        || same_file::is_same_file(left, right).unwrap_or(false)
        || matches!((left.canonicalize(), right.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// The UI supplies both the run's original evidence path and its current image
/// selection here. Keep this guard shared by CSV and raw JSON export paths.
pub fn validate_export_destination(path: &Path, protected: &[&Path]) -> Result<(), String> {
    if protected
        .iter()
        .filter(|source| !source.as_os_str().is_empty())
        .any(|source| same_path(source, path))
    {
        return Err("Choose another destination: exporting here would overwrite an input or active results file".to_string());
    }
    Ok(())
}

/// Copy the full raw JSON even when a table preview was too large to load.
pub fn copy_json(source: &Path, destination: &Path) -> Result<(), String> {
    validate_export_destination(destination, &[source])?;
    std::fs::copy(source, destination)
        .map(|_| ())
        .map_err(|error| format!("Could not export JSON: {error}"))
}

fn collect_columns(
    nodes: &[Value],
    columns: &mut BTreeSet<String>,
    count: &mut usize,
) -> Result<(), String> {
    for node in nodes {
        let object = node
            .as_object()
            .ok_or_else(|| "A result row is not a JSON object".to_string())?;
        *count += 1;
        columns.extend(
            object
                .keys()
                .filter(|key| key.as_str() != "__children")
                .cloned(),
        );
        if let Some(children) = object.get("__children") {
            let children = children
                .as_array()
                .ok_or_else(|| "A result row has invalid __children".to_string())?;
            collect_columns(children, columns, count)?;
        }
    }
    Ok(())
}

fn flatten_rows(nodes: &[Value], depth: usize, columns: &[String], rows: &mut Vec<TableRow>) {
    for node in nodes {
        if rows.len() == MAX_PREVIEW_ROWS {
            return;
        }
        rows.push(TableRow {
            depth,
            values: columns
                .iter()
                .map(|name| node.get(name).cloned().unwrap_or(Value::Null))
                .collect(),
        });
        if let Some(children) = node.get("__children").and_then(Value::as_array) {
            flatten_rows(children, depth + 1, columns, rows);
        }
    }
}

fn write_csv_record(output: &mut dyn Write, cells: &[String]) -> std::io::Result<()> {
    for (index, cell) in cells.iter().enumerate() {
        if index > 0 {
            output.write_all(b",")?;
        }
        if cell.contains([',', '"', '\r', '\n']) {
            write!(output, "\"{}\"", cell.replace('"', "\"\""))?;
        } else {
            output.write_all(cell.as_bytes())?;
        }
    }
    output.write_all(b"\r\n")
}
