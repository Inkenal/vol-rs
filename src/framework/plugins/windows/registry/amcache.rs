//! Windows keeps a hive of its own describing every executable and driver it
//! has come across, whether or not it still exists on disk. That makes it one
//! of the few records that survives a program deleting itself.
//!
//! More information about the records read here can be found in the report
//! 'Analysis of the AmCache' by Blanche Lagny, 2019.
//!
//! Derived from Volatility 3, Copyright Volatility Foundation, licensed under
//! the Volatility Software License 1.0.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Arc;

use crate::error::{Result, VolatilityError};
use crate::framework::context::{Configuration, Context};
use crate::framework::layers::registry::RegistryHive;
use crate::framework::plugins::windows::kernel_module;
use crate::framework::plugins::{OperatingSystem, Plugin, Requirement};
use crate::framework::renderers::conversion::wintime_value;
use crate::framework::renderers::{Column, TreeGrid, Value};
use crate::framework::symbols::windows::registry::{
    read_key, subkeys, values, RegistryKey, RegistryValue, ValueType,
};

/// Extract information on executed applications from the AmCache.
pub struct Amcache;

/// One record, in the order its columns are reported.
#[derive(Clone)]
struct Entry {
    kind: &'static str,
    path: Value,
    company: Value,
    last_modified: Value,
    last_modified_2: Value,
    installed: Value,
    compiled: Value,
    sha1: Value,
    service: Value,
    product: Value,
    version: Value,
}

impl Entry {
    /// A record with nothing yet known about it. Every field is one this kind
    /// of record does not carry.
    fn new(kind: &'static str) -> Self {
        Self {
            kind,
            path: Value::not_applicable(),
            company: Value::not_applicable(),
            last_modified: Value::not_applicable(),
            last_modified_2: Value::not_applicable(),
            installed: Value::not_applicable(),
            compiled: Value::not_applicable(),
            sha1: Value::not_applicable(),
            service: Value::not_applicable(),
            product: Value::not_applicable(),
            version: Value::not_applicable(),
        }
    }

    fn row(self) -> Vec<Value> {
        vec![
            Value::string(self.kind),
            self.path,
            self.company,
            self.last_modified,
            self.last_modified_2,
            self.installed,
            self.compiled,
            self.sha1,
            self.service,
            self.product,
            self.version,
        ]
    }
}

impl Plugin for Amcache {
    fn name(&self) -> &'static str {
        "windows.registry.amcache.Amcache"
    }

    fn description(&self) -> &'static str {
        "Extract information on executed applications from the AmCache."
    }

    fn requirements(&self) -> Vec<Requirement> {
        vec![Requirement::kernel()]
    }

    fn operating_system(&self) -> OperatingSystem {
        OperatingSystem::Windows
    }

    fn columns(&self) -> Vec<Column> {
        vec![
            Column::string("EntryType"),
            Column::string("Path"),
            Column::string("Company"),
            Column::datetime("LastModifyTime"),
            Column::datetime("LastModifyTime2"),
            Column::datetime("InstallTime"),
            Column::datetime("CompileTime"),
            Column::string("SHA1"),
            Column::string("Service"),
            Column::string("ProductName"),
            Column::string("ProductVersion"),
        ]
    }

    fn timeline(
        &self,
        context: Arc<Context>,
        config: &Configuration,
    ) -> Option<crate::framework::plugins::Timeline> {
        Some(amcache_timeline(&self.run(context, config).ok()?))
    }

    fn run(&self, context: Arc<Context>, config: &Configuration) -> Result<TreeGrid> {
        let kernel = kernel_module(&context, config)?;
        let table = kernel.symbol_table_name.clone();

        // Filter by the kernel's recorded name before constructing hive layers.
        let candidates = super::list_hive_objects(&context, &kernel, Some("amcache"))?;
        if candidates.is_empty() {
            log::warn!(
                "No Amcache hive was identified in the loaded registry hive list. \
                 Its name or data may be absent or not resident in this memory image; \
                 zero rows does not establish that the cache is empty."
            );
            return Ok(TreeGrid::new(self.columns()));
        }

        let mut selected = None;
        let mut first_error = None;
        for hive_object in candidates {
            let offset = hive_object.offset();
            let opened = super::open_hive(&context, &kernel, hive_object).and_then(|hive| {
                read_key(
                    &context,
                    &hive,
                    &table,
                    hive.root_cell_offset(),
                    String::new(),
                )
                .map(|root| (hive, root))
            });
            match opened {
                Ok(hive_and_root) => {
                    selected = Some(hive_and_root);
                    break;
                }
                Err(error) => {
                    let message = format!("Amcache hive at {offset:#x} could not be read: {error}");
                    log::warn!("{message}");
                    first_error.get_or_insert(message);
                }
            }
        }
        let (hive, root) = selected.ok_or_else(|| {
            VolatilityError::Other(first_error.unwrap_or_else(|| "No readable Amcache hive".into()))
        })?;
        let reader = Reader::new(&context, &hive, &table);
        let grid = reader.read(&root)?;
        reader.report(&grid);
        Ok(grid)
    }
}

fn amcache_timeline(grid: &TreeGrid) -> crate::framework::plugins::Timeline {
    use crate::framework::plugins::timeline_helpers::text;
    use crate::framework::plugins::{TimeKind, Timeline};

    let mut timeline = Timeline::new();
    for row in grid.rows() {
        let values = &row.values;
        let (kind, path) = (text(&values[0]), text(&values[1]));
        for (column, action, time_kind) in [
            (3, "registry key modified", TimeKind::Modified),
            (4, "STANDARD_INFORMATION create time", TimeKind::Created),
            (5, "installed", TimeKind::Created),
            (6, "compiled (PE metadata)", TimeKind::Modified),
        ] {
            // Text dates in modern Amcache have no timezone. Retain that
            // distinction in the timeline instead of asserting they are UTC.
            if matches!(values[column], Value::DateTime(_) | Value::NaiveDateTime(_)) {
                timeline.push(
                    format!("Amcache: {kind} {path} {action}"),
                    time_kind,
                    values[column].clone(),
                );
            }
        }
    }
    timeline
}

/// Which generation of records a key holds.
enum Generation {
    WindowsEight,
    WindowsTen,
}

#[derive(Default)]
struct ReadIssues {
    count: usize,
    first: Option<String>,
}

/// Reads records out of the AmCache hive.
struct Reader<'a> {
    context: &'a Arc<Context>,
    hive: &'a RegistryHive,
    table: &'a str,
    inventory_keys: Cell<usize>,
    issues: RefCell<ReadIssues>,
}

impl<'a> Reader<'a> {
    fn new(context: &'a Arc<Context>, hive: &'a RegistryHive, table: &'a str) -> Self {
        Self {
            context,
            hive,
            table,
            inventory_keys: Cell::new(0),
            issues: RefCell::new(ReadIssues::default()),
        }
    }

    fn read(&self, root: &RegistryKey) -> Result<TreeGrid> {
        let reader = self;
        let mut grid = TreeGrid::new(Amcache.columns());

        // Drivers first, each standing on its own.
        if let Some(key) = reader.key(root, &["Root", "InventoryDriverBinary"]) {
            for entry in reader.driver_binaries(&key) {
                grid.push(0, entry.row())?;
            }
        }

        // Then the two generations of program-and-file records, each of which
        // nests its files under the program they belong to.
        for (program_path, file_path, generation) in [
            (
                ["Root", "Programs"],
                ["Root", "File"],
                Generation::WindowsEight,
            ),
            (
                ["Root", "InventoryApplication"],
                ["Root", "InventoryApplicationFile"],
                Generation::WindowsTen,
            ),
        ] {
            let mut programs: Vec<(String, Entry)> = reader
                .key(root, &program_path)
                .map(|key| match generation {
                    Generation::WindowsEight => reader.programs(&key),
                    Generation::WindowsTen => reader.inventory_applications(&key),
                })
                .unwrap_or_default();

            let mut files: Vec<(Option<String>, Entry)> = reader
                .key(root, &file_path)
                .map(|key| match generation {
                    Generation::WindowsEight => reader.files(&key),
                    Generation::WindowsTen => reader.inventory_files(&key),
                })
                .unwrap_or_default();
            // Files are grouped by the program they belong to, and a file
            // whose program is unknown sorts first.
            files.sort_by(|left, right| {
                left.0
                    .clone()
                    .unwrap_or_default()
                    .cmp(&right.0.clone().unwrap_or_default())
            });

            let mut index = 0;
            while index < files.len() {
                let program_id = files[index].0.clone();
                let mut end = index;
                while end < files.len() && files[end].0 == program_id {
                    end += 1;
                }

                // A file whose program is listed is reported beneath it, and
                // the program is only reported once.
                let mut depth = 0;
                if let Some(program_id) = &program_id {
                    let wanted = program_id.trim().trim_matches('\0').to_string();
                    if let Some(position) = programs.iter().position(|(id, _)| *id == wanted) {
                        let (_, program) = programs.remove(position);
                        grid.push(0, program.row())?;
                        depth = 1;
                    }
                }
                for (_, entry) in &files[index..end] {
                    grid.push(depth, entry.clone().row())?;
                }
                index = end;
            }

            // A program none of the files named is still worth reporting.
            for (_, program) in programs {
                grid.push(0, program.row())?;
            }
        }
        Ok(grid)
    }
}

impl Reader<'_> {
    fn issue(&self, message: impl Into<String>) {
        let mut issues = self.issues.borrow_mut();
        issues.count += 1;
        if issues.first.is_none() {
            issues.first = Some(message.into());
        }
    }

    fn report(&self, grid: &TreeGrid) {
        let issues = self.issues.borrow();
        if issues.count != 0 {
            log::warn!(
                "Amcache encountered {} read issue(s); recovered records may be incomplete. {}",
                issues.count,
                issues.first.as_deref().unwrap_or_default()
            );
        }
        if grid.is_empty() {
            let detail = if self.inventory_keys.get() == 0 {
                "No supported Amcache inventory keys were recovered"
            } else {
                "Amcache inventory keys were found, but no records were recovered"
            };
            log::warn!(
                "{detail} from hive {:#x}. Registry cells may be absent or not resident \
                 in this memory image; this does not establish that the on-disk cache is empty.",
                self.hive.hive_offset()
            );
        }
    }

    fn children(&self, key: &RegistryKey) -> Vec<RegistryKey> {
        let children = match subkeys(self.context, self.hive, self.table, key) {
            Ok(children) => children,
            Err(error) => {
                self.issue(format!(
                    "Cannot read subkeys of cell {:#x}: {error}",
                    key.cell_index
                ));
                return Vec::new();
            }
        };
        // The shared walker skips individual unreadable cells. Compare its
        // result with the recorded counts, without treating counts as a filter.
        let expected = (0..2).try_fold(0u64, |total, store| {
            key.object
                .member("SubKeyCounts")?
                .index(store)?
                .as_u64()
                .map(|count| total.saturating_add(count))
        });
        match expected {
            Ok(count) if count > children.len() as u64 => self.issue(format!(
                "Cell {:#x} declares {count} subkeys, but only {} were readable",
                key.cell_index,
                children.len()
            )),
            Err(error) => self.issue(format!(
                "Cannot read subkey counts of cell {:#x}: {error}",
                key.cell_index
            )),
            _ => {}
        }
        children
    }

    fn key_name(&self, key: &RegistryKey) -> Option<String> {
        match key.name() {
            Ok(name) => Some(name),
            Err(error) => {
                self.issue(format!(
                    "Cannot read key name at cell {:#x}: {error}",
                    key.cell_index
                ));
                None
            }
        }
    }

    fn modified(&self, key: &RegistryKey) -> Value {
        match key.last_write_time() {
            Ok(time) => wintime_value(time),
            Err(error) => {
                self.issue(format!(
                    "Cannot read key timestamp at cell {:#x}: {error}",
                    key.cell_index
                ));
                Value::unparsable()
            }
        }
    }

    /// Follow a path of subkey names.
    fn key(&self, root: &RegistryKey, path: &[&str]) -> Option<RegistryKey> {
        let mut current = root.clone();
        for component in path {
            current = self.children(&current).into_iter().find(|child| {
                self.key_name(child)
                    .map(|name| name.eq_ignore_ascii_case(component))
                    .unwrap_or(false)
            })?;
        }
        self.inventory_keys.set(self.inventory_keys.get() + 1);
        Some(current)
    }

    /// The values of a key, by name.
    fn values(&self, key: &RegistryKey) -> HashMap<String, RegistryValue> {
        let mut found = HashMap::new();
        let read = match values(self.context, self.hive, self.table, key) {
            Ok(read) => read,
            Err(error) => {
                self.issue(format!(
                    "Cannot read values of cell {:#x}: {error}",
                    key.cell_index
                ));
                return found;
            }
        };
        let expected = key
            .object
            .member("ValueList")
            .and_then(|list| list.member("Count"))
            .and_then(|count| count.as_u64());
        match expected {
            Ok(count) if count > read.len() as u64 => self.issue(format!(
                "Cell {:#x} declares {count} values, but only {} were readable",
                key.cell_index,
                read.len()
            )),
            Err(error) => self.issue(format!(
                "Cannot read value count of cell {:#x}: {error}",
                key.cell_index
            )),
            _ => {}
        }
        for value in read {
            match value.name() {
                Ok(name) => {
                    found.insert(name, value);
                }
                Err(error) => self.issue(format!(
                    "Cannot read value name at cell {:#x}: {error}",
                    value.cell_index
                )),
            }
        }
        found
    }

    fn data(&self, value: &RegistryValue) -> Result<Vec<u8>> {
        value.data(self.hive).inspect_err(|error| {
            self.issue(format!(
                "Cannot read value data at cell {:#x}: {error}",
                value.cell_index
            ));
        })
    }

    /// A value read as text.
    fn text(&self, values: &HashMap<String, RegistryValue>, name: &str) -> Value {
        let Some(value) = values.get(name) else {
            // A record that never carried this is not the same as one whose
            // value could not be read.
            return Value::not_available();
        };
        // Only the string kinds hold text. A number here is not one.
        if matches!(
            value.value_type(),
            ValueType::Dword | ValueType::DwordBigEndian | ValueType::Qword
        ) {
            return Value::unparsable();
        }
        let Ok(data) = self.data(value) else {
            return Value::unparsable();
        };
        Value::string(decode_utf16(&data))
    }

    /// A value read as text, kept as a string for matching.
    fn text_string(&self, values: &HashMap<String, RegistryValue>, name: &str) -> Option<String> {
        match self.text(values, name) {
            Value::Str(text) => Some(text),
            _ => None,
        }
    }

    /// A value read as a Windows timestamp.
    fn filetime(&self, values: &HashMap<String, RegistryValue>, name: &str) -> Value {
        match self.number(values, name) {
            Ok(Some(number)) => wintime_value(number),
            Ok(None) => Value::not_available(),
            Err(()) => Value::unparsable(),
        }
    }

    /// A value read as seconds since the Unix epoch.
    fn epoch(&self, values: &HashMap<String, RegistryValue>, name: &str) -> Value {
        match self.number(values, name) {
            Ok(Some(number)) => match chrono::DateTime::from_timestamp(number as i64, 0) {
                Some(time) => Value::DateTime(time),
                None => Value::unparsable(),
            },
            Ok(None) => Value::not_available(),
            Err(()) => Value::unparsable(),
        }
    }

    /// Modern inventory dates are text without a recorded timezone.
    fn text_date(&self, values: &HashMap<String, RegistryValue>, name: &str) -> Value {
        match self.text(values, name) {
            Value::Str(text) => {
                chrono::NaiveDateTime::parse_from_str(text.trim(), "%m/%d/%Y %H:%M:%S%.f")
                    .map(Value::NaiveDateTime)
                    .unwrap_or_else(|_| Value::unparsable())
            }
            absent => absent,
        }
    }

    /// A value that holds a number rather than text.
    fn number(
        &self,
        values: &HashMap<String, RegistryValue>,
        name: &str,
    ) -> std::result::Result<Option<u64>, ()> {
        let Some(value) = values.get(name) else {
            return Ok(None);
        };
        let data = self.data(value).map_err(|_| ())?;
        match value.value_type() {
            ValueType::Dword if data.len() == 4 => {
                Ok(Some(u32::from_le_bytes(data.try_into().unwrap()) as u64))
            }
            ValueType::DwordBigEndian if data.len() == 4 => {
                Ok(Some(u32::from_be_bytes(data.try_into().unwrap()) as u64))
            }
            ValueType::Qword if data.len() == 8 => {
                Ok(Some(u64::from_le_bytes(data.try_into().unwrap())))
            }
            _ => Err(()),
        }
    }

    /// The drivers the system has installed.
    fn driver_binaries(&self, key: &RegistryKey) -> Vec<Entry> {
        let mut found = Vec::new();
        for binary in self.children(key) {
            let values = self.values(&binary);
            let name = self.key_name(&binary).unwrap_or_default();

            // Depending on the release the key is named after the driver or
            // after its hash.
            let (driver_name, sha1) = if name.contains('/') {
                (Value::string(name), self.text(&values, "DriverId"))
            } else {
                (self.text(&values, "DriverName"), Value::string(name))
            };

            let mut entry = Entry::new("Driver");
            entry.path = driver_name;
            entry.company = self.text(&values, "DriverCompany");
            entry.last_modified = self.modified(&binary);
            entry.compiled = self.epoch(&values, "DriverTimeStamp");
            entry.sha1 = trim_hash(sha1);
            entry.service = self.text(&values, "Service");
            entry.product = self.text(&values, "Product");
            found.push(entry);
        }
        found
    }

    /// The Windows 8 program records.
    fn programs(&self, key: &RegistryKey) -> Vec<(String, Entry)> {
        let mut found = Vec::new();
        for program in self.children(key) {
            let Some(program_id) = self.key_name(&program) else {
                continue;
            };
            let values = self.values(&program);

            let mut entry = Entry::new("Program");
            entry.product = self.text(&values, "0");
            entry.version = self.text(&values, "1");
            entry.company = self.text(&values, "2");
            entry.installed = self.epoch(&values, "a");
            entry.last_modified = self.modified(&program);
            found.push((program_id.trim().trim_matches('\0').to_string(), entry));
        }
        found
    }

    /// The Windows 8 file records.
    fn files(&self, key: &RegistryKey) -> Vec<(Option<String>, Entry)> {
        let mut found = Vec::new();
        for group in self.children(key) {
            for file in self.children(&group) {
                let values = self.values(&file);

                let mut entry = Entry::new("File");
                entry.path = self.text(&values, "15");
                entry.company = self.text(&values, "1");
                entry.last_modified = self.filetime(&values, "11");
                entry.last_modified_2 = self.filetime(&values, "17");
                entry.installed = self.filetime(&values, "12");
                entry.compiled = self.epoch(&values, "f");
                entry.sha1 = trim_hash(self.text(&values, "101"));
                entry.product = self.text(&values, "0");
                found.push((self.text_string(&values, "100"), entry));
            }
        }
        found
    }

    /// The Windows 10 program records.
    fn inventory_applications(&self, key: &RegistryKey) -> Vec<(String, Entry)> {
        let mut found = Vec::new();
        for program in self.children(key) {
            let Some(program_id) = self.key_name(&program) else {
                continue;
            };
            let values = self.values(&program);

            let name = self.text(&values, "Name");
            let mut entry = Entry::new("Program");
            entry.path = self.text(&values, "RootDirPath");
            entry.company = self.text(&values, "Publisher");
            entry.last_modified = self.modified(&program);
            entry.installed = self.text_date(&values, "InstallDate");
            entry.product = match name {
                Value::Str(name) => Value::string(name),
                _ => Value::string("UNKNOWN"),
            };
            entry.version = self.text(&values, "Version");
            found.push((program_id.trim().trim_matches('\0').to_string(), entry));
        }
        found
    }

    /// The Windows 10 file records.
    fn inventory_files(&self, key: &RegistryKey) -> Vec<(Option<String>, Entry)> {
        let mut found = Vec::new();
        for file in self.children(key) {
            let values = self.values(&file);

            let mut entry = Entry::new("File");
            entry.path = self.text(&values, "LowerCaseLongPath");
            entry.company = self.text(&values, "Publisher");
            entry.last_modified = self.modified(&file);
            entry.compiled = self.text_date(&values, "LinkDate");
            entry.sha1 = trim_hash(self.text(&values, "FileId"));
            entry.product = self.text(&values, "ProductName");
            entry.version = self.text(&values, "ProductVersion");
            found.push((self.text_string(&values, "ProgramId"), entry));
        }
        found
    }
}

/// Remove Amcache's four-character prefix, preserving zeros in the SHA1 itself.
fn trim_hash(value: Value) -> Value {
    let Value::Str(text) = value else {
        return value;
    };
    if text.len() == 44 && text.starts_with("0000") && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        Value::string(&text[4..])
    } else {
        Value::string(text)
    }
}

/// Decode a value's bytes as the wide text they are, dropping the terminator.
fn decode_utf16(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string()
}


