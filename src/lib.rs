#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));

use std::collections::{HashMap, HashSet};
use std::ffi::{c_int, CStr};
use std::fs::File;
use std::io::Write;
use std::mem::size_of;
use std::sync::Mutex;
use std::{ptr, slice};

use elf::endian::AnyEndian;
use elf::symbol::Symbol;
use elf::ElfBytes;

#[derive(Debug)]
struct Args {
    output: &'static str,
    watch: bool,
    xen_syms: Option<String>,
}

static cli_args: Mutex<Args> = Mutex::new(Args {
    output: "qemu.xencov",
    watch: true,
    xen_syms: None,
});

#[unsafe(no_mangle)]
pub static qemu_plugin_version: u32 = QEMU_PLUGIN_VERSION;

// Some magic to get generic `from_le_bytes` and generic bytes writer
trait IntSerDe {
    fn from_le_bytes(bytes: &[u8]) -> Self;
    fn write_to<W: Write>(&self, write: &mut W) -> std::io::Result<()>;
}

macro_rules! impl_IntSerDe_for_ints (( $($int:ident),* ) => {
    $(
        impl IntSerDe for $int {
            fn from_le_bytes(bytes: &[u8]) -> Self { $int::from_le_bytes(bytes.try_into().unwrap()) }
	    fn write_to<W: Write>(&self, write: &mut W) -> std::io::Result<()> {
		write.write_all(&$int::to_le_bytes(*self))
	    }
        }
    )*
});

impl_IntSerDe_for_ints!(u8, u16, u32, u64);

trait WriteInt: Write {
    fn write_int<T: IntSerDe>(&mut self, val: T) -> std::io::Result<()>
    where
        Self: Sized,
    {
        val.write_to(self)
    }
}

impl WriteInt for Vec<u8> {}
impl WriteInt for File {}

#[derive(Debug)]
struct XenSymsInfo {
    ctr_start: u64,
    ctr_end: u64,
    gcno_start: u64,
    gcno_end: u64,
    file_data: Vec<u8>,
    section_offset: usize,
}

impl XenSymsInfo {
    fn get_slice_by_va(&self, vaddr: u64, size: usize) -> &[u8] {
        let start = (vaddr as usize).wrapping_add(self.section_offset);
        let end = start + size;
        &self.file_data[start..end]
    }

    fn get_str_by_va(&self, vaddr: u64) -> String {
        let start = (vaddr as usize).wrapping_add(self.section_offset);
        let mut ret = String::with_capacity(32);
        for &el in self.file_data[start..].iter() {
            if el == 0 {
                return ret;
            }
            ret.push(el as char);
        }
        ret
    }
}

trait GcovSize {
    const SIZE: usize;
}

#[derive(Debug, Clone)]
struct GcovCtrInfo {
    idx: u8,
    num: u32,
    vaddr: u64,
}

#[derive(Debug, Clone)]
struct GcovFnInfo {
    ident: u32,
    lineno_checksum: u32,
    cfg_checksum: u32,
    ctrs: Vec<GcovCtrInfo>,
}

#[derive(Debug, Clone)]
struct GcovInfo {
    version: u32,
    stamp: u32,
    checksum: u32,
    filename: String,
    functions: Vec<GcovFnInfo>,
}

#[derive(Debug, Clone)]
struct Gcov {
    info: Vec<GcovInfo>,
}

const XEN_GCOV_FORMAT_MAGIC: u32 = 0x58434f56;

const GCOV_COUNTERS: usize = 10;
const GCOV_TAG_FUNCTION_LENGTH: u32 = 3;
const GCOV_UNIT_SIZE: u32 = 4;

const GCOV_DATA_MAGIC: u32 = 0x67636461;
const GCOV_TAG_FUNCTION: u32 = 0x01000000;
const GCOV_TAG_COUNTER_BASE: u32 = 0x01a10000;

static xencov_gcno: Mutex<Gcov> = Mutex::new(Gcov { info: Vec::new() });

impl Gcov {
    fn add_info(&mut self, vaddr: u64, syms: &XenSymsInfo) {
        self.info.push(GcovInfo::parse(vaddr, syms))
    }

    fn write<T: WriteInt>(&self, writer: &mut T) -> std::io::Result<()> {
        writer.write_int(XEN_GCOV_FORMAT_MAGIC)?;
        for info in &self.info {
            info.write(writer)?
        }
        Ok(())
    }
}

impl GcovSize for GcovInfo {
    const SIZE: usize = 128;
}

impl GcovInfo {
    fn parse(vaddr: u64, syms: &XenSymsInfo) -> GcovInfo {
        let data = syms.get_slice_by_va(vaddr, Self::SIZE);

        let version = u32::from_le_bytes(data[0..4].try_into().unwrap());
        let stamp = u32::from_le_bytes(data[16..20].try_into().unwrap());
        let checksum = u32::from_le_bytes(data[20..24].try_into().unwrap());

        let fname_ptr = u64::from_le_bytes(data[24..32].try_into().unwrap());
        let filename = syms.get_str_by_va(fname_ptr);

        let pos = 32 + GCOV_COUNTERS * 8;
        let n_functions = u32::from_le_bytes(data[pos..(pos + 4)].try_into().unwrap());
        let f_ptr = u64::from_le_bytes(data[120..128].try_into().unwrap());

        let fptrs_data = syms.get_slice_by_va(f_ptr, (n_functions * 8) as usize);
        let mut functions = Vec::<GcovFnInfo>::new();

        let enabled_ctrs = GcovInfo::get_enabled_counters(&data[32..(32 + GCOV_COUNTERS * 8)]);

        for i in 0..n_functions {
            let start = (i * 8) as usize;
            let end = ((i + 1) * 8) as usize;
            let f_ptr = u64::from_le_bytes(fptrs_data[start..end].try_into().unwrap());
            functions.push(GcovFnInfo::parse(f_ptr, &enabled_ctrs, syms));
        }

        GcovInfo {
            version,
            stamp,
            checksum,
            filename,
            functions,
        }
    }

    fn get_enabled_counters(merge_fn: &[u8]) -> HashSet<u8> {
        let mut result = HashSet::new();

        for i in 0..GCOV_COUNTERS {
            let start = i * 8;
            let end = (i + 1) * 8;

            if u64::from_le_bytes(merge_fn[start..end].try_into().unwrap()) != 0 {
                result.insert(i as u8);
            }
        }

        result
    }

    fn write<T: WriteInt>(&self, writer: &mut T) -> std::io::Result<()> {
        writer.write_all(self.filename.as_bytes())?;
        writer.write_int(0_u8)?; // Trailing \0

        let mut payload = Vec::<u8>::new();

        self.serialize_gcda(&mut payload)?;

        writer.write_int(payload.len() as u32)?;
        writer.write_all(payload.as_slice())?;

        Ok(())
    }

    fn serialize_gcda<T: WriteInt>(&self, writer: &mut T) -> std::io::Result<()> {
        writer.write_int(GCOV_DATA_MAGIC)?;
        writer.write_int(self.version)?;
        writer.write_int(self.stamp)?;
        writer.write_int(self.checksum)?;

        for func in &self.functions {
            func.write(writer)?;
        }

        Ok(())
    }
}

impl GcovFnInfo {
    fn parse(addr: u64, enabled_ctrs: &HashSet<u8>, syms: &XenSymsInfo) -> GcovFnInfo {
        // TODO: Store sizes somewhere. Const for types?
        let data = syms.get_slice_by_va(addr, 24 + GCOV_COUNTERS * 16);
        let ident = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let lineno_checksum = u32::from_le_bytes(data[12..16].try_into().unwrap());
        let cfg_checksum = u32::from_le_bytes(data[16..20].try_into().unwrap());
        let mut ctrs = Vec::<GcovCtrInfo>::new();

        let mut ctr_addr = addr + 24;
        for i in 0..GCOV_COUNTERS {
            if !enabled_ctrs.contains(&(i as u8)) {
                continue;
            }
            ctrs.push(GcovCtrInfo::parse(ctr_addr, i as u8, syms));
            ctr_addr += 16;
        }

        GcovFnInfo {
            ident,
            lineno_checksum,
            cfg_checksum,
            ctrs,
        }
    }

    fn write<T: WriteInt>(&self, writer: &mut T) -> std::io::Result<()> {
        writer.write_int(GCOV_TAG_FUNCTION)?;
        writer.write_int(GCOV_TAG_FUNCTION_LENGTH * GCOV_UNIT_SIZE)?;
        writer.write_int(self.ident)?;
        writer.write_int(self.lineno_checksum)?;
        writer.write_int(self.cfg_checksum)?;

        for ctr in &self.ctrs {
            ctr.write(writer)?;
        }

        Ok(())
    }
}

impl GcovCtrInfo {
    fn parse(addr: u64, idx: u8, syms: &XenSymsInfo) -> GcovCtrInfo {
        let data = syms.get_slice_by_va(addr, 16);
        let num = u32::from_le_bytes(data[0..4].try_into().unwrap());
        let vaddr = u64::from_le_bytes(data[8..16].try_into().unwrap());

        GcovCtrInfo { idx, num, vaddr }
    }

    fn write<T: WriteInt>(&self, writer: &mut T) -> std::io::Result<()> {
        writer.write_int((self.idx as u32) << 17 | GCOV_TAG_COUNTER_BASE)?;
        writer.write_int(self.num * 2 * GCOV_UNIT_SIZE)?;

        let cov = cov_counters.lock().expect("Can't loc cov_counters");

        let mut vaddr = self.vaddr;

        for _ in 0..self.num {
            writer.write_int(cov.get(vaddr))?;
            vaddr += 8;
        }

        Ok(())
    }
}

#[derive(Debug)]
struct CovCounters {
    counters: Vec<u64>,
    base_addr: u64,
    len: u64,
    paddr: Option<u64>,
}

static cov_counters: Mutex<CovCounters> = Mutex::new(CovCounters {
    counters: Vec::new(),
    base_addr: 0,
    len: 0,
    paddr: None,
});

impl CovCounters {
    fn init(&mut self, base_addr: u64, last_addr: u64) {
        self.base_addr = base_addr;
        self.counters
            .resize_with(((last_addr - base_addr) / 8 + 1) as usize, Default::default);
        self.len = last_addr - base_addr;
    }

    fn get_idx(&self, vaddr: u64) -> usize {
        assert!(vaddr & 0x3 == 0);
        ((vaddr - self.base_addr) / 8) as usize
    }

    fn get(&self, vaddr: u64) -> u64 {
        self.counters[self.get_idx(vaddr)]
    }

    fn update(&mut self, vaddr: u64) {
        // Check if we need to calculate paddr.
        // We can do this only after Xen established own memory mappings
        // and tried to write something to counters
        if self.paddr.is_none() {
            let mut paddr: u64 = 0;

            unsafe {
                let ret = qemu_plugin_translate_vaddr(self.base_addr, &mut paddr);
                if !ret {
                    panic!("Failed to translate vaddr {}", self.base_addr);
                }
                println!("Counters base PA is {paddr:#x}");
                self.paddr = Some(paddr);
            }
        }

        let idx = self.get_idx(vaddr);

        let prev = self.counters[idx];

        let paddr = self.paddr.expect("Still not initialized PA?") + (idx as u64) * 8;
        let val = qemu_read_mem_phys::<u64>(paddr);

        // New counter value should be at least the same in terms of counts
        // or in terms of MCDC
        if prev > val && (val != (prev | val)) {
            panic!("Something fishy is written at {vaddr:#x}: prev: {prev:#x} new: {val:#x}");
        }

        self.counters[idx] = val;
    }

    fn finalize_pa(&mut self) {
        for i in 0..(self.counters.len() as u64) {
            let vaddr = self.base_addr + i * 8;
            self.update(vaddr);
        }
    }

    fn register_watch(&self) {
        unsafe {
            qemu_plugin_register_vcpu_mem_cb_range(
                self.base_addr,
                self.len,
                Some(xencov_counters_cb),
                0,
                0,
                ptr::null_mut(),
            );
        }
    }
}

fn parse_plugin_args(argc: c_int, argv: *mut *mut i8) -> bool {
    let mut args = cli_args.lock().expect("Can't lock cli args");

    if argc > 0 {
        unsafe {
            let r_argv_sl = std::slice::from_raw_parts(argv, argc as usize);

            for a in r_argv_sl {
                match CStr::from_ptr(*a).to_str().unwrap() {
                    "watch=off" => args.watch = false,
                    arg if arg.starts_with("output=") => {
                        args.output = arg.strip_prefix("output=").unwrap()
                    }
                    arg if arg.starts_with("xen-syms=") => {
                        args.xen_syms = Some(arg.strip_prefix("xen-syms=").unwrap().into())
                    }
                    arg => {
                        eprintln!("Unknown argument {arg}");
                        return false;
                    }
                }
            }
        }
    }

    true
}

#[unsafe(no_mangle)]
pub extern "C" fn qemu_plugin_install(
    id: qemu_plugin_id_t,
    _info: *const qemu_info_t,
    argc: c_int,
    argv: *mut *mut i8,
) -> std::ffi::c_int {
    println!("Xencov plugin loaded. Our id is {id}");

    if !parse_plugin_args(argc, argv) {
        return -1;
    }

    let args = cli_args.lock().expect("Can't lock cli args");

    if !args.watch {
        // TODO: Find a way to initialize paddr of counters without
        // setting a watch
        eprintln!("Sorry, watch=off option is broken right now:(");
        return -1;
    }

    let Some(xen_syms) = args.xen_syms.clone() else {
        eprintln!("Parameter xen-syms= is mandatory");
        return -1;
    };

    let syms_info = match parse_xen_syms(&std::path::PathBuf::from(xen_syms)) {
        Err(e) => {
            eprintln!("{e}");
            return -1;
        }
        Ok(s) => s,
    };

    let mut gcno = xencov_gcno.lock().expect("Can't lock xencov_gcno");

    for i in 0..((syms_info.gcno_end - syms_info.gcno_start) / (GcovInfo::SIZE as u64)) {
        let addr = syms_info.gcno_start + (GcovInfo::SIZE as u64) * i;
        gcno.add_info(addr, &syms_info);
    }

    cov_counters
        .lock()
        .expect("Can't lock counter mutex")
        .init(syms_info.ctr_start, syms_info.ctr_end);

    unsafe {
        qemu_plugin_register_atexit_cb(id, Some(plugin_atexit_cb), ptr::null_mut());
        qemu_plugin_register_vcpu_init_cb(id, Some(plugin_vcpu_init_cb));
    }
    0
}

extern "C" fn plugin_vcpu_init_cb(_id: qemu_plugin_id_t, vcpu_index: ::std::os::raw::c_uint) {
    println!("vCPU {vcpu_index} is online!");

    let args = cli_args.lock().expect("Can't lock cli args");

    if args.watch {
        println!("Registering memory watch");
        cov_counters
            .lock()
            .expect("Can't lock counter mutex")
            .register_watch();
    }
}

extern "C" fn plugin_atexit_cb(_id: qemu_plugin_id_t, _userdata: *mut std::os::raw::c_void) {
    println!("Unloading plugin and saving coverage");

    // Update counters one last time
    {
        let mut cov = cov_counters.lock().expect("Can't loc cov_counters");

        cov.finalize_pa();
    }

    let args = cli_args.lock().expect("Can't lock cli args");

    let mut f = File::create(args.output).unwrap();
    let gcno = xencov_gcno.lock().expect("Can't loc xencov_gcno");

    gcno.write(&mut f).unwrap();
}

fn qemu_read_mem_phys<T>(addr: u64) -> T
where
    T: IntSerDe + Sized,
{
    unsafe {
        let garray = g_byte_array_new();

        let ret = qemu_plugin_read_memory_paddr(addr, garray, size_of::<T>());

        if !ret {
            panic!("Failed to read memory at {addr:#x}");
        }

        let data_slice = slice::from_raw_parts((*garray).data, size_of::<T>());
        let mem_val = T::from_le_bytes(data_slice);

        g_byte_array_unref(garray);

        mem_val
    }
}

extern "C" fn xencov_counters_cb(
    _vcpu_index: ::std::os::raw::c_uint,
    _info: qemu_plugin_meminfo_t,
    vaddr: u64,
    _userdata: *mut ::std::os::raw::c_void,
) {
    let mut cov = cov_counters.lock().expect("Can't lock cov_counters");

    cov.update(vaddr);
}

fn parse_xen_syms(xensyms_path: &std::path::PathBuf) -> Result<XenSymsInfo, elf::ParseError> {
    let file_data = match std::fs::read(xensyms_path) {
        Err(e) => return Err(elf::ParseError::IOError(e)),
        Ok(x) => x,
    };

    let slice = file_data.as_slice();
    let file = ElfBytes::<AnyEndian>::minimal_parse(slice)?;

    let (symtab, strtab) = match file.symbol_table() {
        Err(e) => return Err(e),
        Ok(x) => match x {
            Some((symtab, strtab)) => (symtab, strtab),
            None => {
                return Err(elf::ParseError::IOError(std::io::Error::other(
                    "No symbols found in symbol file!",
                )))
            }
        },
    };

    let symbols: HashMap<&str, Symbol> = symtab
        .iter()
        .map(|sym| {
            (
                strtab
                    .get(sym.st_name as usize)
                    .expect("Failed to get symbol name"),
                sym,
            )
        })
        .collect();

    let Some(ctr_start) = symbols.get("__bss_gcov_start") else {
        return Err(elf::ParseError::IOError(std::io::Error::other(
            "Can't find symbol __bss_gcov_start",
        )));
    };
    let Some(ctr_end) = symbols.get("__bss_gcov_end") else {
        return Err(elf::ParseError::IOError(std::io::Error::other(
            "Can't find symbol __bss_gcov_end",
        )));
    };
    let Some(gcno_start) = symbols.get("_gcov_info_start") else {
        return Err(elf::ParseError::IOError(std::io::Error::other(
            "Can't find symbol _gcov_info_start",
        )));
    };

    let Some(gcno_end) = symbols.get("_gcov_info_end") else {
        return Err(elf::ParseError::IOError(std::io::Error::other(
            "Can't find symbol _gcov_info_start",
        )));
    };

    let Some(section_headers) = file.section_headers() else {
        return Err(elf::ParseError::IOError(std::io::Error::other(
            "Can't find section headers",
        )));
    };

    let data_section = section_headers.get(gcno_start.st_shndx as usize)?;

    let section_offset =
        (data_section.sh_offset as usize).wrapping_sub(data_section.sh_addr as usize);

    Ok(XenSymsInfo {
        ctr_start: ctr_start.st_value,
        ctr_end: ctr_end.st_value,
        gcno_start: gcno_start.st_value,
        gcno_end: gcno_end.st_value,
        file_data,
        section_offset,
    })
}
