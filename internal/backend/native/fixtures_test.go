package native

// Builders for the small PE, ELF and Mach-O fixtures the parser tests run on.
// Each one lays out a minimal but valid binary with the structures the native
// parsers read (headers, sections, import/dynamic/symbol tables), using the
// header types from Go's debug/* packages, so every expected value in the
// tests is known exactly and no third-party binaries are checked in.

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func writeFixture(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func le(buf *bytes.Buffer, v any) {
	if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
		panic(err)
	}
}

func padTo(buf *bytes.Buffer, n int) {
	if buf.Len() > n {
		panic("fixture layout overflow")
	}
	buf.Write(make([]byte, n-buf.Len()))
}

// ---- PE ----

type peImport struct {
	dll   string
	funcs []string
}

type peFixture struct {
	machine   uint16
	pe32plus  bool
	timestamp uint32
	imports   []peImport
}

const (
	peTextRVA   = 0x1000
	peIdataRVA  = 0x2000
	peEntryRVA  = 0x1010
	peImageBase = 0x140000000
	peFileAlign = 0x200
	peSectAlign = 0x1000
	peHeaderEnd = 0x200 // SizeOfHeaders
	peTextOff   = 0x200
	peIdataOff  = 0x400
	peIdataSize = 0x400
)

// build lays out: headers | .text (code) | .idata (import directory, lookup
// tables, hint/name entries, DLL names).
func (f peFixture) build() []byte {
	idata := f.buildIdata()

	var buf bytes.Buffer
	// DOS header: "MZ", e_lfanew at 0x3c.
	dos := make([]byte, 0x40)
	copy(dos, "MZ")
	binary.LittleEndian.PutUint32(dos[0x3c:], 0x40)
	buf.Write(dos)
	buf.WriteString("PE\x00\x00")

	optSize := uint16(binary.Size(pe.OptionalHeader32{}))
	if f.pe32plus {
		optSize = uint16(binary.Size(pe.OptionalHeader64{}))
	}
	le(&buf, pe.FileHeader{
		Machine:              f.machine,
		NumberOfSections:     2,
		TimeDateStamp:        f.timestamp,
		SizeOfOptionalHeader: optSize,
		Characteristics:      pe.IMAGE_FILE_EXECUTABLE_IMAGE,
	})

	var dirs [16]pe.DataDirectory
	dirs[pe.IMAGE_DIRECTORY_ENTRY_IMPORT] = pe.DataDirectory{VirtualAddress: peIdataRVA, Size: uint32((len(f.imports) + 1) * 20)}
	if f.pe32plus {
		le(&buf, pe.OptionalHeader64{
			Magic: 0x20b, AddressOfEntryPoint: peEntryRVA, BaseOfCode: peTextRVA, ImageBase: peImageBase,
			SectionAlignment: peSectAlign, FileAlignment: peFileAlign, MajorSubsystemVersion: 6,
			SizeOfImage: 0x3000, SizeOfHeaders: peHeaderEnd, CheckSum: 0xabcd, Subsystem: 3,
			DllCharacteristics: 0x8160, NumberOfRvaAndSizes: 16, DataDirectory: dirs,
		})
	} else {
		le(&buf, pe.OptionalHeader32{
			Magic: 0x10b, AddressOfEntryPoint: peEntryRVA, BaseOfCode: peTextRVA, ImageBase: 0x400000,
			SectionAlignment: peSectAlign, FileAlignment: peFileAlign, MajorSubsystemVersion: 6,
			SizeOfImage: 0x3000, SizeOfHeaders: peHeaderEnd, CheckSum: 0x1234, Subsystem: 2,
			DllCharacteristics: 0x0140, NumberOfRvaAndSizes: 16, DataDirectory: dirs,
		})
	}

	name := func(s string) (n [8]uint8) { copy(n[:], s); return }
	le(&buf, pe.SectionHeader32{
		Name: name(".text"), VirtualSize: 0x100, VirtualAddress: peTextRVA, SizeOfRawData: 0x200,
		PointerToRawData: peTextOff,
		Characteristics:  pe.IMAGE_SCN_CNT_CODE | pe.IMAGE_SCN_MEM_EXECUTE | pe.IMAGE_SCN_MEM_READ,
	})
	le(&buf, pe.SectionHeader32{
		Name: name(".idata"), VirtualSize: uint32(len(idata)), VirtualAddress: peIdataRVA, SizeOfRawData: peIdataSize,
		PointerToRawData: peIdataOff,
		Characteristics:  pe.IMAGE_SCN_CNT_INITIALIZED_DATA | pe.IMAGE_SCN_MEM_READ | pe.IMAGE_SCN_MEM_WRITE,
	})
	padTo(&buf, peTextOff)

	// .text: a ret at the entry point, padded.
	text := make([]byte, 0x200)
	text[peEntryRVA-peTextRVA] = 0xc3
	buf.Write(text)

	buf.Write(idata)
	padTo(&buf, peIdataOff+peIdataSize)
	return buf.Bytes()
}

func (f peFixture) buildIdata() []byte {
	thunk := 4
	if f.pe32plus {
		thunk = 8
	}
	descSize := (len(f.imports) + 1) * 20
	// Layout after the descriptors: per DLL a lookup table (null-terminated),
	// then all hint/name entries, then all DLL names.
	off := descSize
	iltOff := make([]int, len(f.imports))
	for i, imp := range f.imports {
		iltOff[i] = off
		off += (len(imp.funcs) + 1) * thunk
	}
	hintOff := map[string]int{}
	for _, imp := range f.imports {
		for _, fn := range imp.funcs {
			hintOff[imp.dll+"!"+fn] = off
			off += 2 + len(fn) + 1
			off += off % 2
		}
	}
	nameOff := make([]int, len(f.imports))
	for i, imp := range f.imports {
		nameOff[i] = off
		off += len(imp.dll) + 1
	}

	d := make([]byte, off)
	for i, imp := range f.imports {
		desc := d[i*20:]
		binary.LittleEndian.PutUint32(desc[0:], uint32(peIdataRVA+iltOff[i]))   // OriginalFirstThunk
		binary.LittleEndian.PutUint32(desc[12:], uint32(peIdataRVA+nameOff[i])) // Name
		binary.LittleEndian.PutUint32(desc[16:], uint32(peIdataRVA+iltOff[i]))  // FirstThunk
		for j, fn := range imp.funcs {
			rva := uint64(peIdataRVA + hintOff[imp.dll+"!"+fn])
			if f.pe32plus {
				binary.LittleEndian.PutUint64(d[iltOff[i]+j*8:], rva)
			} else {
				binary.LittleEndian.PutUint32(d[iltOff[i]+j*4:], uint32(rva))
			}
			copy(d[hintOff[imp.dll+"!"+fn]+2:], fn)
		}
		copy(d[nameOff[i]:], imp.dll)
	}
	return d
}

// ---- ELF ----

type elfFixture struct {
	machine elf.Machine
	class   elf.Class
	data    elf.Data
}

const (
	elfTextAddr   = 0x1000
	elfDataAddr   = 0x2000
	elfEntry      = 0x1010
	elfExportAddr = 0x1040
)

// buildDynamic64 lays out a little-endian ELF64 shared object with .text,
// .data, .dynsym (puts and malloc undefined, exported_fn defined in .text),
// .dynstr, .dynamic (DT_NEEDED libc.so.6 and libm.so.6) and .shstrtab.
func (f elfFixture) buildDynamic64() []byte {
	var dynstr bytes.Buffer
	dynstr.WriteByte(0)
	str := func(b *bytes.Buffer, s string) uint32 {
		o := uint32(b.Len())
		b.WriteString(s)
		b.WriteByte(0)
		return o
	}
	sPuts := str(&dynstr, "puts")
	sMalloc := str(&dynstr, "malloc")
	sExport := str(&dynstr, "exported_fn")
	sLibc := str(&dynstr, "libc.so.6")
	sLibm := str(&dynstr, "libm.so.6")

	// Section indexes: 0 null, 1 .text, 2 .data, 3 .dynsym, 4 .dynstr, 5 .dynamic, 6 .shstrtab
	var dynsym bytes.Buffer
	le(&dynsym, elf.Sym64{})
	le(&dynsym, elf.Sym64{Name: sPuts, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC)})
	// An undefined symbol can still carry an address (the canonical PLT entry
	// of a non-PIC executable); it is an import, not an export.
	le(&dynsym, elf.Sym64{Name: sMalloc, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC), Value: 0x1080})
	le(&dynsym, elf.Sym64{Name: sExport, Info: elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC), Shndx: 1, Value: elfExportAddr, Size: 8})

	var dynamic bytes.Buffer
	le(&dynamic, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: uint64(sLibc)})
	le(&dynamic, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: uint64(sLibm)})
	le(&dynamic, elf.Dyn64{Tag: int64(elf.DT_NULL)})

	var shstr bytes.Buffer
	shstr.WriteByte(0)
	nText := str(&shstr, ".text")
	nData := str(&shstr, ".data")
	nDynsym := str(&shstr, ".dynsym")
	nDynstr := str(&shstr, ".dynstr")
	nDynamic := str(&shstr, ".dynamic")
	nShstr := str(&shstr, ".shstrtab")

	const hdrSize = 64
	text := make([]byte, 0x80)
	data := []byte("some data\x00\x00\x00\x00\x00\x00\x00")
	offText := uint64(hdrSize)
	offData := offText + uint64(len(text))
	offDynsym := offData + uint64(len(data))
	offDynstr := offDynsym + uint64(dynsym.Len())
	offDynamic := offDynstr + uint64(dynstr.Len())
	offDynamic += (8 - offDynamic%8) % 8
	offShstr := offDynamic + uint64(dynamic.Len())
	offShdrs := offShstr + uint64(shstr.Len())
	offShdrs += (8 - offShdrs%8) % 8

	var buf bytes.Buffer
	var ident [elf.EI_NIDENT]byte
	copy(ident[:], elf.ELFMAG)
	ident[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	le(&buf, elf.Header64{
		Ident: ident, Type: uint16(elf.ET_DYN), Machine: uint16(f.machine), Version: uint32(elf.EV_CURRENT),
		Entry: elfEntry, Shoff: offShdrs, Ehsize: hdrSize, Shentsize: 64, Shnum: 7, Shstrndx: 6,
	})
	buf.Write(text)
	buf.Write(data)
	buf.Write(dynsym.Bytes())
	buf.Write(dynstr.Bytes())
	padTo(&buf, int(offDynamic))
	buf.Write(dynamic.Bytes())
	buf.Write(shstr.Bytes())
	padTo(&buf, int(offShdrs))

	le(&buf, elf.Section64{})
	le(&buf, elf.Section64{Name: nText, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR),
		Addr: elfTextAddr, Off: offText, Size: uint64(len(text)), Addralign: 16})
	le(&buf, elf.Section64{Name: nData, Type: uint32(elf.SHT_PROGBITS), Flags: uint64(elf.SHF_ALLOC | elf.SHF_WRITE),
		Addr: elfDataAddr, Off: offData, Size: uint64(len(data)), Addralign: 8})
	le(&buf, elf.Section64{Name: nDynsym, Type: uint32(elf.SHT_DYNSYM), Flags: uint64(elf.SHF_ALLOC),
		Off: offDynsym, Size: uint64(dynsym.Len()), Link: 4, Info: 1, Addralign: 8, Entsize: 24})
	le(&buf, elf.Section64{Name: nDynstr, Type: uint32(elf.SHT_STRTAB), Flags: uint64(elf.SHF_ALLOC),
		Off: offDynstr, Size: uint64(dynstr.Len()), Addralign: 1})
	le(&buf, elf.Section64{Name: nDynamic, Type: uint32(elf.SHT_DYNAMIC), Flags: uint64(elf.SHF_ALLOC | elf.SHF_WRITE),
		Off: offDynamic, Size: uint64(dynamic.Len()), Link: 4, Addralign: 8, Entsize: 16})
	le(&buf, elf.Section64{Name: nShstr, Type: uint32(elf.SHT_STRTAB),
		Off: offShstr, Size: uint64(shstr.Len()), Addralign: 1})
	return buf.Bytes()
}

// buildHeaderOnly lays out an ELF with a header and no sections, in the
// fixture's class and byte order, for the architecture/endianness mapping.
func (f elfFixture) buildHeaderOnly() []byte {
	var ident [elf.EI_NIDENT]byte
	copy(ident[:], elf.ELFMAG)
	ident[elf.EI_CLASS] = byte(f.class)
	ident[elf.EI_DATA] = byte(f.data)
	ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	var order binary.ByteOrder = binary.LittleEndian
	if f.data == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}
	var buf bytes.Buffer
	if f.class == elf.ELFCLASS32 {
		binary.Write(&buf, order, elf.Header32{Ident: ident, Type: uint16(elf.ET_EXEC), Machine: uint16(f.machine),
			Version: uint32(elf.EV_CURRENT), Entry: 0x8000, Ehsize: 52, Shentsize: 40})
	} else {
		binary.Write(&buf, order, elf.Header64{Ident: ident, Type: uint16(elf.ET_EXEC), Machine: uint16(f.machine),
			Version: uint32(elf.EV_CURRENT), Entry: 0x8000, Ehsize: 64, Shentsize: 64})
	}
	return buf.Bytes()
}

// ---- Mach-O ----

const (
	machoTextAddr = 0x100000f00
	machoMainAddr = 0x100000f50
	machoDataAddr = 0x100001000
	machoDylib    = "/usr/lib/libSystem.B.dylib"
)

// buildMachO64 lays out a 64-bit little-endian MH_EXECUTE with __TEXT,__text
// (pure instructions), __DATA,__data, a symbol table holding _helper (defined,
// local), _main (defined, external) and _printf (undefined, external),
// LC_DYSYMTAB splitting them, and LC_LOAD_DYLIB libSystem.
func buildMachO64(cpu macho.Cpu) []byte {
	type sect64 struct {
		Name     [16]byte
		Seg      [16]byte
		Addr     uint64
		Size     uint64
		Offset   uint32
		Align    uint32
		Reloff   uint32
		Nreloc   uint32
		Flags    uint32
		Reserved [3]uint32
	}
	n16 := func(s string) (b [16]byte) { copy(b[:], s); return }

	segSize := uint32(binary.Size(macho.Segment64{}))
	sectSize := uint32(binary.Size(sect64{}))
	dylibName := machoDylib + "\x00"
	dylibCmdSize := uint32(binary.Size(macho.DylibCmd{})) + uint32(len(dylibName))
	dylibCmdSize += (8 - dylibCmdSize%8) % 8

	cmdsSize := (segSize + sectSize) * 2
	cmdsSize += uint32(binary.Size(macho.SymtabCmd{}))
	cmdsSize += uint32(binary.Size(macho.DysymtabCmd{}))
	cmdsSize += dylibCmdSize

	const hdrSize = 32
	textOff := uint32(0x400)
	dataOff := textOff + 0x100
	symOff := dataOff + 0x100
	var strtab bytes.Buffer
	strtab.WriteString("\x00")
	helperStr := uint32(strtab.Len())
	strtab.WriteString("_helper\x00")
	mainStr := uint32(strtab.Len())
	strtab.WriteString("_main\x00")
	printfStr := uint32(strtab.Len())
	strtab.WriteString("_printf\x00")
	nlistSize := uint32(binary.Size(macho.Nlist64{}))
	strOff := symOff + 3*nlistSize

	var buf bytes.Buffer
	le(&buf, macho.FileHeader{Magic: macho.Magic64, Cpu: cpu, SubCpu: 3, Type: macho.TypeExec, Ncmd: 5, Cmdsz: cmdsSize, Flags: macho.FlagPIE})
	le(&buf, uint32(0)) // reserved (64-bit header)

	le(&buf, macho.Segment64{Cmd: macho.LoadCmdSegment64, Len: segSize + sectSize, Name: n16("__TEXT"),
		Addr: machoTextAddr, Memsz: 0x100, Offset: uint64(textOff), Filesz: 0x100, Maxprot: 5, Prot: 5, Nsect: 1})
	le(&buf, sect64{Name: n16("__text"), Seg: n16("__TEXT"), Addr: machoTextAddr, Size: 0x80, Offset: textOff,
		Flags: 0x80000400}) // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
	le(&buf, macho.Segment64{Cmd: macho.LoadCmdSegment64, Len: segSize + sectSize, Name: n16("__DATA"),
		Addr: machoDataAddr, Memsz: 0x100, Offset: uint64(dataOff), Filesz: 0x100, Maxprot: 3, Prot: 3, Nsect: 1})
	le(&buf, sect64{Name: n16("__data"), Seg: n16("__DATA"), Addr: machoDataAddr, Size: 0x40, Offset: dataOff})
	le(&buf, macho.SymtabCmd{Cmd: macho.LoadCmdSymtab, Len: uint32(binary.Size(macho.SymtabCmd{})),
		Symoff: symOff, Nsyms: 3, Stroff: strOff, Strsize: uint32(strtab.Len())})
	le(&buf, macho.DysymtabCmd{Cmd: macho.LoadCmdDysymtab, Len: uint32(binary.Size(macho.DysymtabCmd{})),
		Ilocalsym: 0, Nlocalsym: 1, Iextdefsym: 1, Nextdefsym: 1, Iundefsym: 2, Nundefsym: 1})
	le(&buf, macho.DylibCmd{Cmd: macho.LoadCmdDylib, Len: dylibCmdSize, Name: uint32(binary.Size(macho.DylibCmd{})),
		Time: 2, CurrentVersion: 0x10000, CompatVersion: 0x10000})
	buf.WriteString(dylibName)
	padTo(&buf, hdrSize+int(cmdsSize))

	padTo(&buf, int(textOff))
	buf.Write(bytes.Repeat([]byte{0x90}, 0x100))
	buf.Write(bytes.Repeat([]byte{0x00}, 0x100))
	le(&buf, macho.Nlist64{Name: helperStr, Type: 0x0e, Sect: 1, Value: machoTextAddr}) // N_SECT
	le(&buf, macho.Nlist64{Name: mainStr, Type: 0x0f, Sect: 1, Value: machoMainAddr})   // N_SECT | N_EXT
	le(&buf, macho.Nlist64{Name: printfStr, Type: 0x01})                                // N_UNDF | N_EXT
	buf.Write(strtab.Bytes())
	return buf.Bytes()
}

// buildFat wraps Mach-O slices in a universal (fat) header.
func buildFat(slices []struct {
	cpu  macho.Cpu
	data []byte
}) []byte {
	const align = 12 // 4 KiB
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, uint32(macho.MagicFat))
	binary.Write(&buf, binary.BigEndian, uint32(len(slices)))
	off := uint32(1 << align)
	offsets := make([]uint32, len(slices))
	for i, s := range slices {
		offsets[i] = off
		binary.Write(&buf, binary.BigEndian, macho.FatArchHeader{Cpu: s.cpu, SubCpu: 3, Offset: off, Size: uint32(len(s.data)), Align: align})
		off += uint32(len(s.data))
		off = (off + (1<<align - 1)) &^ (1<<align - 1)
	}
	for i, s := range slices {
		padTo(&buf, int(offsets[i]))
		buf.Write(s.data)
	}
	return buf.Bytes()
}
