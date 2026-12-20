package native

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/refractionPOINT/lcre/internal/backend"
	"github.com/refractionPOINT/lcre/internal/model"
)

func analyze(t *testing.T, path string, opts backend.AnalysisOptions) *model.AnalysisResult {
	t.Helper()
	res, err := New().Analyze(context.Background(), path, opts)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	return res
}

func imports(res *model.AnalysisResult) []string {
	var out []string
	for _, imp := range res.Imports {
		out = append(out, imp.Library+"!"+imp.Function)
	}
	return out
}

func sections(res *model.AnalysisResult) []string {
	var out []string
	for _, s := range res.Sections {
		out = append(out, s.Name+":"+s.Permissions)
	}
	return out
}

func expectList(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

// ---- PE ----

var peFixtureImports = []peImport{
	{dll: "KERNEL32.dll", funcs: []string{"ExitProcess", "GetProcAddress"}},
	{dll: "WS2_32.dll", funcs: []string{"WSAStartup"}},
}

func TestPE64Headers(t *testing.T) {
	path := writeFixture(t, "app.exe", peFixture{machine: pe.IMAGE_FILE_MACHINE_AMD64, pe32plus: true, timestamp: 0x5f000000, imports: peFixtureImports}.build())

	res := analyze(t, path, backend.AnalysisOptions{})

	if len(res.Errors) != 0 {
		t.Fatalf("errors: %v", res.Errors)
	}
	md := res.Metadata
	if md.Format != model.FormatPE || md.Arch != "x86_64" || md.Bits != 64 || md.Endian != "little" {
		t.Errorf("format/arch = %s %s %d %s", md.Format, md.Arch, md.Bits, md.Endian)
	}
	if md.Timestamp != 0x5f000000 {
		t.Errorf("timestamp = %#x", md.Timestamp)
	}
	want := model.PEInfo{
		Checksum: 0xabcd, ImageBase: peImageBase, SectionAlignment: peSectAlign, FileAlignment: peFileAlign,
		SizeOfHeaders: peHeaderEnd, Subsystem: 3, DllCharacteristics: 0x8160, NumberOfSections: 2, EntryPointSection: ".text",
	}
	if res.PEInfo == nil || *res.PEInfo != want {
		t.Errorf("PEInfo = %+v, want %+v", res.PEInfo, want)
	}
	if len(res.EntryPoints) != 1 || res.EntryPoints[0] != (model.EntryPoint{Name: "main", Address: peEntryRVA, Type: "entry"}) {
		t.Errorf("entry points = %+v", res.EntryPoints)
	}
	expectList(t, "sections", sections(res), []string{".text:r-x", ".idata:rw-"})
	text := res.Sections[0]
	if text.VirtualAddr != peTextRVA || text.VirtualSize != 0x100 || text.RawSize != 0x200 {
		t.Errorf(".text = %+v", text)
	}
	if text.Characteristics != pe.IMAGE_SCN_CNT_CODE|pe.IMAGE_SCN_MEM_EXECUTE|pe.IMAGE_SCN_MEM_READ {
		t.Errorf(".text characteristics = %#x", text.Characteristics)
	}
}

func TestPEImportsAndImphash(t *testing.T) {
	for _, pe32plus := range []bool{true, false} {
		machine := uint16(pe.IMAGE_FILE_MACHINE_I386)
		if pe32plus {
			machine = pe.IMAGE_FILE_MACHINE_AMD64
		}
		path := writeFixture(t, "app.exe", peFixture{machine: machine, pe32plus: pe32plus, imports: peFixtureImports}.build())

		res := analyze(t, path, backend.AnalysisOptions{})

		expectList(t, fmt.Sprintf("pe32plus=%v imports", pe32plus), imports(res), []string{
			"KERNEL32.dll!ExitProcess", "KERNEL32.dll!GetProcAddress", "WS2_32.dll!WSAStartup",
		})
		// pefile's imphash: md5 of "lib.func" pairs, lowercased, extension dropped,
		// in import order, joined by commas.
		sum := md5.Sum([]byte("kernel32.exitprocess,kernel32.getprocaddress,ws2_32.wsastartup"))
		if want := hex.EncodeToString(sum[:]); res.Metadata.ImpHash != want {
			t.Errorf("pe32plus=%v imphash = %q, want %q", pe32plus, res.Metadata.ImpHash, want)
		}
	}
}

func TestPEWithoutImportsHasNoImphash(t *testing.T) {
	path := writeFixture(t, "noimp.exe", peFixture{machine: pe.IMAGE_FILE_MACHINE_AMD64, pe32plus: true}.build())

	res := analyze(t, path, backend.AnalysisOptions{})

	if len(res.Imports) != 0 || res.Metadata.ImpHash != "" {
		t.Errorf("imports = %v, imphash = %q; want none", res.Imports, res.Metadata.ImpHash)
	}
}

func TestPE32Headers(t *testing.T) {
	path := writeFixture(t, "app32.exe", peFixture{machine: pe.IMAGE_FILE_MACHINE_I386, imports: peFixtureImports}.build())

	res := analyze(t, path, backend.AnalysisOptions{})

	if res.Metadata.Arch != "x86" || res.Metadata.Bits != 32 {
		t.Errorf("arch = %s/%d", res.Metadata.Arch, res.Metadata.Bits)
	}
	if res.PEInfo == nil || res.PEInfo.ImageBase != 0x400000 || res.PEInfo.Checksum != 0x1234 || res.PEInfo.Subsystem != 2 || res.PEInfo.EntryPointSection != ".text" {
		t.Errorf("PEInfo = %+v", res.PEInfo)
	}
}

func TestPEMachines(t *testing.T) {
	cases := []struct {
		machine  uint16
		pe32plus bool
		arch     string
		bits     int
	}{
		{pe.IMAGE_FILE_MACHINE_AMD64, true, "x86_64", 64},
		{pe.IMAGE_FILE_MACHINE_ARM64, true, "ARM64", 64},
		{pe.IMAGE_FILE_MACHINE_I386, false, "x86", 32},
	}
	for _, c := range cases {
		path := writeFixture(t, "m.exe", peFixture{machine: c.machine, pe32plus: c.pe32plus}.build())
		res := analyze(t, path, backend.AnalysisOptions{})
		if res.Metadata.Arch != c.arch || res.Metadata.Bits != c.bits {
			t.Errorf("machine %#x: arch = %s/%d, want %s/%d", c.machine, res.Metadata.Arch, res.Metadata.Bits, c.arch, c.bits)
		}
	}
}

// debug/pe refuses machines it does not know; that is reported as a partial
// result with the reason, not a failed analysis.
func TestPEUnsupportedMachineIsAPartialResult(t *testing.T) {
	path := writeFixture(t, "m.exe", peFixture{machine: 0x1234, pe32plus: true}.build())

	res := analyze(t, path, backend.AnalysisOptions{})

	if res.Metadata.Format != model.FormatPE || res.Metadata.SHA256 == "" {
		t.Errorf("metadata = %+v", res.Metadata)
	}
	if !res.Partial || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "PE parsing error") {
		t.Errorf("partial = %v errors = %v", res.Partial, res.Errors)
	}
}

func TestPEPermissions(t *testing.T) {
	cases := map[uint32]string{
		0:                     "---",
		pe.IMAGE_SCN_MEM_READ: "r--",
		pe.IMAGE_SCN_MEM_READ | pe.IMAGE_SCN_MEM_WRITE:                            "rw-",
		pe.IMAGE_SCN_MEM_READ | pe.IMAGE_SCN_MEM_WRITE | pe.IMAGE_SCN_MEM_EXECUTE: "rwx",
		pe.IMAGE_SCN_MEM_EXECUTE:                                                  "--x",
	}
	for chars, want := range cases {
		if got := pePermissions(chars); got != want {
			t.Errorf("pePermissions(%#x) = %q, want %q", chars, got, want)
		}
	}
}

func TestSplitImport(t *testing.T) {
	// debug/pe reports imports as "function:dll".
	cases := map[string][2]string{
		"ExitProcess:KERNEL32.dll": {"ExitProcess", "KERNEL32.dll"},
		"a:b:c.dll":                {"a:b", "c.dll"},
		"NoLibrary":                {"", "NoLibrary"},
	}
	for in, want := range cases {
		a, b := splitImport(in)
		if a != want[0] || b != want[1] {
			t.Errorf("splitImport(%q) = %q, %q; want %q, %q", in, a, b, want[0], want[1])
		}
	}
}

// A file that starts like a PE but is not one is reported as a partial result
// with the parse error, not a failure.
func TestTruncatedPEIsAPartialResult(t *testing.T) {
	path := writeFixture(t, "broken.exe", append([]byte("MZ"), make([]byte, 30)...))

	res := analyze(t, path, backend.AnalysisOptions{})

	if res.Metadata.Format != model.FormatPE {
		t.Errorf("format = %s", res.Metadata.Format)
	}
	if !res.Partial || len(res.Errors) == 0 || !strings.Contains(res.Errors[0], "PE parsing error") {
		t.Errorf("partial = %v, errors = %v", res.Partial, res.Errors)
	}
}

// ---- ELF ----

func TestELFDynamicObject(t *testing.T) {
	path := writeFixture(t, "lib.so", elfFixture{machine: elf.EM_X86_64}.buildDynamic64())

	res := analyze(t, path, backend.AnalysisOptions{})

	if len(res.Errors) != 0 {
		t.Fatalf("errors: %v", res.Errors)
	}
	md := res.Metadata
	if md.Format != model.FormatELF || md.Arch != "x86_64" || md.Bits != 64 || md.Endian != "little" {
		t.Errorf("format/arch = %s %s %d %s", md.Format, md.Arch, md.Bits, md.Endian)
	}
	var named []string
	var text model.Section
	for _, s := range res.Sections {
		if s.Name == "" {
			continue // the ELF null section
		}
		named = append(named, s.Name+":"+s.Permissions)
		if s.Name == ".text" {
			text = s
		}
	}
	expectList(t, "sections", named, []string{
		".text:r-x", ".data:rw-", ".dynsym:r--", ".dynstr:r--", ".dynamic:rw-", ".shstrtab:---",
	})
	if text.VirtualAddr != elfTextAddr || text.VirtualSize != 0x80 || text.RawSize != 0x80 {
		t.Errorf(".text = %+v", text)
	}
	// Undefined dynamic symbols are imports; without symbol versioning their
	// library is unknown, so each DT_NEEDED library is also listed with "*".
	expectList(t, "imports", imports(res), []string{"!puts", "!malloc", "libc.so.6!*", "libm.so.6!*"})
	if len(res.Exports) != 1 || res.Exports[0] != (model.Export{Name: "exported_fn", Address: elfExportAddr}) {
		t.Errorf("exports = %+v, want exported_fn only", res.Exports)
	}
	if len(res.EntryPoints) != 1 || res.EntryPoints[0] != (model.EntryPoint{Name: "_start", Address: elfEntry, Type: "entry"}) {
		t.Errorf("entry points = %+v", res.EntryPoints)
	}
}

func TestELFMachinesAndByteOrder(t *testing.T) {
	cases := []struct {
		f      elfFixture
		arch   string
		bits   int
		endian string
	}{
		{elfFixture{machine: elf.EM_386, class: elf.ELFCLASS32, data: elf.ELFDATA2LSB}, "x86", 32, "little"},
		{elfFixture{machine: elf.EM_AARCH64, class: elf.ELFCLASS64, data: elf.ELFDATA2LSB}, "ARM64", 64, "little"},
		{elfFixture{machine: elf.EM_ARM, class: elf.ELFCLASS32, data: elf.ELFDATA2LSB}, "ARM", 32, "little"},
		{elfFixture{machine: elf.EM_MIPS, class: elf.ELFCLASS32, data: elf.ELFDATA2MSB}, "MIPS", 32, "big"},
		{elfFixture{machine: elf.EM_PPC64, class: elf.ELFCLASS64, data: elf.ELFDATA2MSB}, "PPC64", 64, "big"},
		{elfFixture{machine: elf.EM_RISCV, class: elf.ELFCLASS64, data: elf.ELFDATA2LSB}, "RISC-V", 64, "little"},
		{elfFixture{machine: elf.EM_RISCV, class: elf.ELFCLASS32, data: elf.ELFDATA2LSB}, "RISC-V", 32, "little"},
	}
	for _, c := range cases {
		path := writeFixture(t, "bin", c.f.buildHeaderOnly())
		res := analyze(t, path, backend.AnalysisOptions{})
		md := res.Metadata
		if md.Arch != c.arch || md.Bits != c.bits || md.Endian != c.endian {
			t.Errorf("%v: got %s/%d/%s, want %s/%d/%s", c.f.machine, md.Arch, md.Bits, md.Endian, c.arch, c.bits, c.endian)
		}
		if len(res.EntryPoints) != 1 || res.EntryPoints[0].Address != 0x8000 {
			t.Errorf("%v: entry points = %+v", c.f.machine, res.EntryPoints)
		}
	}
}

// ---- Mach-O ----

func TestMachO64Executable(t *testing.T) {
	path := writeFixture(t, "app", buildMachO64(macho.CpuAmd64))

	res := analyze(t, path, backend.AnalysisOptions{})

	if len(res.Errors) != 0 {
		t.Fatalf("errors: %v", res.Errors)
	}
	md := res.Metadata
	if md.Format != model.FormatMachO || md.Arch != "x86_64" || md.Bits != 64 || md.Endian != "little" {
		t.Errorf("format/arch = %s %s %d %s", md.Format, md.Arch, md.Bits, md.Endian)
	}
	expectList(t, "sections", sections(res), []string{"__text:r-x", "__data:rw-"})
	if s := res.Sections[0]; s.VirtualAddr != machoTextAddr || s.VirtualSize != 0x80 {
		t.Errorf("__text = %+v", s)
	}
	expectList(t, "imports", imports(res), []string{"!_printf", machoDylib + "!*"})
	// Only external defined symbols are exports; the local _helper is not.
	if len(res.Exports) != 1 || res.Exports[0] != (model.Export{Name: "_main", Address: machoMainAddr}) {
		t.Errorf("exports = %+v, want _main only", res.Exports)
	}
}

func TestMachOFatBinaryReportsEverySliceAndParsesTheFirst(t *testing.T) {
	fat := buildFat([]struct {
		cpu  macho.Cpu
		data []byte
	}{
		{macho.CpuArm64, buildMachO64(macho.CpuArm64)},
		{macho.CpuAmd64, buildMachO64(macho.CpuAmd64)},
	})
	path := writeFixture(t, "universal", fat)

	res := analyze(t, path, backend.AnalysisOptions{})

	if len(res.Errors) != 0 {
		t.Fatalf("errors: %v", res.Errors)
	}
	if res.Metadata.Format != model.FormatMachO || res.Metadata.Arch != "universal (ARM64, x86_64)" || res.Metadata.Bits != 64 {
		t.Errorf("format/arch = %s %s %d", res.Metadata.Format, res.Metadata.Arch, res.Metadata.Bits)
	}
	expectList(t, "imports", imports(res), []string{"!_printf", machoDylib + "!*"})
	if len(res.Exports) != 1 || res.Exports[0].Name != "_main" {
		t.Errorf("exports = %+v", res.Exports)
	}
}

func TestMachOArchNamesAndBits(t *testing.T) {
	cases := []struct {
		cpu  macho.Cpu
		name string
		bits int
	}{
		{macho.Cpu386, "x86", 32},
		{macho.CpuAmd64, "x86_64", 64},
		{macho.CpuArm, "ARM", 32},
		{macho.CpuArm64, "ARM64", 64},
		{macho.CpuPpc, "PPC", 32},
		{macho.CpuPpc64, "PPC64", 64},
	}
	for _, c := range cases {
		if got := machoArchName(c.cpu); got != c.name {
			t.Errorf("machoArchName(%v) = %q, want %q", c.cpu, got, c.name)
		}
		if got := machoBits(c.cpu); got != c.bits {
			t.Errorf("machoBits(%v) = %d, want %d", c.cpu, got, c.bits)
		}
	}
	if got := machoPermissions(0x00000400); got != "r-x" {
		t.Errorf("S_ATTR_SOME_INSTRUCTIONS = %q, want r-x", got)
	}
	if got := machoPermissions(0); got != "rw-" {
		t.Errorf("plain data = %q, want rw-", got)
	}
}

// ---- Whole analysis ----

func TestAnalyzeMetadataStringsAndEntropy(t *testing.T) {
	data := peFixture{machine: pe.IMAGE_FILE_MACHINE_AMD64, pe32plus: true, imports: peFixtureImports}.build()
	path := writeFixture(t, "sample.exe", data)

	res := analyze(t, path, backend.AnalysisOptions{IncludeStrings: true, MinStringLength: 6})

	if res.Backend != "native" {
		t.Errorf("backend = %q", res.Backend)
	}
	sum := sha256.Sum256(data)
	md5sum := md5.Sum(data)
	if res.Metadata.SHA256 != hex.EncodeToString(sum[:]) || res.Metadata.MD5 != hex.EncodeToString(md5sum[:]) || res.Metadata.SHA1 == "" {
		t.Errorf("hashes = %s %s %s", res.Metadata.MD5, res.Metadata.SHA1, res.Metadata.SHA256)
	}
	if res.Metadata.Size != int64(len(data)) || res.Metadata.Name != "sample.exe" || res.Metadata.Path != path {
		t.Errorf("size/name/path = %d %s %s", res.Metadata.Size, res.Metadata.Name, res.Metadata.Path)
	}
	var found []string
	for _, s := range res.Strings {
		found = append(found, s.Value)
	}
	for _, want := range []string{"ExitProcess", "GetProcAddress", "WSAStartup", "KERNEL32.dll"} {
		if !strings.Contains(strings.Join(found, "\n"), want) {
			t.Errorf("strings lack %q: %v", want, found)
		}
	}
	for _, s := range res.Sections {
		if s.Entropy <= 0 || s.Entropy > 8 {
			t.Errorf("section %s entropy = %v", s.Name, s.Entropy)
		}
	}

	res = analyze(t, path, backend.AnalysisOptions{})
	if len(res.Strings) != 0 {
		t.Errorf("strings extracted without IncludeStrings: %d", len(res.Strings))
	}
}

func TestAnalyzeUnknownFormat(t *testing.T) {
	path := writeFixture(t, "notes.txt", []byte("just some text, not a binary"))

	res := analyze(t, path, backend.AnalysisOptions{})

	if res.Metadata.Format != model.FormatUnknown {
		t.Errorf("format = %s", res.Metadata.Format)
	}
	if !res.Partial || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "unsupported binary format") {
		t.Errorf("partial = %v errors = %v", res.Partial, res.Errors)
	}
}

func TestAnalyzeMissingFile(t *testing.T) {
	if _, err := New().Analyze(context.Background(), t.TempDir()+"/missing", backend.AnalysisOptions{}); err == nil {
		t.Error("a missing file was analyzed")
	}
}

func TestAnalyzeCancelledContext(t *testing.T) {
	path := writeFixture(t, "app.exe", peFixture{machine: pe.IMAGE_FILE_MACHINE_AMD64, pe32plus: true, imports: peFixtureImports}.build())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	res, err := New().Analyze(ctx, path, backend.AnalysisOptions{})

	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !res.Partial || len(res.Imports) != 0 || !strings.Contains(strings.Join(res.Errors, ";"), context.Canceled.Error()) {
		t.Errorf("partial = %v imports = %d errors = %v; want a cancelled parse", res.Partial, len(res.Imports), res.Errors)
	}
}

func TestBackendDescription(t *testing.T) {
	b := New()
	if b.Name() != "native" {
		t.Errorf("name = %q", b.Name())
	}
	if ok, _ := b.Available(); !ok {
		t.Error("native backend not available")
	}
	c := b.Capabilities()
	if !c.ParseHeaders || !c.ParseImports || !c.ExtractStrings || !c.CalcEntropy || c.Decompile || c.CallGraph || c.CrossRefs {
		t.Errorf("capabilities = %+v", c)
	}
}

// ---- Strings ----

func utf16le(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func TestExtractStrings(t *testing.T) {
	var data []byte
	data = append(data, 0x00, 0x01)
	data = append(data, "hello world"...) // ascii at 2
	data = append(data, 0x00, 0xff, 0x00) // ends it; offset now 16
	data = append(data, "abc"...)         // too short
	data = append(data, 0x01)             // offset 20; ('c', 0x01) is not a UTF-16 character
	data = append(data, utf16le("WideString")...)
	data = append(data, 0x00, 0x00)
	data = append(data, "tail-string"...) // at end of file, no terminator
	path := writeFixture(t, "blob", data)

	got, err := ExtractStrings(path, 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	var desc []string
	for _, s := range got {
		desc = append(desc, fmt.Sprintf("%d:%s:%s", s.Offset, s.Encoding, s.Value))
	}
	expectList(t, "strings", desc, []string{
		"2:ascii:hello world",
		"20:utf-16le:WideString",
		fmt.Sprintf("%d:ascii:tail-string", len(data)-len("tail-string")),
	})

	limited, err := ExtractStrings(path, 4, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 2 || limited[0].Value != "hello world" || limited[1].Value != "WideString" {
		t.Errorf("maxStrings=2 gave %+v, want the first two by offset", limited)
	}

	if _, err := ExtractStrings(t.TempDir()+"/missing", 4, 0); err == nil {
		t.Error("missing file gave no error")
	}
}

func TestExtractStringsEmptyFile(t *testing.T) {
	got, err := ExtractStrings(writeFixture(t, "empty", nil), 4, 0)
	if err != nil || len(got) != 0 {
		t.Errorf("empty file: %v, %v", got, err)
	}
}

func TestEntropyThresholds(t *testing.T) {
	if IsHighEntropy(7.0) || !IsHighEntropy(7.01) {
		t.Error("IsHighEntropy threshold is not > 7.0")
	}
	if IsPossiblyPacked(6.5) || !IsPossiblyPacked(6.51) {
		t.Error("IsPossiblyPacked threshold is not > 6.5")
	}
	path := writeFixture(t, "uniform", func() []byte {
		b := make([]byte, 256*4)
		for i := range b {
			b[i] = byte(i)
		}
		return b
	}())
	e, err := CalculateEntropyFromFile(path)
	if err != nil || math.Abs(e-8) > 1e-9 {
		t.Errorf("uniform file entropy = %v, %v; want 8", e, err)
	}
	if _, err := CalculateEntropyFromFile(path + ".missing"); err == nil {
		t.Error("missing file gave no error")
	}
	_ = os.Remove(path)
}
