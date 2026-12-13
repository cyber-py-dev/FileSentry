# FileSentry: Architecture

A command-line C++17 tool that identifies a file's real format from its binary signature, compares it with the filename extension, and produces a risk-labelled triage report. Files are only ever **read**, never executed.

## 1. Constraints

| Item | Decision |
|---|---|
| Language | C++17 |
| Compiler | g++ on Linux Mint |
| Dependencies | None. Standard library only |
| Interface | Command-line menu |
| Memory | No raw `new`/`delete`, no C-style strings. Use `std::string`, `std::vector` |
| Safety | Never execute inspected files. Bounds-check every read. Never trust values read from a file |
| Out of scope | GUI, database, network, malware detection, deep file parsing |

## 2. Project layout

```
FileSentry/
  src/
    main.cpp          menu, user input, calls into other modules
    types.h           shared enums and structs (no logic)
    signature.h/.cpp  signature table + detectFormat()
    rules.h/.cpp      extension map, container rule, compareExtension()
    pe_check.h/.cpp   PE header sanity check
    sha256.h/.cpp     manual SHA-256 (FIPS 180-4)
    risk.h/.cpp       assignRisk()
    scanner.h/.cpp    inspectFile(), scanFolder()
    report.h/.cpp     console output + report file writer
  testfiles/          sample files for testing and demo
  reports/            generated reports
  Makefile
  plan.md
  architecture.md
```

Each module has one job. Dependencies flow downward only: `main` calls `scanner`, `scanner` calls the rest, and nothing calls `main`.

## 3. Data flow

```
user input (file or folder path)
        |
        v
  scanner: inspectFile(path)
        |
        |-- read header bytes (first 16)         -> signature: detectFormat()
        |-- file extension (lowercase)           -> rules: compareExtension()
        |-- if detected is MZ                    -> pe_check: checkPE()
        |-- stream whole file                    -> sha256: hashFile()
        |-- combine all of the above             -> risk: assignRisk()
        v
     FileResult
        |
        v
  report: print to console, save report file
```

## 4. Core types (`types.h`)

```cpp
enum class Format { PDF, PNG, JPEG, GIF, ZIP, RAR, SevenZip, PE, ELF, MZ_INVALID_PE, Unknown };

enum class Category { Document, Image, Archive, Executable, Unknown };

enum class ExtStatus { Match, ContainerMatch, Mismatch, UnknownSignature, NoExtension };

enum class Risk { Low, Medium, High };

struct Signature {
    Format format;
    std::string name;                 // "PDF document"
    std::vector<std::uint8_t> bytes;  // magic bytes
    std::size_t offset;               // 0 for all current entries
};

struct FileResult {
    std::string path;
    std::uintmax_t size = 0;
    std::string extension;            // lowercase, no dot
    Format detected = Format::Unknown;
    ExtStatus extStatus = ExtStatus::NoExtension;
    bool peChecked = false;
    bool peValid = false;
    std::string sha256;               // 64 hex chars, empty on error
    Risk risk = Risk::Medium;
    std::string note;                 // one-line human-readable explanation
    std::string error;                // non-empty if file could not be read
    bool skipped = false;             // true for symbolic links (not inspected)
};
```

## 5. Module specifications

### 5.1 signature
Reads nothing itself. Receives the header bytes.

```cpp
Format detectFormat(const std::vector<std::uint8_t>& header);
std::string formatName(Format f);
Category categoryOf(Format f);
```

Signature table (all at offset 0):

| Format | Bytes (hex) |
|---|---|
| PDF | 25 50 44 46 |
| PNG | 89 50 4E 47 0D 0A 1A 0A |
| JPEG | FF D8 FF |
| GIF | 47 49 46 38 37 61 or 47 49 46 38 39 61 |
| ZIP | 50 4B 03 04 (also 50 4B 05 06 for empty archives) |
| RAR | 52 61 72 21 1A 07 |
| 7z | 37 7A BC AF 27 1C |
| PE (starts with MZ) | 4D 5A |
| ELF | 7F 45 4C 46 |

Rules:
- A match requires `header.size() >= signature.size()`. A shorter file never matches.
- Check longer signatures before shorter ones (PNG before JPEG-style 3-byte checks) to avoid false hits.
- MZ alone is not enough. The caller must run `checkPE()` and set `MZ_INVALID_PE` if it fails.

### 5.2 rules
```cpp
std::string getExtension(const std::string& path);          // lowercase, no dot
ExtStatus compareExtension(Format detected, const std::string& ext);
```

Extension map (extension -> expected format):

| Extensions | Expected format |
|---|---|
| pdf | PDF |
| png | PNG |
| jpg, jpeg | JPEG |
| gif | GIF |
| zip | ZIP |
| rar | RAR |
| 7z | SevenZip |
| exe, dll, sys | PE |
| elf, so | ELF |

**Extensionless files:** a file with no extension always returns `NoExtension`, whatever its detected format. It is never matched against the map. An extensionless Linux executable is therefore rated Medium (R3), which is intended.

**Container rule:** if detected is `ZIP` and the extension is one of `docx, xlsx, pptx, odt, ods, odp, jar, apk, epub`, return `ContainerMatch`. These formats are ZIP files internally and must not be flagged.

Decision order in `compareExtension()`:
1. No extension -> `NoExtension`
2. Detected is `Unknown` -> `UnknownSignature`
3. Container rule applies -> `ContainerMatch`
4. Map says extension expects the detected format -> `Match`
5. Otherwise -> `Mismatch`

### 5.3 pe_check
```cpp
bool checkPE(std::ifstream& file, std::uintmax_t fileSize);
```

Steps (all reads bounds-checked against `fileSize`):
1. Fail if `fileSize < 64`.
2. Seek to byte `0x3C`. Read 4 bytes as a little-endian unsigned integer: `e_lfanew`.
3. Fail if `e_lfanew + 4 > fileSize`.
4. Seek to `e_lfanew`. Read 4 bytes.
5. Pass only if they equal `50 45 00 00` ("PE\0\0").

Never trust `e_lfanew` before step 3. A file can contain any value there.

### 5.4 sha256
```cpp
std::string hashFile(const std::string& path);   // 64 lowercase hex chars, "" on failure
```

- Implements FIPS 180-4 by hand. No library.
- Reads in 64-byte blocks (or a larger buffer split into blocks). Never loads the whole file into memory.
- Padding: append `0x80`, zero bytes, then the 64-bit big-endian message length in bits.
- Use `std::uint32_t` for words and `std::uint64_t` for the length. Right-rotate: `(x >> n) | (x << (32 - n))`.
- Verify with these test vectors before using it anywhere:

| Input | Expected SHA-256 |
|---|---|
| empty file | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `abc` (3 bytes) | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |

Cross-check any real file with `sha256sum <file>` in the terminal.

### 5.5 risk
```cpp
Risk assignRisk(Format detected, ExtStatus status, Category claimedCategory);
```

Apply in this order, first match wins:

| # | Condition | Risk |
|---|---|---|
| R1 | Detected is `PE`, `ELF` or `MZ_INVALID_PE`, and the extension claims a document, image or archive | **High** |
| R2 | Status is `Match` or `ContainerMatch` | **Low** |
| R3 | Anything else (Mismatch, UnknownSignature, NoExtension) | **Medium** |

`claimedCategory` comes from the extension (pdf/docx/txt -> Document, png/jpg/gif -> Image, zip/rar/7z -> Archive, exe/dll/so -> Executable).

Known limitation: a genuine `.txt` file has no signature, so it is reported `UnknownSignature` / Medium. Optional later improvement: treat text extensions with printable-only content as Low.

### 5.6 scanner
```cpp
FileResult inspectFile(const std::string& path);
std::vector<FileResult> scanFolder(const std::string& folder);
```

`inspectFile` steps:
1. If the path is a symbolic link, set `skipped = true`, `note = "symbolic link skipped"` and return. Then check the path is a regular file; otherwise set `error` and return.
2. Get size with `std::filesystem::file_size`.
3. Open with `std::ifstream(path, std::ios::binary)`. On failure set `error`.
4. Read up to 16 bytes into a `vector<uint8_t>`; resize to `file.gcount()`.
5. `detectFormat()`. If `MZ`, call `checkPE()` and set `MZ_INVALID_PE` on failure.
6. `compareExtension()`, `hashFile()`, `assignRisk()`, build `note`.

`scanFolder`:
- Use `std::filesystem::recursive_directory_iterator` with `directory_options::skip_permission_denied` and an `std::error_code` overload so one bad entry never crashes the scan.
- Check `entry.is_symlink()` **first**. If true, record a result with `skipped = true` and move on. (`is_regular_file()` on an entry follows the link to its target, so the explicit symlink check is required.)
- Process regular files only.
- Call `inspectFile` for each. One failure must not stop the scan.

### 5.7 report
```cpp
void printResult(const FileResult& r);
bool saveReport(const std::vector<FileResult>& results, const std::string& outPath);
```

Report file layout:

```
FileSentry Triage Report
Generated : 2026-12-13 14:05:32
Target    : testfiles/
Files     : 6

[1] invoice.pdf
    Size      : 61440 bytes
    Detected  : Linux executable (ELF)
    Extension : pdf  -> MISMATCH
    SHA-256   : <64 hex chars>
    Risk      : HIGH
    Note      : Executable content under a document extension

...

Summary
    Low    : 3
    Medium : 2
    High   : 1
    Errors : 0
    Skipped: 0   (symbolic links)
```

- Timestamp via `<chrono>` + `std::localtime` (use `std::put_time`).
- File name: `reports/filesentry_report_YYYYMMDD_HHMMSS.txt`. Create `reports/` if missing.

### 5.8 main (menu)
```
1. Inspect a single file
2. Scan a folder
3. Show supported formats
4. Exit
```
- Read input with `std::getline`, never `cin >>` for paths (paths contain spaces).
- Validate the menu choice. Re-prompt on bad input.
- After a folder scan, ask whether to save a report.

## 6. Error handling

| Situation | Behaviour |
|---|---|
| Path does not exist | Message, back to menu |
| Not a regular file | Message, back to menu |
| Symbolic link | Not inspected. Counted under Skipped in the summary |
| Cannot open (permission) | `error` set, counted under Errors in summary |
| Empty file (size 0) | Detected `Unknown`, Medium, valid SHA-256 of empty input |
| File shorter than a signature | Signature does not match, no out-of-range read |
| Invalid menu input | Re-prompt |

## 7. Security principles

1. Inspected files are opened read-only and never executed, loaded or parsed beyond the header checks above. Symbolic links are never followed, so a link cannot redirect the scan to files outside the chosen folder.
2. Every read is bounds-checked. Values from the file (like `e_lfanew`) are untrusted.
3. Standard containers only. No `strcpy`, no raw arrays sized by file data.
4. A signature match is a clue, not proof of safety or validity. The report must not claim a file is "safe" or "malware".

## 8. Test files

| File | How to make it | Expected result |
|---|---|---|
| real.pdf | any genuine PDF | PDF, Match, Low |
| real.docx | any genuine Word file | ZIP, ContainerMatch, Low |
| photo.png | any genuine PNG | PNG, Match, Low |
| invoice.pdf | copy `/bin/ls`, rename | ELF, Mismatch, **High** |
| fake_photo.jpg | text file renamed | Unknown, UnknownSignature, Medium |
| fake_mz.pdf | file beginning `MZ` plus junk (make with a hex editor or `printf 'MZ' > fake_mz.pdf`) | MZ_INVALID_PE, **High** |
| empty.txt | `touch empty.txt` | Unknown, Medium |
| archive.zip | `zip a.zip somefile` | ZIP, Match, Low |
| link_to_pdf | `ln -s real.pdf link_to_pdf` | Skipped (symbolic link) |

Compile flags for development:
`g++ -std=c++17 -Wall -Wextra -Wpedantic -g -fsanitize=address,undefined src/*.cpp -o filesentry`