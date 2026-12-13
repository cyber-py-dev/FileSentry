# FileSentry: Build Plan

Read `architecture.md` first. It defines the modules, types and rules. This file defines the **order** to build them in.

## Working rules (follow strictly)

1. **One phase at a time.** Do not start a phase until the previous phase's "Done when" checks pass.
2. **Small steps.** Write one function at a time, compile, run, test.
3. **Explain everything.** Each new piece of code comes with a plain-language explanation of what each line does and why. The author must be able to explain every line to the lab instructor.
4. **No external libraries.** Standard library only.
5. **Compile clean.** `g++ -std=c++17 -Wall -Wextra -Wpedantic` must produce no warnings.
6. **Never execute inspected files.** Read-only, always.
7. **Commit after every phase** with `git commit -m "Phase N: <name>"`.
8. **Do not add features** that are not in `architecture.md`.

## Phase checklist

- [ ] Phase 0: Setup
- [ ] Phase 1: Read a file's first bytes
- [ ] Phase 2: Signature table and detection
- [ ] Phase 3: Extension comparison and container rule
- [ ] Phase 4: Risk label
- [ ] Phase 5: Folder scan
- [ ] Phase 6: Report export
- [ ] Phase 7: PE sanity check
- [ ] Phase 8: SHA-256
- [ ] Phase 9: Polish, tests, demo preparation

---

## Phase 0: Setup
**Goal:** working project skeleton.
- Check what is installed: `g++ --version`, `gdb --version`, `make --version`, `git --version`. Install only what is missing (for example `sudo apt install git`).
- Create the folder layout from `architecture.md`.
- `git init`, add a `.gitignore` containing `filesentry` and `reports/`.
- Write `main.cpp` that prints "FileSentry" and the menu (menu does nothing yet).
- Write a `Makefile` (or a single compile command saved in a text note).

**Done when:** it compiles with zero warnings and the menu displays and exits on option 4.

## Phase 1: Read a file's first bytes
**Goal:** open any file in binary mode and print its first 16 bytes in hex.
- Use `std::ifstream` with `std::ios::binary`.
- Read into `std::vector<std::uint8_t>`. Use `file.read(...)` and `file.gcount()`.
- Print with `std::hex`, `std::setw(2)`, `std::setfill('0')`.
- Handle: file not found, empty file.

**Done when:** `real.pdf` shows `25 50 44 46 ...` and a nonexistent path shows an error, not a crash. (`invoice.pdf` is reserved for the renamed ELF test and the demo.)

## Phase 2: Signature table and detection
**Goal:** name the real format.
- Create `types.h` and `signature.h/.cpp` as specified.
- Fill the signature table. Implement `detectFormat()`.
- Menu option 1 now prints the detected format name.

**Done when:** each of PDF, PNG, JPEG, ZIP, ELF test files is identified correctly, and a text file shows Unknown.

## Phase 3: Extension comparison and container rule
**Goal:** report Match / ContainerMatch / Mismatch.
- Create `rules.h/.cpp`: `getExtension()` (lowercase), extension map, `compareExtension()`.
- Implement the container rule (docx, xlsx, pptx, jar, apk, and others in the architecture).

**Done when:** a real `.docx` gives ContainerMatch (not Mismatch), a PNG renamed `x.pdf` gives Mismatch, and a file with no extension gives NoExtension.

## Phase 4: Risk label
**Goal:** Low / Medium / High.
- Create `risk.h/.cpp` following rules R1 to R3 exactly, in order.
- Add `claimedCategory` lookup from the extension.
- Print risk in the single-file result.

**Done when:** the renamed ELF `invoice.pdf` is High, the real PDF is Low, and the fake JPG is Medium.

## Phase 5: Folder scan
**Goal:** inspect every file in a folder tree.
- Create `scanner.h/.cpp`. Move per-file logic into `inspectFile()` returning a `FileResult`.
- Implement `scanFolder()` with `recursive_directory_iterator`, `skip_permission_denied` and `std::error_code`.
- Skip symbolic links explicitly with `entry.is_symlink()` before anything else, and count them as Skipped.
- Menu option 2 scans and prints one line per file plus a summary count.

**Done when:** scanning `testfiles/` lists every file correctly, nested folders are included, an unreadable file is reported as an error without stopping the scan, and `link_to_pdf` is reported as Skipped.

## Phase 6: Report export
**Goal:** save findings to a text file.
- Create `report.h/.cpp`: `printResult()` and `saveReport()`.
- Timestamp with `<chrono>` and `std::put_time`. Create `reports/` if missing.
- Match the layout in `architecture.md` section 5.7.

**Done when:** a scan produces a readable report file with a summary of Low / Medium / High / Errors counts.

## Phase 7: PE sanity check
**Goal:** tell real Windows executables from files that merely start with "MZ".
- Create `pe_check.h/.cpp` following the five steps in the architecture exactly.
- Bounds-check every read. Never trust `e_lfanew`.
- In `inspectFile()`, if the detected format is MZ, call `checkPE()` and set `MZ_INVALID_PE` on failure.

**Done when:** `fake_mz.pdf` reports MZ_INVALID_PE and High, and the program never crashes on a 0-byte, 2-byte or 70-byte file starting with MZ.

## Phase 8: SHA-256 (hardest phase, cut candidate)
**Goal:** a correct hash for every file.
- Create `sha256.h/.cpp` per architecture 5.4.
- Build and test it **on its own first** with the two test vectors (empty input, `abc`) before connecting it to the scanner.
- Then compare against `sha256sum` on 3 real files.
- Add the hash to results and the report.

**Done when:** all hashes match `sha256sum` output exactly.

**If time is short:** skip this phase. The core project (Phases 0 to 7, 9) must never be sacrificed to finish hashing. The proposal still stands without it, but mention honestly in the demo that it was not completed. Do not ship a hash function that has not passed the test vectors.

## Phase 9: Polish, tests, demo preparation
- Run every test in `architecture.md` section 8 and tick off the expected results.
- Compile with `-fsanitize=address,undefined` and rerun all tests. Fix anything it reports.
- Check invalid menu input, paths with spaces, and an empty folder.
- Remove dead code and add a short comment above each function.
- Prepare the demo (below).

---

## Demo script (about 5 minutes)
1. Show `testfiles/` contents.
2. Inspect `invoice.pdf` (really an ELF): HIGH mismatch.
3. Inspect `real.docx`: ContainerMatch, Low (shows the ZIP rule).
4. Inspect `fake_mz.pdf`: PE check fails, High.
5. Scan the whole folder. Open the saved report.
6. State the limitation: a signature match is a clue, not proof of safety.

## Questions to be ready to answer
- What are magic bytes and why not trust the extension?
- Why do .docx files start with the ZIP signature?
- Why open files in binary mode?
- What is `e_lfanew` and why must it be bounds-checked?
- How does SHA-256 differ from just comparing file names or sizes?
- What are this tool's limits? (Not an antivirus; signatures can be faked; no deep parsing.)