# FileSentry
### Binary File Identification and Digital Forensic Triage Tool

**FileSentry** is a C++17-based digital forensics utility developed as a first-semester Programming Fundamentals project, applying foundational programming concepts to a practical cybersecurity-oriented problem: identifying files through their underlying binary structure rather than relying exclusively on filenames and extensions.

The application examines binary file signatures, evaluates extension-to-content consistency, identifies potential format discrepancies, performs PE header validation, and generates SHA-256 hashes for file integrity verification.

## Core Capabilities

- **Binary Signature Identification:** Recognizes supported file formats through their characteristic magic bytes.
- **Extension Validation:** Compares detected file content against the declared filename extension.
- **Container Format Recognition:** Accounts for ZIP-based formats such as DOCX, XLSX, PPTX, APK, and JAR.
- **PE Header Validation:** Performs basic structural checks to distinguish valid PE signatures from incomplete or invalid MZ headers.
- **SHA-256 Integrity Hashing:** Computes file hashes using a streaming implementation.
- **Forensic Risk Classification:** Assigns triage levels based on detected formats and extension discrepancies.
- **Directory Scanning:** Supports recursive folder inspection, including handling of symbolic links and inaccessible files.
- **Report Generation:** Produces structured inspection results.

## Technical Specifications

| Component | Implementation |
|---|---|
| Language | C++ |
| Standard | C++17 |
| Build system | GNU Make |
| Compiler | G++ |
| Hash algorithm | SHA-256 |
| Dependencies | C++ Standard Library |
| Platform | Linux |

## Supported File Signatures

FileSentry currently recognizes:

- PDF
- PNG
- JPEG
- GIF
- ZIP
- RAR
- 7-Zip
- Windows PE / MZ
- ELF

ZIP-based document and application formats are handled through extension-aware container recognition.

## Project Structure

```text
FileSentry/
├── src/
│   ├── main.cpp
│   ├── signature.cpp
│   ├── rules.cpp
│   ├── pe_check.cpp
│   ├── sha256.cpp
│   ├── risk.cpp
│   ├── scanner.cpp
│   └── report.cpp
├── testfiles/
├── reports/
├── architecture.md
├── plan.md
├── Makefile
└── README.md
```

## Build and Execution

Clone the repository:

```bash
git clone https://github.com/cyber-py-dev/FileSentry.git
cd FileSentry
```

Compile:

```bash
make
```

Run:

```bash
./filesentry
```

Clean build artifacts:

```bash
make clean
```

## Forensic Considerations and Limitations

FileSentry is a file identification and preliminary forensic triage utility, not an antivirus or malware detection engine.

- A matching signature does not establish that a file is safe, authentic, or unmodified.
- Extension-based classification is heuristic and does not establish the internal validity of complex container formats.
- ZIP-based formats are identified through their signatures and extensions; internal archive contents are not deeply parsed.
- PE validation performs basic header checks rather than comprehensive executable analysis.
- SHA-256 provides a cryptographic digest for integrity comparison, not a determination of file safety.

## Project Context

This project originated within the first-semester Programming Fundamentals curriculum. Its development applies core C++ programming principles to concepts drawn from cybersecurity and digital forensics, demonstrating how introductory software engineering techniques can address practical file-analysis requirements.

---

**Author:** Ahmed Ali  
**Project:** FileSentry  
**Repository:** https://github.com/cyber-py-dev/FileSentry
