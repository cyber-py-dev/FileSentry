// FileSentry - shared types (architecture section 4).
// This file has no logic. It only names things that several modules share.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

// The real format found from the first bytes of a file.
enum class Format {
    PDF,
    PNG,
    JPEG,
    GIF,
    ZIP,
    RAR,
    SevenZip,
    PE,
    ELF,
    MZ_INVALID_PE,
    Unknown
};

// A broad group for a format. The risk rules use this.
enum class Category { Document, Image, Archive, Executable, Unknown };

// How the real format relates to the file name extension.
enum class ExtStatus { Match, ContainerMatch, Mismatch, UnknownSignature, NoExtension };

// The danger label in the report.
enum class Risk { Low, Medium, High };

// One row of the signature table: a format, its display name, its magic bytes
// and where in the file those bytes must start (0 means the first byte).
struct Signature {
    Format format;
    std::string name;
    std::vector<std::uint8_t> bytes;
    std::size_t offset;
};

// Everything FileSentry learns about one file.
struct FileResult {
    std::string path;
    std::uintmax_t size = 0;
    std::string extension;  // lowercase, no dot
    Format detected = Format::Unknown;
    ExtStatus extStatus = ExtStatus::NoExtension;
    bool peChecked = false;
    bool peValid = false;
    std::string sha256;  // 64 hex chars, empty on error
    Risk risk = Risk::Medium;
    std::string note;   // one-line human-readable explanation
    std::string error;  // non-empty if file could not be read
    bool skipped = false;  // true for symbolic links (not inspected)
};
