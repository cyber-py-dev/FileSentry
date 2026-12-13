// FileSentry - signature module (architecture section 5.1).
// Holds the magic-byte table and names the real format.

#include "signature.h"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "rules.h"

namespace {

// The magic-byte table. The order is on purpose: longer byte sequences come
// first, so a short match cannot hide a longer one.
const std::vector<Signature>& signatureTable() {
    static const std::vector<Signature> table = {
        // PNG: 8 bytes
        {Format::PNG,
         "PNG image",
         {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A},
         0},
        // GIF: two possible 6-byte headers (87a and 89a)
        {Format::GIF, "GIF image", {0x47, 0x49, 0x46, 0x38, 0x37, 0x61}, 0},
        {Format::GIF, "GIF image", {0x47, 0x49, 0x46, 0x38, 0x39, 0x61}, 0},
        // 7z: 6 bytes
        {Format::SevenZip, "7z archive", {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}, 0},
        // RAR: 6 bytes
        {Format::RAR, "RAR archive", {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07}, 0},
        // ZIP: two possible 4-byte headers (a normal archive, an empty archive)
        {Format::ZIP, "ZIP archive", {0x50, 0x4B, 0x03, 0x04}, 0},
        {Format::ZIP, "ZIP archive", {0x50, 0x4B, 0x05, 0x06}, 0},
        // PDF: 4 bytes
        {Format::PDF, "PDF document", {0x25, 0x50, 0x44, 0x46}, 0},
        // ELF: 4 bytes
        {Format::ELF, "Linux executable (ELF)", {0x7F, 0x45, 0x4C, 0x46}, 0},
        // JPEG: 3 bytes
        {Format::JPEG, "JPEG image", {0xFF, 0xD8, 0xFF}, 0},
        // PE: 2 bytes. MZ alone is not proof; the caller must run checkPE().
        {Format::PE, "Windows executable (PE)", {0x4D, 0x5A}, 0},
    };
    return table;
}

}  // namespace

// Compares the header with each row. The first full match wins.
Format detectFormat(const std::vector<std::uint8_t>& header) {
    for (const Signature& sig : signatureTable()) {
        // A short file can never match. This check also keeps the compare in range.
        if (header.size() < sig.offset + sig.bytes.size()) {
            continue;
        }
        // std::equal compares the magic bytes with the header bytes at the same place.
        if (std::equal(sig.bytes.begin(), sig.bytes.end(),
                       header.begin() + static_cast<std::ptrdiff_t>(sig.offset))) {
            return sig.format;
        }
    }
    return Format::Unknown;
}

// Returns a human-readable name for each format.
std::string formatName(Format f) {
    switch (f) {
        case Format::PDF:
            return "PDF document";
        case Format::PNG:
            return "PNG image";
        case Format::JPEG:
            return "JPEG image";
        case Format::GIF:
            return "GIF image";
        case Format::ZIP:
            return "ZIP archive";
        case Format::RAR:
            return "RAR archive";
        case Format::SevenZip:
            return "7z archive";
        case Format::PE:
            return "Windows executable (PE)";
        case Format::ELF:
            return "Linux executable (ELF)";
        case Format::MZ_INVALID_PE:
            return "Invalid PE (MZ only)";
        case Format::Unknown:
            return "Unknown";
    }
    return "Unknown";
}

// Maps a concrete format to its broad group.
Category categoryOf(Format f) {
    switch (f) {
        case Format::PDF:
            return Category::Document;
        case Format::PNG:
        case Format::JPEG:
        case Format::GIF:
            return Category::Image;
        case Format::ZIP:
        case Format::RAR:
        case Format::SevenZip:
            return Category::Archive;
        case Format::PE:
        case Format::ELF:
        case Format::MZ_INVALID_PE:
            return Category::Executable;
        case Format::Unknown:
            return Category::Unknown;
    }
    return Category::Unknown;
}

namespace {

// Turns magic bytes into spaced uppercase hex, for example "25 50 44 46".
std::string toHex(const std::vector<std::uint8_t>& bytes) {
    std::ostringstream out;
    out << std::uppercase << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i > 0) {
            out << ' ';
        }
        out << std::setw(2) << static_cast<int>(bytes[i]);
    }
    return out.str();
}

// Joins strings with a separator.
std::string join(const std::vector<std::string>& items, const std::string& separator) {
    std::string result;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) {
            result += separator;
        }
        result += items[i];
    }
    return result;
}

}  // namespace

// Prints the supported formats. The order follows architecture 5.1.
void printSupportedFormats() {
    static const std::vector<Format> order = {
        Format::PDF,    Format::PNG,  Format::JPEG, Format::GIF, Format::ZIP,
        Format::RAR,    Format::SevenZip, Format::PE, Format::ELF,
    };

    struct Row {
        std::string name;
        std::string bytes;
        std::string extensions;
    };

    std::vector<Row> rows;
    for (const Format format : order) {
        Row row;
        std::vector<std::string> byteParts;

        // Take the name and every magic-byte variant from the signature table.
        for (const Signature& sig : signatureTable()) {
            if (sig.format != format) {
                continue;
            }
            if (row.name.empty()) {
                row.name = sig.name;
            }
            const std::string hex = toHex(sig.bytes);
            if (std::find(byteParts.begin(), byteParts.end(), hex) == byteParts.end()) {
                byteParts.push_back(hex);
            }
        }
        if (row.name.empty()) {
            continue;
        }
        row.bytes = join(byteParts, " or ");

        // Take the extensions from the extension map.
        std::vector<std::string> extensions = extensionsForFormat(format);
        if (format == Format::ZIP) {
            // Container formats are ZIP files inside, so they belong to ZIP.
            const std::vector<std::string> containers = containerExtensions();
            extensions.insert(extensions.end(), containers.begin(), containers.end());
        }
        row.extensions = join(extensions, ", ");
        rows.push_back(row);
    }

    // Size the columns to the widest cell, so no value is cut off.
    std::size_t nameWidth = std::string("Name").size();
    std::size_t bytesWidth = std::string("Magic bytes (hex)").size();
    std::size_t extWidth = std::string("Extensions").size();
    for (const Row& row : rows) {
        nameWidth = std::max(nameWidth, row.name.size());
        bytesWidth = std::max(bytesWidth, row.bytes.size());
        extWidth = std::max(extWidth, row.extensions.size());
    }

    std::cout << "\nSupported formats\n";
    std::cout << "=================\n";
    std::cout << std::left << std::setw(static_cast<int>(nameWidth)) << "Name" << "  "
              << std::setw(static_cast<int>(bytesWidth)) << "Magic bytes (hex)" << "  "
              << "Extensions" << '\n';
    std::cout << std::string(nameWidth, '-') << "  " << std::string(bytesWidth, '-')
              << "  " << std::string(extWidth, '-') << '\n';
    for (const Row& row : rows) {
        std::cout << std::left << std::setw(static_cast<int>(nameWidth)) << row.name << "  "
                  << std::setw(static_cast<int>(bytesWidth)) << row.bytes << "  "
                  << row.extensions << '\n';
    }
}
