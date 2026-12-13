// FileSentry - rules module (architecture section 5.2).
// Holds the extension map, the container rule and the extension comparison.

#include "rules.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace {

// Extensions that are ZIP files inside. They must give ContainerMatch, not Mismatch.
const std::vector<std::string>& containerExtensionList() {
    static const std::vector<std::string> list = {
        "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "apk", "epub",
    };
    return list;
}

bool isContainerExtension(const std::string& ext) {
    const std::vector<std::string>& list = containerExtensionList();
    return std::find(list.begin(), list.end(), ext) != list.end();
}

// The extension map from architecture 5.2.
const std::map<std::string, Format>& extensionMap() {
    static const std::map<std::string, Format> map = {
        {"pdf", Format::PDF},      {"png", Format::PNG},
        {"jpg", Format::JPEG},     {"jpeg", Format::JPEG},
        {"gif", Format::GIF},      {"zip", Format::ZIP},
        {"rar", Format::RAR},      {"7z", Format::SevenZip},
        {"exe", Format::PE},       {"dll", Format::PE},
        {"sys", Format::PE},       {"elf", Format::ELF},
        {"so", Format::ELF},
    };
    return map;
}

// Returns nothing when the extension is not in the map.
std::optional<Format> expectedFormat(const std::string& ext) {
    const auto it = extensionMap().find(ext);
    if (it == extensionMap().end()) {
        return std::nullopt;
    }
    return it->second;
}

}  // namespace

// Returns the lowercase extension without the dot.
std::string getExtension(const std::string& path) {
    // std::filesystem takes the part after the last dot.
    // For "notes.tar.gz" it gives ".gz"; for "README" it gives "".
    std::string ext = std::filesystem::path(path).extension().string();

    // Drop the leading dot.
    if (!ext.empty() && ext.front() == '.') {
        ext.erase(ext.begin());
    }

    // Make it lowercase, so "PNG" and "png" behave the same.
    std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return ext;
}

// The decision order is exact, as architecture 5.2 says.
ExtStatus compareExtension(Format detected, const std::string& extension) {
    // 1. No extension: always NoExtension, whatever the real format is.
    if (extension.empty()) {
        return ExtStatus::NoExtension;
    }

    // 2. No known signature: the extension cannot be checked.
    if (detected == Format::Unknown) {
        return ExtStatus::UnknownSignature;
    }

    // 3. A ZIP inside a container extension is correct, not a mismatch.
    if (detected == Format::ZIP && isContainerExtension(extension)) {
        return ExtStatus::ContainerMatch;
    }

    // 4. The map says this extension expects exactly this format.
    const std::optional<Format> expected = expectedFormat(extension);
    if (expected.has_value() && expected.value() == detected) {
        return ExtStatus::Match;
    }

    // 5. Everything else is a mismatch.
    return ExtStatus::Mismatch;
}

// Groups that an extension can claim (architecture 5.5).
// Text and office extensions count as documents, because they have no signature.
Category claimedCategoryOf(const std::string& extension) {
    static const std::vector<std::string> documents = {
        "pdf", "doc",  "docx", "txt", "rtf", "odt", "xls",
        "xlsx", "ppt", "pptx", "csv", "md",  "tex", "log",
    };
    static const std::vector<std::string> images = {
        "png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "webp", "svg", "ico",
    };
    static const std::vector<std::string> archives = {
        "zip", "rar", "7z", "tar", "gz", "bz2", "xz", "jar", "apk", "epub",
    };
    static const std::vector<std::string> executables = {
        "exe", "dll", "sys", "so", "elf", "bin", "com", "scr",
    };

    if (std::find(documents.begin(), documents.end(), extension) != documents.end()) {
        return Category::Document;
    }
    if (std::find(images.begin(), images.end(), extension) != images.end()) {
        return Category::Image;
    }
    if (std::find(archives.begin(), archives.end(), extension) != archives.end()) {
        return Category::Archive;
    }
    if (std::find(executables.begin(), executables.end(), extension) != executables.end()) {
        return Category::Executable;
    }
    return Category::Unknown;
}

// Returns the extensions that the map expects for a format.
std::vector<std::string> extensionsForFormat(Format format) {
    std::vector<std::string> result;
    for (const auto& entry : extensionMap()) {
        if (entry.second == format) {
            result.push_back(entry.first);
        }
    }
    return result;
}

// Returns the container extensions from the container rule.
std::vector<std::string> containerExtensions() {
    return containerExtensionList();
}

// Gives the display label for an extension status.
std::string extStatusName(ExtStatus status) {
    switch (status) {
        case ExtStatus::Match:
            return "MATCH";
        case ExtStatus::ContainerMatch:
            return "CONTAINER MATCH";
        case ExtStatus::Mismatch:
            return "MISMATCH";
        case ExtStatus::UnknownSignature:
            return "UNKNOWN SIGNATURE";
        case ExtStatus::NoExtension:
            return "NO EXTENSION";
    }
    return "UNKNOWN";
}
