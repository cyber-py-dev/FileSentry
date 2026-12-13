// FileSentry - scanner module (architecture section 5.6).

#include "scanner.h"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

#include "pe_check.h"
#include "risk.h"
#include "rules.h"
#include "sha256.h"
#include "signature.h"

namespace {

// Builds a one-line note for the report.
std::string makeNote(const FileResult& r) {
    if (r.risk == Risk::High) {
        // Say which fake group the executable is wearing.
        const Category claimed = claimedCategoryOf(r.extension);
        if (claimed == Category::Document) {
            return "Executable content under a document extension";
        }
        if (claimed == Category::Image) {
            return "Executable content under an image extension";
        }
        if (claimed == Category::Archive) {
            return "Executable content under an archive extension";
        }
        return "Executable content under a non-executable extension";
    }
    if (r.extStatus == ExtStatus::ContainerMatch) {
        return "Container format matches the extension";
    }
    if (r.extStatus == ExtStatus::Match) {
        return "Extension matches the content";
    }
    if (r.extStatus == ExtStatus::UnknownSignature) {
        return "No signature; type cannot be confirmed";
    }
    if (r.extStatus == ExtStatus::NoExtension) {
        return "No extension to compare";
    }
    return "Extension does not match the content";
}

}  // namespace

// Inspects one path and builds its result. Reads only; never runs the file.
FileResult inspectFile(const std::string& path) {
    FileResult r;
    r.path = path;

    // Step 1: check for a symbolic link FIRST. is_regular_file() would follow
    // the link and inspect its target, which we must never do.
    std::error_code ec;
    if (std::filesystem::is_symlink(std::filesystem::symlink_status(path, ec))) {
        r.skipped = true;
        r.note = "symbolic link skipped";
        return r;
    }

    // Only regular files are inspected.
    if (!std::filesystem::is_regular_file(path, ec)) {
        r.error = "not a regular file";
        return r;
    }

    // Step 2: get the size. A stat() error is reported, not fatal.
    r.size = std::filesystem::file_size(path, ec);
    if (ec) {
        r.error = "cannot read the file size";
        return r;
    }

    // Step 3: open in binary mode, read-only. On failure (often a permission
    // problem) the result carries an error and the scan goes on.
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        r.error = "cannot open the file";
        return r;
    }

    // Step 4: read up to 16 bytes and keep the count that really arrived.
    std::vector<std::uint8_t> header(16);
    file.read(reinterpret_cast<char*>(header.data()),
              static_cast<std::streamsize>(header.size()));
    header.resize(static_cast<std::size_t>(file.gcount()));

    // Step 5: name the real format. "MZ" alone is not proof of a PE file,
    // so run the header check and demote the result if it fails.
    r.detected = detectFormat(header);
    if (r.detected == Format::PE) {
        r.peChecked = true;
        r.peValid = checkPE(file, r.size);
        if (!r.peValid) {
            r.detected = Format::MZ_INVALID_PE;
        }
    }

    // Step 6: extension, hash, risk and the note.
    r.extension = getExtension(path);
    r.extStatus = compareExtension(r.detected, r.extension);
    r.sha256 = hashFile(path);
    r.risk = assignRisk(r.detected, r.extStatus, claimedCategoryOf(r.extension));
    r.note = makeNote(r);
    return r;
}

// Walks the folder tree and returns one result per file or link.
std::vector<FileResult> scanFolder(const std::string& folder) {
    std::vector<FileResult> results;

    // skip_permission_denied keeps an unreadable folder from throwing.
    // The error_code overload keeps a bad entry from throwing either.
    std::error_code ec;
    std::filesystem::recursive_directory_iterator it(
        folder, std::filesystem::directory_options::skip_permission_denied, ec);
    const std::filesystem::recursive_directory_iterator end;

    if (ec) {
        // The folder itself could not be opened.
        FileResult r;
        r.path = folder;
        r.error = "cannot open the folder";
        results.push_back(r);
        return results;
    }

    while (it != end) {
        const std::filesystem::directory_entry entry = *it;
        const std::string lastPath = entry.path().string();

        // Check the link state FIRST, before any call that follows the link.
        std::error_code entryEc;
        if (entry.is_symlink(entryEc)) {
            // Record it as skipped and do not descend into it.
            FileResult r;
            r.path = entry.path().string();
            r.skipped = true;
            r.note = "symbolic link skipped";
            results.push_back(r);
        } else if (entry.is_regular_file(entryEc)) {
            // A failure inside inspectFile becomes an error result, not a stop.
            results.push_back(inspectFile(entry.path().string()));
        }

        // Move to the next entry. If this fails, the iterator is no longer
        // valid, so we cannot continue safely. Record the failure and stop;
        // silently dropping the rest of the tree would hide what happened.
        it.increment(ec);
        if (ec) {
            FileResult r;
            r.path = lastPath.empty() ? folder : lastPath;
            r.error = "scan interrupted: " + ec.message();
            results.push_back(r);
            break;
        }
    }
    return results;
}
