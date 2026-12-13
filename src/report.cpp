// FileSentry - report module (architecture section 5.7).

#include "report.h"

#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <ostream>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#include "risk.h"
#include "rules.h"
#include "signature.h"

namespace {

// Gives the local time as a std::tm value.
std::tm localNow() {
    const std::time_t now = std::chrono::system_clock::to_time_t(
        std::chrono::system_clock::now());
    std::tm* tm = std::localtime(&now);
    if (tm == nullptr) {
        return std::tm{};
    }
    return *tm;
}

// Gives the time in the report header format: 2026-12-13 14:05:32.
std::string timestampText(const std::tm& tm) {
    std::ostringstream os;
    os << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return os.str();
}

// Writes one result block in the architecture 5.7 layout.
void writeResult(std::ostream& out, const FileResult& r, std::size_t index) {
    // The report shows the file name, not the whole path, as the layout does.
    std::string name = std::filesystem::path(r.path).filename().string();
    if (name.empty()) {
        name = r.path;
    }
    out << '[' << index << "] " << name << '\n';

    if (r.skipped) {
        out << "    Skipped   : " << r.note << '\n';
    } else if (!r.error.empty()) {
        out << "    Error     : " << r.error << '\n';
    } else {
        out << "    Size      : " << r.size << " bytes\n";
        out << "    Detected  : " << formatName(r.detected) << '\n';
        out << "    Extension : "
            << (r.extension.empty() ? std::string("(none)") : r.extension) << "  -> "
            << extStatusName(r.extStatus) << '\n';
        out << "    SHA-256   : " << r.sha256 << '\n';
        out << "    Risk      : " << riskName(r.risk) << '\n';
        out << "    Note      : " << r.note << '\n';
    }
    out << '\n';
}

}  // namespace

// Prints one result to the console, one field per line.
void printResult(const FileResult& r) {
    if (r.skipped) {
        std::cout << "File      : " << r.path << '\n';
        std::cout << "Status    : SKIPPED (" << r.note << ")\n";
        return;
    }
    if (!r.error.empty()) {
        std::cout << "File      : " << r.path << '\n';
        std::cout << "Status    : ERROR (" << r.error << ")\n";
        return;
    }
    std::cout << "File      : " << r.path << '\n';
    std::cout << "Size      : " << r.size << " bytes\n";
    std::cout << "Detected  : " << formatName(r.detected) << '\n';
    std::cout << "Extension : "
              << (r.extension.empty() ? std::string("(none)") : r.extension) << " -> "
              << extStatusName(r.extStatus) << '\n';
    std::cout << "SHA-256   : " << r.sha256 << '\n';
    std::cout << "Risk      : " << riskName(r.risk) << '\n';
    std::cout << "Note      : " << r.note << '\n';
}

// Builds the default report path: reports/filesentry_report_YYYYMMDD_HHMMSS.txt.
std::string defaultReportPath() {
    const std::tm tm = localNow();
    std::ostringstream os;
    os << "reports/filesentry_report_" << std::put_time(&tm, "%Y%m%d_%H%M%S") << ".txt";
    return os.str();
}

// Writes the report file and its summary; returns false if it cannot be written.
bool saveReport(const std::vector<FileResult>& results, const std::string& target,
                const std::string& outPath) {
    // Create reports/ if it is missing. An existing folder is fine.
    const std::filesystem::path parent = std::filesystem::path(outPath).parent_path();
    if (!parent.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(parent, ec);
        if (ec) {
            return false;
        }
    }

    std::ofstream out(outPath);
    if (!out.is_open()) {
        return false;
    }

    // Header, exactly as architecture 5.7 shows it.
    out << "FileSentry Triage Report\n";
    out << "Generated : " << timestampText(localNow()) << '\n';
    out << "Target    : " << target << '\n';
    out << "Files     : " << results.size() << "\n\n";

    for (std::size_t i = 0; i < results.size(); ++i) {
        writeResult(out, results[i], i + 1);
    }

    // Summary counts.
    int low = 0;
    int medium = 0;
    int high = 0;
    int errors = 0;
    int skipped = 0;
    for (const FileResult& r : results) {
        if (r.skipped) {
            ++skipped;
        } else if (!r.error.empty()) {
            ++errors;
        } else if (r.risk == Risk::Low) {
            ++low;
        } else if (r.risk == Risk::Medium) {
            ++medium;
        } else {
            ++high;
        }
    }

    out << "Summary\n";
    out << "    Low    : " << low << '\n';
    out << "    Medium : " << medium << '\n';
    out << "    High   : " << high << '\n';
    out << "    Errors : " << errors << '\n';
    out << "    Skipped: " << skipped << "   (symbolic links)\n";

    out.close();
    return out.good();
}
