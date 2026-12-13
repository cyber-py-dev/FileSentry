// FileSentry - Phase 6
// Purpose: inspect one file or a whole folder tree, print the findings,
// and save a scan as a timestamped report file.

#include <filesystem>
#include <iostream>
#include <string>
#include <system_error>
#include <vector>

#include "report.h"
#include "risk.h"
#include "rules.h"
#include "scanner.h"
#include "signature.h"
#include "types.h"

namespace {

// Prints the menu. It does nothing else.
void printMenu() {
    std::cout << "\nFileSentry\n";
    std::cout << "==========\n";
    std::cout << "1. Inspect a single file\n";
    std::cout << "2. Scan a folder\n";
    std::cout << "3. Show supported formats\n";
    std::cout << "4. Exit\n";
    std::cout << "Choose an option: ";
}

// Prints one short line for a scan result.
void printScanLine(const FileResult& r, std::size_t index) {
    std::cout << '[' << index << "] " << r.path << " : ";
    if (r.skipped) {
        std::cout << "SKIPPED (" << r.note << ")\n";
    } else if (!r.error.empty()) {
        std::cout << "ERROR (" << r.error << ")\n";
    } else {
        std::cout << formatName(r.detected) << " | "
                  << (r.extension.empty() ? std::string("(none)") : r.extension)
                  << " -> " << extStatusName(r.extStatus) << " | " << riskName(r.risk)
                  << '\n';
    }
}

// Counts the results by group and prints a short summary.
void printSummary(const std::vector<FileResult>& results) {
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

    std::cout << "\nSummary\n";
    std::cout << "    Files  : " << results.size() << '\n';
    std::cout << "    Low    : " << low << '\n';
    std::cout << "    Medium : " << medium << '\n';
    std::cout << "    High   : " << high << '\n';
    std::cout << "    Errors : " << errors << '\n';
    std::cout << "    Skipped: " << skipped << " (symbolic links)\n";
}

}  // namespace

int main() {
    bool running = true;

    // The loop repeats until the user picks 4 or closes the input.
    while (running) {
        printMenu();

        // Read the whole line. A path can contain spaces, so we never use cin >>.
        std::string line;
        if (!std::getline(std::cin, line)) {
            // Input closed (for example Ctrl+D). Leave the loop.
            std::cout << "\nInput closed. Exiting.\n";
            break;
        }

        if (line == "4") {
            std::cout << "Goodbye.\n";
            running = false;
        } else if (line == "1") {
            // Ask for a path, then inspect that one file.
            std::cout << "Enter the file path: ";
            std::string path;
            if (!std::getline(std::cin, path)) {
                break;
            }
            // Use symlink_status: it does not follow the link, so a broken
            // link still reaches inspectFile and is reported as SKIPPED.
            std::error_code ec;
            const std::filesystem::file_status status =
                std::filesystem::symlink_status(path, ec);
            if (ec || status.type() == std::filesystem::file_type::not_found) {
                std::cout << "Error: file not found: " << path << '\n';
            } else {
                printResult(inspectFile(path));
            }
        } else if (line == "2") {
            // Ask for a folder, then inspect every file under it.
            std::cout << "Enter the folder path: ";
            std::string folder;
            if (!std::getline(std::cin, folder)) {
                break;
            }
            std::error_code ec;
            if (!std::filesystem::exists(folder, ec) ||
                !std::filesystem::is_directory(folder, ec)) {
                std::cout << "Error: folder not found: " << folder << '\n';
            } else {
                const std::vector<FileResult> results = scanFolder(folder);
                std::cout << '\n';
                for (std::size_t i = 0; i < results.size(); ++i) {
                    printScanLine(results[i], i + 1);
                }
                printSummary(results);

                // Ask whether to save the findings as a report file.
                std::cout << "\nSave a report? (y/n): ";
                std::string answer;
                if (!std::getline(std::cin, answer)) {
                    break;
                }
                if (answer == "y" || answer == "Y") {
                    // The report shows a folder target with a trailing slash.
                    std::string target = folder;
                    if (!target.empty() && target.back() != '/') {
                        target += '/';
                    }
                    const std::string outPath = defaultReportPath();
                    if (saveReport(results, target, outPath)) {
                        std::cout << "Report saved: " << outPath << '\n';
                    } else {
                        std::cout << "Error: could not save the report to " << outPath
                                  << '\n';
                    }
                }
            }
        } else if (line == "3") {
            // Show every format that the signature table supports.
            printSupportedFormats();
        } else {
            // Any other input is a bad choice. Show the menu again.
            std::cout << "Invalid choice. Enter 1, 2, 3 or 4.\n";
        }
    }

    return 0;
}
