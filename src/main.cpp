// FileSentry - Phase 4
// Purpose: show the title and menu, print the first 16 bytes of a file in hex,
// name the real format, compare it with the extension, and show a risk label.
// Options 2 (folder scan) and 3 (supported formats) come in later phases.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

#include "risk.h"
#include "rules.h"
#include "signature.h"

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

// Reads up to 16 bytes from the start of a file, prints them in hex,
// and prints the format that the bytes belong to.
// It only reads; it never runs the file.
void showFilePreview(const std::string& path) {
    // A first check gives a clear message for a bad path.
    std::error_code ec;
    if (!std::filesystem::exists(path, ec)) {
        std::cout << "Error: file not found: " << path << '\n';
        return;
    }
    if (!std::filesystem::is_regular_file(path, ec)) {
        std::cout << "Error: not a regular file: " << path << '\n';
        return;
    }

    // std::ios::binary stops the system from changing line endings.
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        std::cout << "Error: cannot open: " << path << '\n';
        return;
    }

    // Ask for 16 bytes. A short file gives fewer bytes, not an error.
    std::vector<std::uint8_t> header(16);
    file.read(reinterpret_cast<char*>(header.data()),
              static_cast<std::streamsize>(header.size()));

    // gcount() tells how many bytes were really read. Cut the vector to that size.
    header.resize(static_cast<std::size_t>(file.gcount()));

    if (header.empty()) {
        std::cout << "The file is empty (0 bytes).\n";
    } else {
        // Print each byte as two hex digits, for example 25 50 44 46.
        std::cout << "First " << header.size() << " byte(s) of " << path << ":\n";
        for (std::size_t i = 0; i < header.size(); ++i) {
            if (i > 0) {
                std::cout << ' ';
            }
            // A uint8_t prints as a letter, so cast it to unsigned int first.
            std::cout << std::hex << std::setw(2) << std::setfill('0')
                      << static_cast<unsigned int>(header[i]);
        }
        // Return to normal numbers, so later output is not in hex.
        std::cout << std::dec << '\n';
    }

    // Name the real format from the same bytes. An empty header gives Unknown.
    const Format detected = detectFormat(header);
    std::cout << "Detected : " << formatName(detected) << '\n';

    // Compare the real format with the extension. getExtension makes the
    // extension lowercase, then compareExtension follows the decision order.
    const std::string ext = getExtension(path);
    const ExtStatus status = compareExtension(detected, ext);
    std::cout << "Extension: " << (ext.empty() ? std::string("(none)") : ext)
              << " -> " << extStatusName(status) << '\n';

    // The risk needs the group that the extension claims to be.
    const Category claimed = claimedCategoryOf(ext);
    std::cout << "Risk      : " << riskName(assignRisk(detected, status, claimed)) << '\n';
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
            // Ask for a path, then print its first bytes.
            std::cout << "Enter the file path: ";
            std::string path;
            if (!std::getline(std::cin, path)) {
                break;
            }
            showFilePreview(path);
        } else if (line == "2" || line == "3") {
            // These options come in later phases.
            std::cout << "This option is not ready yet.\n";
        } else {
            // Any other input is a bad choice. Show the menu again.
            std::cout << "Invalid choice. Enter 1, 2, 3 or 4.\n";
        }
    }

    return 0;
}
