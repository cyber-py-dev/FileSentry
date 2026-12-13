// FileSentry - Phase 0
// Purpose: show the program title and the main menu.
// Only option 4 (Exit) works in this phase. The other options print a notice.

#include <iostream>
#include <string>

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
        } else if (line == "1" || line == "2" || line == "3") {
            // These options come in later phases.
            std::cout << "This option is not ready yet (Phase 0).\n";
        } else {
            // Any other input is a bad choice. Show the menu again.
            std::cout << "Invalid choice. Enter 1, 2, 3 or 4.\n";
        }
    }

    return 0;
}
