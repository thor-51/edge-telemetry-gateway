// Command-line helper shared by the three programs.
#pragma once

#include <string>
#include <vector>

namespace etg::cli {

// Accepts both "--name value" and "--name=value": the second is split into
// the first before the programs parse their arguments. Only arguments that
// start with "--" are split, at the first '=', so values may contain '='.
class Args {
public:
    Args(int argc, char** argv) {
        for (int i = 0; i < argc; ++i) {
            const std::string a = argv[i];
            const auto eq = a.find('=');
            if (i > 0 && a.rfind("--", 0) == 0 && eq != std::string::npos && eq > 2) {
                store_.push_back(a.substr(0, eq));
                store_.push_back(a.substr(eq + 1));
            } else {
                store_.push_back(a);
            }
        }
        for (std::string& s : store_) ptrs_.push_back(s.data());
        ptrs_.push_back(nullptr);
    }
    Args(const Args&) = delete;
    Args& operator=(const Args&) = delete;

    int argc() const noexcept { return static_cast<int>(store_.size()); }
    char** argv() noexcept { return ptrs_.data(); }

private:
    std::vector<std::string> store_;
    std::vector<char*> ptrs_;
};

}  // namespace etg::cli
