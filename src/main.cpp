#include "aot_compile.hpp"
#include "error.hpp"
#include "pack_dsi.hpp"
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>

namespace {

void print_usage() {
    std::cout << "Usage:\n"
                 "  regml-preprocessor <data.win> [out-dir] [--scale 1|0.5] [--max-dim N] [--max-rate HZ]\n"
                 "  regml-preprocessor --help\n";
}

std::uint32_t parse_u32(std::string_view text) {
    std::uint32_t value = 0;
    const auto *begin = text.data();
    const auto *end = begin + text.size();
    const auto [ptr, ec] = std::from_chars(begin, end, value);
    if (text.empty() || ec != std::errc{} || ptr != end)
        throw regml::Error(regml::ErrorKind::usage, "expected a nonnegative integer: " + std::string(text));
    return value;
}

} // namespace

int main(int argc, char **argv) {
    try {
        if (argc < 2) {
            print_usage();
            return 1;
        }
        const std::string_view first = argv[1];
        if (first == "--help" || first == "-h") {
            print_usage();
            return 0;
        }
        const std::filesystem::path package_path = first;
        std::filesystem::path out_dir;
        int arg_index = 2;
        if (arg_index < argc && std::string_view(argv[arg_index]).rfind("--", 0) != 0)
            out_dir = argv[arg_index++];
        else if (package_path.has_parent_path())
            out_dir = package_path.parent_path();
        else
            out_dir = ".";

        double scale = 1.0;
        std::uint32_t max_dim = 2048;
        std::uint32_t max_rate = 22050;
        bool build_aot = true;
        bool aot_only = false;
        for (; arg_index < argc; ++arg_index) {
            const std::string_view flag = argv[arg_index];
            if (flag == "--no-aot") {
                build_aot = false;
            } else if (flag == "--aot-only") {
                aot_only = true;
                build_aot = true;
            } else if (flag == "--scale" || flag == "--max-dim" || flag == "--max-rate") {
                if (++arg_index >= argc)
                    throw regml::Error(regml::ErrorKind::usage, "missing value for " + std::string(flag));
                if (flag == "--scale") {
                    const std::string text(argv[arg_index]);
                    char *end = nullptr;
                    errno = 0;
                    const double parsed = std::strtod(text.c_str(), &end);
                    if (text.empty() || errno == ERANGE || end != text.c_str() + text.size() ||
                        !std::isfinite(parsed) || parsed <= 0.0 || parsed > 4.0)
                        throw regml::Error(regml::ErrorKind::usage,
                                           "--scale must be a positive number in (0, 4]");
                    scale = parsed;
                } else if (flag == "--max-dim") {
                    const auto parsed = parse_u32(argv[arg_index]);
                    if (parsed == 0 || parsed > 8192)
                        throw regml::Error(regml::ErrorKind::usage, "--max-dim must be in [1, 8192]");
                    max_dim = parsed;
                } else {
                    const auto parsed = parse_u32(argv[arg_index]);
                    if (parsed < 4000 || parsed > 48000)
                        throw regml::Error(regml::ErrorKind::usage, "--max-rate must be in [4000, 48000]");
                    max_rate = parsed;
                }
            } else {
                throw regml::Error(regml::ErrorKind::usage, "unknown option: " + std::string(flag));
            }
        }
        if (!aot_only) {
            regml::pack_dsi(package_path, out_dir, scale, max_dim);
            regml::pack_dsi_audio(package_path, out_dir, max_rate);
        }
        if (build_aot) {
            regml::compile_dsi_aot(package_path, out_dir);
        }
        return 0;
    } catch (const regml::Error &error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    } catch (const std::exception &error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
}
