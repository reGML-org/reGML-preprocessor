#pragma once
#include <cstdint>
#include <filesystem>

namespace regml {

struct AotCompileSummary {
    std::uint32_t scripts_scanned = 0;
    std::uint32_t scripts_compiled = 0;
    std::uint32_t total_code_bytes = 0;
    std::uint32_t total_debug_entries = 0;
    std::uint32_t total_const_folds = 0;
    std::uint32_t total_strength_reduces = 0;
    std::uint32_t total_fused_ops = 0;
    std::filesystem::path output_path;
};

AotCompileSummary compile_dsi_aot(const std::filesystem::path &package_path,
                                  const std::filesystem::path &out_dir,
                                  std::uint32_t max_code_bytes = 256u * 1024u);

} // namespace regml
