#include "aot_compile.hpp"
#include "aot_format.hpp"
#include "bit_cast.hpp"
#include "decoder.hpp"
#include "error.hpp"
#include "package.hpp"
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace regml {
namespace {

constexpr std::uint16_t kNoSlot = 0xFFFFu;
constexpr std::size_t kMaxDsiLocalSlots = 128;

bool parse_argument_name(std::string_view name, int &index, int &variant) noexcept {
    if (!name.starts_with("argument"))
        return false;
    name.remove_prefix(8);
    if (name.empty())
        return false;
    if (name.front() == '[') {
        if (name.size() < 3 || name.back() != ']')
            return false;
        name.remove_prefix(1);
        name.remove_suffix(1);
        variant = 1;
    } else {
        variant = 0;
    }
    if (name.empty())
        return false;
    int value = 0;
    for (const char ch : name) {
        if (ch < '0' || ch > '9')
            return false;
        value = value * 10 + (ch - '0');
        if (value > 1000)
            return false;
    }
    index = value;
    return true;
}

bool excluded_local_slot_name(std::string_view name) noexcept {
    if (name.empty())
        return true;
    if (name == "undefined" || name == "instance_count" || name == "argument_count" ||
        name == "image_number" || name == "infinity")
        return true;
    if (name.starts_with("bbox_") || name.starts_with("sprite_") ||
        name.starts_with("u_") || name.starts_with("tex_"))
        return true;
    return name.find('[') != std::string_view::npos;
}

bool instruction_is_variable_operand(const Instruction &ins) noexcept {
    const auto op = ins.opcode();
    if (op == Opcode::push_i || op == Opcode::push || op == Opcode::push_local ||
        op == Opcode::push_global || op == Opcode::push_builtin)
        return ins.type1 == DataType::variable;
    return op == Opcode::pop && ins.type1 != DataType::int16;
}

struct VariMap {
    std::vector<std::string> names;
    std::unordered_map<std::uint32_t, std::uint32_t> file_offset_to_var_id;
};

struct FuncMap {
    std::vector<std::string> names;
    std::unordered_map<std::uint32_t, std::uint32_t> file_offset_to_func_id;
};

FuncMap build_func_map(const Package &package) {
    FuncMap result;
    const std::uint8_t bc_ver = package.general_info() ? package.general_info()->bytecode_version : 15;
    const auto *func = package.find_chunk("FUNC");
    if (!func)
        return result;
    const auto bytes = package.view();
    const auto base = func->data_offset;
    const auto end = base + func->size;
    if (func->size < 8)
        return result;
    std::size_t pos = base;
    const auto count = bytes.u32(pos);
    pos += 4;
    for (std::uint32_t fi = 0; fi < count && pos + 12 <= end; ++fi) {
        const auto name_ptr = bytes.u32(pos);
        const auto occurrences = bytes.u32(pos + 4);
        const auto first_addr = bytes.u32(pos + 8);
        pos += 12;
        if (name_ptr >= bytes.size()) {
            result.names.emplace_back();
            continue;
        }
        std::size_t str_end = name_ptr;
        while (str_end < bytes.size() && bytes.bytes().data()[str_end] != 0)
            ++str_end;
        result.names.emplace_back(reinterpret_cast<const char *>(bytes.bytes().data() + name_ptr),
                                  str_end - name_ptr);
        if (bc_ver >= 15 && occurrences > 0 && occurrences < 200000 && first_addr < bytes.size()) {
            std::uint32_t addr = first_addr;
            for (std::uint32_t occ = 0; occ < occurrences; ++occ) {
                if (addr + 4 > bytes.size())
                    break;
                result.file_offset_to_func_id[addr] = fi;
                const auto next_word = bytes.u32(addr + 4);
                const std::uint32_t delta = next_word & 0x07FFFFFFu;
                if (delta == 0)
                    break;
                addr += delta;
            }
        }
    }
    return result;
}

VariMap build_vari_map(const Package &package) {
    VariMap result;
    const std::uint8_t bc_ver = package.general_info() ? package.general_info()->bytecode_version : 15;
    const auto *vari = package.find_chunk("VARI");
    if (!vari)
        return result;
    const auto bytes = package.view();
    const auto base = vari->data_offset;
    const auto end = base + vari->size;
    if (vari->size < 12)
        return result;
    const std::size_t entry_size = bc_ver >= 15 ? 20 : 12;
    std::size_t pos = base + (bc_ver >= 15 ? 12 : 0);
    std::uint32_t var_id = 0;
    while (pos + entry_size <= end) {
        const auto name_ptr = bytes.u32(pos);
        if (name_ptr >= bytes.size())
            break;
        std::size_t str_end = name_ptr;
        while (str_end < bytes.size() && bytes.bytes().data()[str_end] != 0)
            ++str_end;
        result.names.emplace_back(reinterpret_cast<const char *>(bytes.bytes().data() + name_ptr),
                                  str_end - name_ptr);
        if (entry_size == 20) {
            const auto occ = bytes.u32(pos + 12);
            const auto first = bytes.u32(pos + 16);
            std::size_t cur = first;
            for (std::uint32_t k = 0; k < occ && cur + 8 <= bytes.size(); ++k) {
                result.file_offset_to_var_id.emplace(static_cast<std::uint32_t>(cur), var_id);
                const std::uint32_t next_word = bytes.u32(cur + 4);
                const std::uint32_t delta = next_word & 0x07FFFFFFu;
                if (delta == 0)
                    break;
                cur += delta;
            }
        }
        ++var_id;
        pos += entry_size;
    }
    return result;
}

struct LocalInfo {
    std::vector<std::uint16_t> insn_slot;
    std::vector<bool> insn_is_true_local;
    std::uint16_t slot_count = 0;
};

LocalInfo compute_local_info(const Program &program, const VariMap &vari) {
    LocalInfo info;
    const auto n = program.instructions.size();
    info.insn_slot.assign(n, kNoSlot);
    info.insn_is_true_local.assign(n, false);

    std::vector<std::pair<std::string_view, std::uint16_t>> slots_by_name;
    auto find_slot = [&](std::string_view name) noexcept -> std::uint16_t {
        for (const auto &[sname, s] : slots_by_name)
            if (sname == name)
                return s;
        return kNoSlot;
    };

    for (std::size_t i = 0; i < n; ++i) {
        const auto &ins = program.instructions[i];
        if (!instruction_is_variable_operand(ins))
            continue;
        const auto file_off = static_cast<std::uint32_t>(program.origin + ins.offset);
        const auto it = vari.file_offset_to_var_id.find(file_off);
        if (it == vari.file_offset_to_var_id.end())
            continue;
        const std::string_view name = vari.names[it->second];
        const auto kind = (ins.reference_value() >> 24) & 0xf8;
        int arg_idx = 0, arg_var = 0;
        const bool is_arg = parse_argument_name(name, arg_idx, arg_var);
        if (is_arg) {
            if (kind != 0xa0)
                continue;
        } else if (excluded_local_slot_name(name)) {
            continue;
        }
        bool local_candidate = false;
        if (kind == 0xa0) {
            const auto scope = regml::bit_cast<std::int16_t>(static_cast<std::uint16_t>(ins.word));
            local_candidate = (scope == -7) || is_arg;
        } else if (kind == 0 || kind == 0x10 || kind == 0x90) {
            local_candidate = true;
        }
        if (!local_candidate)
            continue;
        if (find_slot(name) != kNoSlot)
            continue;
        if (slots_by_name.size() >= kMaxDsiLocalSlots)
            continue;
        slots_by_name.emplace_back(name, static_cast<std::uint16_t>(slots_by_name.size()));
    }

    info.slot_count = static_cast<std::uint16_t>(slots_by_name.size());
    for (std::size_t i = 0; i < n; ++i) {
        const auto &ins = program.instructions[i];
        if (!instruction_is_variable_operand(ins))
            continue;
        const auto file_off = static_cast<std::uint32_t>(program.origin + ins.offset);
        const auto it = vari.file_offset_to_var_id.find(file_off);
        if (it == vari.file_offset_to_var_id.end())
            continue;
        const auto kind = (ins.reference_value() >> 24) & 0xf8;
        const auto scope = regml::bit_cast<std::int16_t>(static_cast<std::uint16_t>(ins.word));
        const auto slot = find_slot(vari.names[it->second]);
        info.insn_slot[i] = slot;
        info.insn_is_true_local[i] = (slot != kNoSlot && kind == 0xa0 && scope == -7);
    }
    return info;
}

class ThumbEmitter {
  public:
    std::vector<std::uint8_t> bytes;
    std::vector<aot::DebugEntry> debug_entries;
    std::vector<char> debug_strings;

    struct LitFixup {
        std::size_t instr_pos = 0;
        std::uint8_t reg = 0;
        std::uint32_t value = 0;
        bool is_rel_target = false;
        std::size_t target_label = 0;
        std::size_t add_pc_pos = 0;
        bool resolved = false;
    };
    struct ShortBranchFixup {
        std::size_t instr_pos = 0;
        std::size_t target_id = 0;
        int cond = -1; // -1 = B, 0..13 = B<cond>
    };

    std::vector<LitFixup> lit_fixups;
    std::vector<ShortBranchFixup> branch_fixups;
    std::vector<std::size_t> labels;

    std::size_t new_label() {
        const auto id = labels.size();
        labels.push_back(std::numeric_limits<std::size_t>::max());
        return id;
    }
    void bind_label(std::size_t id) { labels[id] = bytes.size(); }
    std::size_t pos() const noexcept { return bytes.size(); }

    void emit16(std::uint16_t hw) {
        bytes.push_back(static_cast<std::uint8_t>(hw & 0xFF));
        bytes.push_back(static_cast<std::uint8_t>((hw >> 8) & 0xFF));
    }
    void emit32(std::uint32_t w) {
        bytes.push_back(static_cast<std::uint8_t>(w & 0xFF));
        bytes.push_back(static_cast<std::uint8_t>((w >> 8) & 0xFF));
        bytes.push_back(static_cast<std::uint8_t>((w >> 16) & 0xFF));
        bytes.push_back(static_cast<std::uint8_t>((w >> 24) & 0xFF));
    }
    void patch16(std::size_t at, std::uint16_t hw) {
        bytes[at] = static_cast<std::uint8_t>(hw & 0xFF);
        bytes[at + 1] = static_cast<std::uint8_t>((hw >> 8) & 0xFF);
    }
    void patch32(std::size_t at, std::uint32_t w) {
        bytes[at] = static_cast<std::uint8_t>(w & 0xFF);
        bytes[at + 1] = static_cast<std::uint8_t>((w >> 8) & 0xFF);
        bytes[at + 2] = static_cast<std::uint8_t>((w >> 16) & 0xFF);
        bytes[at + 3] = static_cast<std::uint8_t>((w >> 24) & 0xFF);
    }
    void align4(std::uint16_t pad_hw = 0x46C0) {
        if (bytes.size() & 2)
            emit16(pad_hw);
    }

    std::uint32_t intern_debug_text(std::string_view text) {
        const auto off = static_cast<std::uint32_t>(debug_strings.size());
        debug_strings.insert(debug_strings.end(), text.begin(), text.end());
        debug_strings.push_back('\0');
        return off;
    }
    void mark(std::uint32_t gml_pc, std::uint16_t insn_idx, aot::OpTag tag,
              std::string_view text, std::uint8_t aux = 0) {
        const auto off = text.empty() ? std::numeric_limits<std::uint32_t>::max()
                                      : intern_debug_text(text);
        debug_entries.push_back(aot::DebugEntry{
            static_cast<std::uint32_t>(bytes.size()), gml_pc, off, insn_idx,
            static_cast<std::uint8_t>(tag), aux});
    }

    bool needs_pool_flush() const noexcept {
        for (const auto &lf : lit_fixups) {
            if (!lf.resolved && bytes.size() >= lf.instr_pos && (bytes.size() - lf.instr_pos) > 760)
                return true;
        }
        return false;
    }

    bool flush_pool(bool need_skip_branch) {
        bool any = false;
        for (const auto &lf : lit_fixups) {
            if (!lf.resolved) {
                any = true;
                break;
            }
        }
        if (!any)
            return true;
        std::size_t lbl_after = 0;
        if (need_skip_branch) {
            lbl_after = new_label();
            branch_fixups.push_back({bytes.size(), lbl_after, -1});
            emit16(0xE000);
        }
        align4(0x46C0);
        std::vector<std::pair<std::uint32_t, std::size_t>> dedup;
        for (auto &lf : lit_fixups) {
            if (lf.resolved)
                continue;
            std::size_t addr = std::numeric_limits<std::size_t>::max();
            if (!lf.is_rel_target) {
                for (const auto &[val, paddr] : dedup) {
                    if (val == lf.value) {
                        addr = paddr;
                        break;
                    }
                }
            }
            if (addr == std::numeric_limits<std::size_t>::max()) {
                addr = bytes.size();
                if (!lf.is_rel_target)
                    dedup.emplace_back(lf.value, addr);
                emit32(lf.value);
            }
            const std::size_t pc_aligned = (lf.instr_pos + 4) & ~std::size_t{3};
            if (addr < pc_aligned)
                return false;
            const std::size_t delta = addr - pc_aligned;
            if ((delta & 3) != 0 || (delta >> 2) > 255)
                return false;
            patch16(lf.instr_pos,
                    static_cast<std::uint16_t>(0x4800 | (lf.reg << 8) | (delta >> 2)));
            if (lf.is_rel_target) {
                lf.value = static_cast<std::uint32_t>(addr);
            }
            lf.resolved = true;
        }
        if (need_skip_branch)
            bind_label(lbl_after);
        return true;
    }

    void nop() { emit16(0x46C0); }
    void mov_imm8(int rd, int imm8) { emit16(static_cast<std::uint16_t>(0x2000 | (rd << 8) | (imm8 & 0xFF))); }
    void mov_reg(int rd, int rm) {
        if (rd < 8 && rm < 8)
            emit16(static_cast<std::uint16_t>(0x0000 | (rm << 3) | rd));
        else
            emit16(static_cast<std::uint16_t>(0x4600 | ((rd & 8) << 4) | (rm << 3) | (rd & 7)));
    }
    void cmp_imm8(int rd, int imm8) { emit16(static_cast<std::uint16_t>(0x2800 | (rd << 8) | (imm8 & 0xFF))); }
    void cmp_reg(int rn, int rm) { emit16(static_cast<std::uint16_t>(0x4280 | (rm << 3) | rn)); }
    void add_imm8(int rd, int imm8) { emit16(static_cast<std::uint16_t>(0x3000 | (rd << 8) | (imm8 & 0xFF))); }
    void sub_imm8(int rd, int imm8) { emit16(static_cast<std::uint16_t>(0x3800 | (rd << 8) | (imm8 & 0xFF))); }
    void add_reg(int rd, int rn, int rm) { emit16(static_cast<std::uint16_t>(0x1800 | (rm << 6) | (rn << 3) | rd)); }
    void sub_reg(int rd, int rn, int rm) { emit16(static_cast<std::uint16_t>(0x1A00 | (rm << 6) | (rn << 3) | rd)); }
    void mul_reg(int rd, int rm) { emit16(static_cast<std::uint16_t>(0x4340 | (rm << 3) | rd)); }
    void and_reg(int rd, int rm) { emit16(static_cast<std::uint16_t>(0x4000 | (rm << 3) | rd)); }
    void orr_reg(int rd, int rm) { emit16(static_cast<std::uint16_t>(0x4300 | (rm << 3) | rd)); }
    void eor_reg(int rd, int rm) { emit16(static_cast<std::uint16_t>(0x4040 | (rm << 3) | rd)); }
    void lsl_reg(int rd, int rm) { emit16(static_cast<std::uint16_t>(0x4080 | (rm << 3) | rd)); }
    void asr_reg(int rd, int rm) { emit16(static_cast<std::uint16_t>(0x4100 | (rm << 3) | rd)); }
    void lsl_imm(int rd, int rm, int sh) { emit16(static_cast<std::uint16_t>(0x0000 | ((sh & 31) << 6) | (rm << 3) | rd)); }
    void asr_imm(int rd, int rm, int sh) { emit16(static_cast<std::uint16_t>(0x1000 | ((sh & 31) << 6) | (rm << 3) | rd)); }
    void lsr_imm(int rd, int rm, int sh) { emit16(static_cast<std::uint16_t>(0x0800 | ((sh & 31) << 6) | (rm << 3) | rd)); }
    void neg_reg(int rd, int rm) { emit16(static_cast<std::uint16_t>(0x4240 | (rm << 3) | rd)); }
    void mvn_reg(int rd, int rm) { emit16(static_cast<std::uint16_t>(0x43C0 | (rm << 3) | rd)); }
    void ldr_imm(int rt, int rn, int byte_off) {
        emit16(static_cast<std::uint16_t>(0x6800 | (((byte_off >> 2) & 31) << 6) | (rn << 3) | rt));
    }
    void str_imm(int rt, int rn, int byte_off) {
        emit16(static_cast<std::uint16_t>(0x6000 | (((byte_off >> 2) & 31) << 6) | (rn << 3) | rt));
    }
    void push(int reglist, bool lr) { emit16(static_cast<std::uint16_t>(0xB400 | (lr ? 0x100 : 0) | (reglist & 0xFF))); }
    void pop(int reglist, bool pc) { emit16(static_cast<std::uint16_t>(0xBC00 | (pc ? 0x100 : 0) | (reglist & 0xFF))); }
    void bx_reg(int rm) { emit16(static_cast<std::uint16_t>(0x4700 | (rm << 3))); }
    void blx_reg(int rm) { emit16(static_cast<std::uint16_t>(0x4780 | (rm << 3))); }
    void add_hi_pc(int rd) { emit16(static_cast<std::uint16_t>(0x4478 | (rd & 7))); } // add r0..r7, pc (r15)

    void load_u32(int rd, std::uint32_t v) {
        if (v <= 255u) {
            mov_imm8(rd, static_cast<int>(v));
            return;
        }
        if (v <= 510u) {
            mov_imm8(rd, 255);
            add_imm8(rd, static_cast<int>(v - 255u));
            return;
        }
        const std::uint32_t neg = static_cast<std::uint32_t>(-static_cast<std::int32_t>(v));
        if (neg <= 255u) {
            mov_imm8(rd, static_cast<int>(neg));
            neg_reg(rd, rd);
            return;
        }
        lit_fixups.push_back({bytes.size(), static_cast<std::uint8_t>(rd), v, false, 0, 0, false});
        emit16(static_cast<std::uint16_t>(0x4800 | (rd << 8)));
    }

    void jmp_long(std::size_t target_label) {
        align4(0x46C0);
        const std::size_t ldr_pos = bytes.size();
        emit16(static_cast<std::uint16_t>(0x4800 | (3 << 8))); // ldr r3, [pc, #lit]
        const std::size_t add_pos = bytes.size();
        add_hi_pc(3);
        bx_reg(3);    // bx r3 (delta has | 1 so stays in Thumb mode)
        lit_fixups.push_back({ldr_pos, 3, 0, true, target_label, add_pos, false});
    }

    void b_cond_long(int cond, std::size_t target_label) {
        const auto lbl_skip = new_label();
        branch_fixups.push_back({bytes.size(), lbl_skip, cond ^ 1});
        emit16(static_cast<std::uint16_t>(0xD000 | (((cond ^ 1) & 0xF) << 8)));
        jmp_long(target_label);
        bind_label(lbl_skip);
    }

    void b_short_cond(int cond, std::size_t target_label) {
        branch_fixups.push_back({bytes.size(), target_label, cond});
        emit16(static_cast<std::uint16_t>(0xD000 | ((cond & 0xF) << 8)));
    }
    void b_short_uncond(std::size_t target_label) {
        branch_fixups.push_back({bytes.size(), target_label, -1});
        emit16(0xE000);
    }
    void bl_label(std::size_t target_label) {
        branch_fixups.push_back({bytes.size(), target_label, -2});
        emit16(0xF000);
        emit16(0xF800);
    }

    bool finalize() {
        if (!flush_pool(false))
            return false;
        for (const auto &lf : lit_fixups) {
            if (!lf.is_rel_target)
                continue;
            const std::size_t target = labels[lf.target_label];
            if (target == std::numeric_limits<std::size_t>::max())
                return false;
            const std::int32_t delta = static_cast<std::int32_t>(target) -
                                       static_cast<std::int32_t>(lf.add_pc_pos + 4);
            patch32(lf.value, static_cast<std::uint32_t>(delta) | 1u);
        }
        for (const auto &bf : branch_fixups) {
            const std::size_t target = labels[bf.target_id];
            if (target == std::numeric_limits<std::size_t>::max())
                return false;
            const std::int64_t diff = static_cast<std::int64_t>(target) -
                                      static_cast<std::int64_t>(bf.instr_pos + 4);
            if ((diff & 1) != 0)
                return false;
            const std::int64_t hw = diff / 2;
            if (bf.cond == -2) {
                if (hw < -0x200000 || hw > 0x1FFFFF)
                    return false;
                const auto uhw = static_cast<std::uint32_t>(hw);
                patch16(bf.instr_pos, static_cast<std::uint16_t>(0xF000 | ((uhw >> 11) & 0x7FF)));
                patch16(bf.instr_pos + 2, static_cast<std::uint16_t>(0xF800 | (uhw & 0x7FF)));
            } else if (bf.cond < 0) {
                if (hw < -1024 || hw > 1023)
                    return false;
                patch16(bf.instr_pos, static_cast<std::uint16_t>(0xE000 | (hw & 0x7FF)));
            } else {
                if (hw < -128 || hw > 127)
                    return false;
                patch16(bf.instr_pos, static_cast<std::uint16_t>(0xD000 | ((bf.cond & 0xF) << 8) | (hw & 0xFF)));
            }
        }
        return true;
    }
};

constexpr int kCondEQ = 0;
constexpr int kCondNE = 1;
constexpr int kCondGE = 10;
constexpr int kCondLT = 11;
constexpr int kCondGT = 12;
constexpr int kCondLE = 13;

int gms_cmp_to_thumb_cond(std::uint8_t cmp) noexcept {
    switch (cmp) {
    case 1: return kCondLT;
    case 2: return kCondLE;
    case 3: return kCondEQ;
    case 4: return kCondNE;
    case 5: return kCondGE;
    case 6: return kCondGT;
    default: return -1;
    }
}

std::string cmp_symbol(std::uint8_t cmp) {
    switch (cmp) {
    case 1: return "<";
    case 2: return "<=";
    case 3: return "==";
    case 4: return "!=";
    case 5: return ">=";
    case 6: return ">";
    default: return "?";
    }
}

bool is_pow2_pos(std::int32_t v, int &shift_out) noexcept {
    if (v <= 0)
        return false;
    const auto uv = static_cast<std::uint32_t>(v);
    if ((uv & (uv - 1)) != 0)
        return false;
    int s = 0;
    while ((uv >> s) > 1)
        ++s;
    shift_out = s;
    return true;
}

bool is_i32_type(DataType t) noexcept { return t == DataType::int32 || t == DataType::int16; }

bool try_emit_mul_shift_add(ThumbEmitter &e, int rVal, int rTmp, std::int32_t c) {
    int sh = 0;
    if (is_pow2_pos(c, sh) && sh >= 1 && sh <= 31) {
        e.lsl_imm(rVal, rVal, sh);
        return true;
    }
    switch (c) {
    case 3:  e.lsl_imm(rTmp, rVal, 1); e.add_reg(rVal, rVal, rTmp); return true;
    case 5:  e.lsl_imm(rTmp, rVal, 2); e.add_reg(rVal, rVal, rTmp); return true;
    case 6:  e.lsl_imm(rTmp, rVal, 1); e.add_reg(rVal, rVal, rTmp); e.lsl_imm(rVal, rVal, 1); return true;
    case 7:  e.lsl_imm(rTmp, rVal, 3); e.sub_reg(rVal, rTmp, rVal); return true;
    case 9:  e.lsl_imm(rTmp, rVal, 3); e.add_reg(rVal, rVal, rTmp); return true;
    case 10: e.lsl_imm(rTmp, rVal, 2); e.add_reg(rVal, rVal, rTmp); e.lsl_imm(rVal, rVal, 1); return true;
    case 12: e.lsl_imm(rTmp, rVal, 1); e.add_reg(rVal, rVal, rTmp); e.lsl_imm(rVal, rVal, 2); return true;
    case 15: e.lsl_imm(rTmp, rVal, 4); e.sub_reg(rVal, rTmp, rVal); return true;
    case 17: e.lsl_imm(rTmp, rVal, 4); e.add_reg(rVal, rVal, rTmp); return true;
    default: return false;
    }
}

constexpr int kRegCtx = 4;
constexpr int kRegLocals = 5;
constexpr int kRegTagI32 = 6;
constexpr int kRegHost = 7;

void emit_eval_addr(ThumbEmitter &e, int rAddr, int slot) {
    const int off = aot::kCtxOffEvalStack + slot * 8;
    e.mov_reg(rAddr, kRegCtx);
    if (off <= 255) {
        e.add_imm8(rAddr, off);
    } else {
        e.load_u32(rAddr, static_cast<std::uint32_t>(off));
        e.add_reg(rAddr, rAddr, kRegCtx);
    }
}

void emit_host_call_3(ThumbEmitter &e, int host_off) {
    e.ldr_imm(3, kRegHost, host_off);
    e.blx_reg(3);
}

void emit_host_call(ThumbEmitter &e, int host_off) {
    e.emit16(0xB082);
    e.emit16(0x9300);                 // str r3, [sp, #0]
    e.ldr_imm(3, kRegHost, host_off); // r3 = host->fn
    e.emit16(0x469C);                 // mov ip, r3
    e.emit16(0x9B00);                 // ldr r3, [sp, #0]
    e.emit16(0xB002);                 // add sp, #8
    e.emit16(0x47E0);                 // blx ip
}

void emit_host_call_5(ThumbEmitter &e, int host_off, int rArg4) {
    e.emit16(0xB082);
    e.emit16(static_cast<std::uint16_t>(0x9000 | (rArg4 << 8))); // str rArg4, [sp, #0]
    emit_host_call(e, host_off);
    e.emit16(0xB002); // add sp, #8
}

void emit_store_pc(ThumbEmitter &e, std::uint32_t gml_pc, int sp_depth = -1) {
    e.load_u32(3, gml_pc);
    e.str_imm(3, kRegCtx, aot::kCtxOffGmlPc);
    if (sp_depth >= 0) {
        e.mov_imm8(3, sp_depth);
        e.str_imm(3, kRegCtx, aot::kCtxOffEvalSp);
    }
}

void emit_write_eval_i32(ThumbEmitter &e, int slot, int rVal, int rTmp) {
    const int off = aot::kCtxOffEvalStack + slot * 8;
    if (off + 4 <= 124) {
        e.str_imm(rVal, kRegCtx, off);
        e.str_imm(kRegTagI32, kRegCtx, off + 4);
    } else {
        emit_eval_addr(e, rTmp, slot);
        e.str_imm(rVal, rTmp, 0);
        e.str_imm(kRegTagI32, rTmp, 4);
    }
}

void emit_local_addr(ThumbEmitter &e, int rAddr, std::uint16_t slot) {
    const int off = static_cast<int>(slot) * 8;
    if (off <= 255) {
        e.mov_reg(rAddr, kRegLocals);
        if (off > 0)
            e.add_imm8(rAddr, off);
    } else {
        e.load_u32(rAddr, static_cast<std::uint32_t>(off));
        e.add_reg(rAddr, rAddr, kRegLocals);
    }
}

void emit_release_eval_if_rc(ThumbEmitter &e, int slot) {
    const auto lbl_skip = e.new_label();
    emit_eval_addr(e, 0, slot);
    e.ldr_imm(1, 0, 4); // hi word
    e.load_u32(2, 0xFFF90000u); // RC tags start at 0xFFF90000 (string/pkgstr/array/callable/struct)
    e.cmp_reg(1, 2);
    e.b_short_cond(3 /* CC: < 0xFFF90000 -> non-RC (double/i32/empty/char)! */, lbl_skip);
    emit_host_call_3(e, aot::kHostOffValRelease);
    e.bind_label(lbl_skip);
}

struct CompileStats {
    std::uint32_t compiled_ops = 0;
    std::uint32_t const_folds = 0;
    std::uint32_t strength_reduces = 0;
    std::uint32_t fused_ops = 0;
    bool has_loop = false;
};

struct CompiledScript {
    std::uint32_t code_id = 0;
    std::uint64_t bytecode_hash = 0;
    std::uint16_t entry_pc = 0;
    std::uint16_t flags = 0;
    std::uint16_t expected_local_count = 0;
    std::uint16_t compiled_ops = 0;
    std::vector<std::uint8_t> code;
    std::vector<aot::DebugEntry> debug_entries;
    std::vector<char> debug_strings;
};

bool try_compile_script(std::uint32_t code_id,
                        BinaryView raw_code,
                        const Program &program,
                        const VariMap &vari,
                        const FuncMap &funcs,
                        const std::vector<std::string_view> &str_table,
                        CompiledScript &out,
                        CompileStats &stats) {
    const auto &insns = program.instructions;
    const auto n = insns.size();
    if (n < 4 || n > 4096)
        return false;

    const auto local_info = compute_local_info(program, vari);
    if (local_info.slot_count > kMaxDsiLocalSlots)
        return false;

    std::vector<bool> is_branch_target(n, false);
    std::vector<std::uint32_t> branch_target_idx(n, std::numeric_limits<std::uint32_t>::max());
    bool has_loop = false;
    bool has_unsupported_cf = false;

    for (std::size_t i = 0; i < n; ++i) {
        const auto &ins = insns[i];
        const auto op = ins.opcode();
        if (op == Opcode::call_v ||
            op == Opcode::extended || op == Opcode::ret ||
            (op == Opcode::pop && ins.type1 == DataType::int16) ||
            (instruction_is_variable_operand(ins) &&
             ((ins.reference_value() >> 24) & 0xf8) != 0xa0 &&
             ((ins.reference_value() >> 24) & 0xf8) != 0x80 &&
             ((ins.reference_value() >> 24) & 0xf8) != 0x0)) {
            has_unsupported_cf = true;
            break;
        }
        if (!ins.has_branch_target() || ins.environment_exit())
            continue;
        const auto target_pc = ins.branch_target_value();
        if (target_pc == program.byte_length) {
            branch_target_idx[i] = static_cast<std::uint32_t>(n);
            continue;
        }
        const auto tidx = program.instruction_at(target_pc);
        if (!tidx || *tidx >= n)
            return false;
        is_branch_target[*tidx] = true;
        branch_target_idx[i] = static_cast<std::uint32_t>(*tidx);
        if (*tidx <= i)
            has_loop = true;
    }
    if (has_unsupported_cf)
        return false;

    std::vector<int> depth_at(n, -1);
    std::vector<std::size_t> work;
    depth_at[0] = 0;
    work.push_back(0);
    while (!work.empty()) {
        const auto i = work.back();
        work.pop_back();
        int d = depth_at[i];
        const auto &ins = insns[i];
        const auto op = ins.opcode();
        int next_d = d;
        switch (op) {
        case Opcode::push_i:
        case Opcode::push:
        case Opcode::push_local:
        case Opcode::push_global:
        case Opcode::push_builtin: {
            int extra_pops = 0;
            if (ins.type1 == DataType::variable) {
                const auto kind = (ins.reference_value() >> 24) & 0xf8;
                if (kind == 0x0) extra_pops = 2;
                else if (kind == 0x80) extra_pops = 1;
            }
            if (d < extra_pops || d - extra_pops >= static_cast<int>(aot::kMaxEvalStack))
                return false;
            next_d = d - extra_pops + 1;
            break;
        }
        case Opcode::dup:
            if (d < 1 || d >= static_cast<int>(aot::kMaxEvalStack))
                return false;
            next_d = d + 1;
            break;
        case Opcode::pop: {
            int pops = 1;
            const auto kind = (ins.reference_value() >> 24) & 0xf8;
            if (kind == 0x0) pops = 3;
            else if (kind == 0x80) pops = 2;
            if (d < pops)
                return false;
            next_d = d - pops;
            break;
        }
        case Opcode::popz:
            if (d < 1)
                return false;
            next_d = d - 1;
            break;
        case Opcode::add:
        case Opcode::sub:
        case Opcode::mul:
        case Opcode::div:
        case Opcode::mod:
        case Opcode::rem:
        case Opcode::bit_and:
        case Opcode::bit_or:
        case Opcode::bit_xor:
        case Opcode::shl:
        case Opcode::shr:
        case Opcode::cmp:
            if (d < 2)
                return false;
            next_d = d - 1;
            break;
        case Opcode::neg:
        case Opcode::bit_not:
        case Opcode::conv:
            if (d < 1)
                return false;
            next_d = d;
            break;
        case Opcode::call: {
            const int argc = static_cast<int>(ins.word & 0xffffu);
            if (d < argc || d - argc + 1 > static_cast<int>(aot::kMaxEvalStack))
                return false;
            next_d = d - argc + 1;
            break;
        }
        case Opcode::branch: {
            const auto t = branch_target_idx[i];
            if (t < n) {
                if (depth_at[t] == -1) {
                    depth_at[t] = d;
                    work.push_back(t);
                } else if (depth_at[t] != d) {
                    return false;
                }
            }
            continue;
        }
        case Opcode::push_env: {
            if (d < 1)
                return false;
            next_d = d - 1;
            const auto t = branch_target_idx[i];
            if (t < n) {
                if (depth_at[t] == -1) {
                    depth_at[t] = next_d;
                    work.push_back(t);
                } else if (depth_at[t] != next_d) {
                    return false;
                }
            }
            break;
        }
        case Opcode::pop_env: {
            next_d = d;
            if (!ins.environment_exit()) {
                const auto t = branch_target_idx[i];
                if (t < n) {
                    if (depth_at[t] == -1) {
                        depth_at[t] = next_d;
                        work.push_back(t);
                    } else if (depth_at[t] != next_d) {
                        return false;
                    }
                }
            }
            break;
        }
        case Opcode::branch_true:
        case Opcode::branch_false: {
            if (d < 1)
                return false;
            next_d = d - 1;
            const auto t = branch_target_idx[i];
            if (t < n) {
                if (depth_at[t] == -1) {
                    depth_at[t] = next_d;
                    work.push_back(t);
                } else if (depth_at[t] != next_d) {
                    return false;
                }
            }
            break;
        }
        case Opcode::exit:
            continue;
        default:
            return false;
        }
        if (i + 1 < n) {
            if (depth_at[i + 1] == -1) {
                depth_at[i + 1] = next_d;
                work.push_back(i + 1);
            } else if (depth_at[i + 1] != next_d) {
                return false;
            }
        }
    }

    ThumbEmitter e;
    std::vector<std::size_t> insn_labels(n + 1);
    for (auto &lbl : insn_labels)
        lbl = e.new_label();
    const std::size_t lbl_done = e.new_label();
    const std::size_t lbl_deopt_host_err = e.new_label();
    const std::size_t lbl_deopt_bad_pc = e.new_label();
    const std::size_t lbl_deopt_exit = e.new_label();
    const std::size_t lbl_get_var_fast = e.new_label();

    e.mark(0, 0, aot::kOpTagPrologue, "prologue");
    e.push((1 << 4) | (1 << 5) | (1 << 6) | (1 << 7), true);
    e.emit16(0xB081);
    e.mov_reg(kRegHost, 0);
    e.mov_reg(kRegCtx, 1);
    e.ldr_imm(kRegLocals, kRegCtx, aot::kCtxOffLocalSlots);
    e.load_u32(kRegTagI32, aot::kNanBoxI32Tag);
    e.mov_imm8(0, 0);
    e.str_imm(0, kRegCtx, aot::kCtxOffEvalSp);
    e.cmp_imm8(2, 0);
    e.b_cond_long(kCondNE, lbl_deopt_bad_pc);

    struct SlotConst {
        bool valid = false;
        std::int32_t value = 0;
    };
    std::array<SlotConst, aot::kMaxEvalStack> const_at{};
    std::size_t compiled_ops = 0;
    int last_sp_written = 0;

    auto clear_consts = [&]() { const_at.fill(SlotConst{}); last_sp_written = -1; };

    std::size_t island_err_lbl = e.new_label();
    std::size_t island_err_anchor = 0;
    std::vector<std::size_t> pending_island_errs;
    auto flush_err_island = [&](bool need_skip_branch) -> bool {
        if (pending_island_errs.empty())
            return e.flush_pool(need_skip_branch);
        const auto lbl_after = need_skip_branch ? e.new_label() : 0;
        if (need_skip_branch)
            e.b_short_uncond(lbl_after);
        e.bind_label(island_err_lbl);
        e.jmp_long(lbl_deopt_host_err);
        if (!e.flush_pool(false))
            return false;
        if (need_skip_branch)
            e.bind_label(lbl_after);
        pending_island_errs.clear();
        island_err_lbl = e.new_label();
        island_err_anchor = e.pos();
        return true;
    };
    auto needs_err_island = [&]() noexcept -> bool {
        return !pending_island_errs.empty() && (e.pos() - island_err_anchor) > 110;
    };
    auto emit_check_host_ok = [&](std::uint32_t gml_pc) {
        (void)gml_pc;
        if (pending_island_errs.empty())
            island_err_anchor = e.pos();
        pending_island_errs.push_back(e.pos());
        e.cmp_imm8(0, 0);
        e.b_short_cond(kCondEQ, island_err_lbl);
    };

    for (std::size_t i = 0; i < n; ++i) {
        if (depth_at[i] < 0)
            continue;
        const int sp = depth_at[i];
        const auto &ins = insns[i];
        const auto gml_pc = ins.offset;
        const auto op = ins.opcode();

        if (is_branch_target[i]) {
            if (e.needs_pool_flush() || needs_err_island()) {
                if (!flush_err_island(true))
                    return false;
            }
            e.align4(0x46C0);
            e.bind_label(insn_labels[i]);
            clear_consts();
        } else if (e.needs_pool_flush() || needs_err_island()) {
            if (!flush_err_island(true))
                return false;
        }

        if (i + 3 < n && sp == 0 &&
            !is_branch_target[i + 1] && !is_branch_target[i + 2] && !is_branch_target[i + 3] &&
            op == Opcode::push_local && local_info.insn_is_true_local[i] &&
            (insns[i + 1].opcode() == Opcode::push_i ||
             (insns[i + 1].opcode() == Opcode::push && is_i32_type(insns[i + 1].type1))) &&
            (insns[i + 2].opcode() == Opcode::add || insns[i + 2].opcode() == Opcode::sub) &&
            insns[i + 3].opcode() == Opcode::pop && local_info.insn_is_true_local[i + 3] &&
            local_info.insn_slot[i] == local_info.insn_slot[i + 3]) {
            const auto slot = local_info.insn_slot[i];
            std::int32_t imm = insns[i + 1].immediate_i32();
            if (insns[i + 2].opcode() == Opcode::sub)
                imm = static_cast<std::int32_t>(-static_cast<std::uint32_t>(imm));
            e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagFusedInc,
                   "L" + std::to_string(slot) + (imm >= 0 ? " += " : " -= ") +
                       std::to_string(imm >= 0 ? imm : -static_cast<std::int64_t>(imm)));
            if (imm == 0) {
                ++stats.const_folds;
            } else {
                const auto lbl_slow = e.new_label();
                const auto lbl_next = e.new_label();
                emit_local_addr(e, 2, slot);
                e.ldr_imm(1, 2, 4);
                e.cmp_reg(1, kRegTagI32);
                e.b_short_cond(kCondNE, lbl_slow);
                e.ldr_imm(0, 2, 0);
                if (imm > 0 && imm <= 255) {
                    e.add_imm8(0, imm);
                } else if (imm < 0 && imm >= -255) {
                    e.sub_imm8(0, -imm);
                } else {
                    e.load_u32(1, static_cast<std::uint32_t>(imm));
                    e.add_reg(0, 0, 1);
                }
                e.str_imm(0, 2, 0);
                e.ldr_imm(1, kRegCtx, aot::kCtxOffLocalPresent);
                e.ldr_imm(2, 1, (slot >> 5) * 4);
                e.load_u32(3, 1u << (slot & 31));
                e.orr_reg(2, 3);
                e.str_imm(2, 1, (slot >> 5) * 4);
                e.b_short_uncond(lbl_next);

                e.bind_label(lbl_slow);
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, slot);
                e.load_u32(2, static_cast<std::uint32_t>(i));
                emit_eval_addr(e, 3, 0);
                emit_host_call(e, aot::kHostOffLoadLocal);
                emit_check_host_ok(gml_pc);
                e.load_u32(0, static_cast<std::uint32_t>(insns[i + 1].immediate_i32()));
                emit_write_eval_i32(e, 1, 0, 2);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, static_cast<std::uint32_t>(i + 2));
                emit_eval_addr(e, 2, 0);
                emit_eval_addr(e, 3, 1);
                emit_host_call_5(e, aot::kHostOffBinopVal, 2);
                emit_check_host_ok(gml_pc);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, slot);
                emit_eval_addr(e, 2, 0);
                emit_host_call_3(e, aot::kHostOffStoreLocal);
                emit_check_host_ok(gml_pc);
                emit_release_eval_if_rc(e, 0);
                e.bind_label(lbl_next);
            }
            ++stats.fused_ops;
            compiled_ops += 4;
            i += 3;
            continue;
        }

        if (op == Opcode::push_i || (op == Opcode::push && is_i32_type(ins.type1) && !ins.has_reference())) {
            const auto v = ins.immediate_i32();
            e.load_u32(0, static_cast<std::uint32_t>(v));
            emit_write_eval_i32(e, sp, 0, 1);
            const_at[sp] = {true, v};
            ++compiled_ops;
        } else if (op == Opcode::push || op == Opcode::push_local ||
                   op == Opcode::push_global || op == Opcode::push_builtin) {
            if (op == Opcode::push && !ins.has_reference() && ins.type1 != DataType::variable) {
                std::uint64_t bits = 0;
                bool can_inline = false;
                bool is_i32_const = false;
                std::int32_t i32_val = 0;
                if (ins.immediate_kind == Instruction::ImmediateKind::real64 ||
                    ins.immediate_kind == Instruction::ImmediateKind::real32) {
                    const double dv = ins.immediate_real();
                    if (std::isfinite(dv) && dv >= -2147483648.0 && dv <= 2147483647.0 &&
                        static_cast<double>(static_cast<std::int32_t>(dv)) == dv) {
                        i32_val = static_cast<std::int32_t>(dv);
                        is_i32_const = true;
                        bits = (std::uint64_t{aot::kNanBoxI32Tag} << 32) | static_cast<std::uint32_t>(i32_val);
                        can_inline = true;
                    } else if (!std::isnan(dv)) {
                        std::memcpy(&bits, &dv, sizeof(bits));
                        can_inline = true;
                    }
                } else if (ins.immediate_kind == Instruction::ImmediateKind::int64) {
                    const auto iv = ins.immediate_i64();
                    if (iv >= INT32_MIN && iv <= INT32_MAX) {
                        i32_val = static_cast<std::int32_t>(iv);
                        is_i32_const = true;
                        bits = (std::uint64_t{aot::kNanBoxI32Tag} << 32) | static_cast<std::uint32_t>(i32_val);
                        can_inline = true;
                    }
                }
                if (can_inline) {
                    const std::uint32_t lo = static_cast<std::uint32_t>(bits);
                    const std::uint32_t hi = static_cast<std::uint32_t>(bits >> 32);
                    if (is_i32_const) {
                        e.load_u32(0, lo);
                        emit_write_eval_i32(e, sp, 0, 1);
                        const_at[sp] = {true, i32_val};
                    } else {
                        emit_eval_addr(e, 2, sp);
                        e.load_u32(0, lo);
                        e.load_u32(1, hi);
                        e.str_imm(0, 2, 0);
                        e.str_imm(1, 2, 4);
                        const_at[sp] = {false, 0};
                    }
                    ++stats.const_folds;
                } else {
                    e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagConstVal, "const.val");
                    emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                    e.mov_reg(0, kRegCtx);
                    e.load_u32(1, static_cast<std::uint32_t>(i));
                    emit_eval_addr(e, 2, sp);
                    emit_host_call_3(e, aot::kHostOffLoadConst);
                    emit_check_host_ok(gml_pc);
                    const_at[sp] = {false, 0};
                }
            } else if (op == Opcode::push && ins.type1 == DataType::string) {
                const auto sidx = ins.reference_value();
                std::string_view sv{};
                bool has_sv = false;
                if (sidx < str_table.size()) {
                    sv = str_table[sidx];
                    has_sv = true;
                }
                if (has_sv && sv.size() <= 1) {
                    const std::uint32_t hi = sv.empty() ? 0xFFF80003u : 0xFFF80004u;
                    const std::uint32_t lo = sv.empty() ? 0u : static_cast<unsigned char>(sv[0]);
                    emit_eval_addr(e, 2, sp);
                    e.load_u32(0, lo);
                    e.load_u32(1, hi);
                    e.str_imm(0, 2, 0);
                    e.str_imm(1, 2, 4);
                    const_at[sp] = {false, 0};
                    ++stats.const_folds;
                } else {
                    e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagConstVal, "const.str");
                    emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                    e.mov_reg(0, kRegCtx);
                    e.load_u32(1, static_cast<std::uint32_t>(i));
                    emit_eval_addr(e, 2, sp);
                    emit_host_call_3(e, aot::kHostOffLoadConst);
                    emit_check_host_ok(gml_pc);
                    const_at[sp] = {false, 0};
                }
            } else if (local_info.insn_is_true_local[i]) {
                const auto slot = local_info.insn_slot[i];
                const auto lbl_slow = e.new_label();
                const auto lbl_next = e.new_label();
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagLoadLocal,
                       "push L" + std::to_string(slot));
                e.ldr_imm(1, kRegCtx, aot::kCtxOffLocalPresent);
                e.ldr_imm(2, 1, (slot >> 5) * 4);
                e.load_u32(3, 1u << (slot & 31));
                e.and_reg(2, 3);
                e.b_short_cond(kCondEQ, lbl_slow);
                emit_local_addr(e, 2, slot);
                e.ldr_imm(1, 2, 4);
                e.load_u32(3, 0xFFF90000u);
                e.cmp_reg(1, 3);
                e.b_short_cond(2 /* CS: >= 0xFFF90000 (RC) */, lbl_slow);
                e.ldr_imm(0, 2, 0);
                emit_eval_addr(e, 2, sp);
                e.str_imm(0, 2, 0);
                e.str_imm(1, 2, 4);
                e.b_short_uncond(lbl_next);

                e.bind_label(lbl_slow);
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, slot);
                e.load_u32(2, static_cast<std::uint32_t>(i));
                emit_eval_addr(e, 3, sp);
                emit_host_call(e, aot::kHostOffLoadLocal);
                emit_check_host_ok(gml_pc);
                e.bind_label(lbl_next);
                const_at[sp] = {false, 0};
            } else if (ins.type1 == DataType::variable &&
                       ((ins.reference_value() >> 24) & 0xf8) != 0xa0) {
                const auto kind = (ins.reference_value() >> 24) & 0xf8;
                const int addr_argc = (kind == 0x0) ? 2 : 1;
                const int base_slot = sp - addr_argc;
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagGetVarExt,
                       kind == 0x0 ? "get_arr" : "get_dot");
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                emit_eval_addr(e, 2, base_slot);
                e.emit16(0xB082); // sub sp, #8
                e.emit16(0x9200); // str r2, [sp, #0]
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, static_cast<std::uint32_t>(i));
                e.load_u32(3, static_cast<std::uint32_t>(addr_argc));
                emit_host_call(e, aot::kHostOffGetVarExt);
                e.emit16(0xB002); // add sp, #8
                emit_check_host_ok(gml_pc);
                for (int k = base_slot; k <= sp; ++k)
                    if (k >= 0 && k < static_cast<int>(aot::kMaxEvalStack))
                        const_at[k] = {false, 0};
            } else {
                const auto scope = static_cast<std::int16_t>(static_cast<std::uint16_t>(ins.word));
                if (scope == -1 || scope == -6 || scope == -5) {
                    const auto lbl_gv_ok = e.new_label();
                    e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagGetVar, "get_var");
                    e.mov_imm8(0, scope == -5 ? 1 : 0);
                    e.load_u32(1, static_cast<std::uint32_t>(i));
                    emit_eval_addr(e, 2, sp);
                    e.bl_label(lbl_get_var_fast);
                    e.cmp_imm8(0, 0);
                    e.b_short_cond(kCondNE, lbl_gv_ok);
                    emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                    e.mov_reg(0, kRegCtx);
                    e.load_u32(1, static_cast<std::uint32_t>(i));
                    emit_eval_addr(e, 2, sp);
                    emit_host_call_3(e, aot::kHostOffGetVar);
                    emit_check_host_ok(gml_pc);
                    e.bind_label(lbl_gv_ok);
                } else {
                    e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagGetVar, "get_var");
                    emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                    e.mov_reg(0, kRegCtx);
                    e.load_u32(1, static_cast<std::uint32_t>(i));
                    emit_eval_addr(e, 2, sp);
                    emit_host_call_3(e, aot::kHostOffGetVar);
                    emit_check_host_ok(gml_pc);
                }
                const_at[sp] = {false, 0};
            }
            ++compiled_ops;
        } else if (op == Opcode::pop) {
            const int src = sp - 1;
            if (local_info.insn_is_true_local[i]) {
                const auto slot = local_info.insn_slot[i];
                const auto lbl_slow = e.new_label();
                const auto lbl_next = e.new_label();
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagStoreLocal,
                       "pop L" + std::to_string(slot));
                emit_eval_addr(e, 0, src);
                e.ldr_imm(1, 0, 4); // src.hi
                e.load_u32(3, 0xFFF90000u);
                e.cmp_reg(1, 3);
                e.b_short_cond(2 /* CS: >= 0xFFF90000 (RC) */, lbl_slow);
                emit_local_addr(e, 2, slot);
                e.ldr_imm(0, 2, 4); // dst.hi
                e.cmp_reg(0, 3);
                e.b_short_cond(2 /* CS: >= 0xFFF90000 (RC) */, lbl_slow);
                emit_eval_addr(e, 0, src);
                e.ldr_imm(3, 0, 0); // src.lo
                e.str_imm(3, 2, 0);
                e.str_imm(1, 2, 4);
                e.ldr_imm(1, kRegCtx, aot::kCtxOffLocalPresent);
                e.ldr_imm(2, 1, (slot >> 5) * 4);
                e.load_u32(3, 1u << (slot & 31));
                e.orr_reg(2, 3);
                e.str_imm(2, 1, (slot >> 5) * 4);
                e.b_short_uncond(lbl_next);

                e.bind_label(lbl_slow);
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, slot);
                emit_eval_addr(e, 2, src);
                emit_host_call_3(e, aot::kHostOffStoreLocal);
                emit_check_host_ok(gml_pc);
                emit_release_eval_if_rc(e, src);
                e.bind_label(lbl_next);
            } else if (((ins.reference_value() >> 24) & 0xf8) != 0xa0) {
                const auto kind = (ins.reference_value() >> 24) & 0xf8;
                const int pop_count = (kind == 0x0) ? 3 : 2;
                const int base_slot = sp - pop_count;
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagSetVarExt,
                       kind == 0x0 ? "set_arr" : "set_dot");
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, static_cast<std::uint32_t>(i));
                emit_eval_addr(e, 2, base_slot);
                e.load_u32(3, static_cast<std::uint32_t>(pop_count));
                emit_host_call(e, aot::kHostOffSetVarExt);
                emit_check_host_ok(gml_pc);
                for (int k = base_slot; k < sp; ++k)
                    if (k >= 0 && k < static_cast<int>(aot::kMaxEvalStack))
                        const_at[k] = {false, 0};
            } else {
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagSetVar, "set_var");
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, static_cast<std::uint32_t>(i));
                emit_eval_addr(e, 2, src);
                emit_host_call_3(e, aot::kHostOffSetVar);
                emit_check_host_ok(gml_pc);
                emit_release_eval_if_rc(e, src);
            }
            const_at[src] = {false, 0};
            ++compiled_ops;
        } else if (op == Opcode::popz) {
            emit_release_eval_if_rc(e, sp - 1);
            const_at[sp - 1] = {false, 0};
            ++compiled_ops;
        } else if (op == Opcode::dup) {
            const int src = sp - 1;
            const int dst = sp;
            const auto lbl_slow = e.new_label();
            const auto lbl_next = e.new_label();
            emit_eval_addr(e, 0, dst);
            emit_eval_addr(e, 1, src);
            e.ldr_imm(2, 1, 4); // hi word
            e.ldr_imm(3, 1, 0);
            e.cmp_reg(2, kRegTagI32);
            e.b_short_cond(kCondEQ, lbl_next);
            e.b_short_cond(3 /* CC: double/imm0 */, lbl_next);
            e.b_short_uncond(lbl_slow);
            e.bind_label(lbl_next);
            e.str_imm(3, 0, 0);
            e.str_imm(2, 0, 4);
            const auto lbl_end = e.new_label();
            e.b_short_uncond(lbl_end);
            e.bind_label(lbl_slow);
            emit_host_call(e, aot::kHostOffValCopy);
            e.bind_label(lbl_end);
            const_at[dst] = const_at[src];
            ++compiled_ops;
        } else if (op == Opcode::add || op == Opcode::sub || op == Opcode::mul ||
                   op == Opcode::bit_and || op == Opcode::bit_or || op == Opcode::bit_xor ||
                   op == Opcode::shl || op == Opcode::shr) {
            const int sa = sp - 2;
            const int sb = sp - 1;
            if (const_at[sa].valid && const_at[sb].valid) {
                const auto ua = static_cast<std::uint32_t>(const_at[sa].value);
                const auto ub = static_cast<std::uint32_t>(const_at[sb].value);
                std::int32_t res = 0;
                switch (op) {
                case Opcode::add: res = static_cast<std::int32_t>(ua + ub); break;
                case Opcode::sub: res = static_cast<std::int32_t>(ua - ub); break;
                case Opcode::mul: res = static_cast<std::int32_t>(ua * ub); break;
                case Opcode::bit_and: res = const_at[sa].value & const_at[sb].value; break;
                case Opcode::bit_or: res = const_at[sa].value | const_at[sb].value; break;
                case Opcode::bit_xor: res = const_at[sa].value ^ const_at[sb].value; break;
                case Opcode::shl: res = static_cast<std::int32_t>(ua << (ub & 31)); break;
                case Opcode::shr: res = const_at[sa].value >> (ub & 31); break;
                default: break;
                }
                e.load_u32(0, static_cast<std::uint32_t>(res));
                emit_write_eval_i32(e, sa, 0, 1);
                const_at[sa] = {true, res};
                const_at[sb] = {false, 0};
                ++stats.const_folds;
                ++compiled_ops;
                continue;
            }
            const auto lbl_slow = e.new_label();
            const auto lbl_next = e.new_label();
            e.mark(gml_pc, static_cast<std::uint16_t>(i),
                   op == Opcode::add ? aot::kOpTagAdd :
                   op == Opcode::sub ? aot::kOpTagSub :
                   op == Opcode::mul ? aot::kOpTagMul : aot::kOpTagAnd,
                   opcode_name(op));
            emit_eval_addr(e, 2, sa);
            if (const_at[sb].valid &&
                (op == Opcode::add || op == Opcode::sub || op == Opcode::mul) &&
                const_at[sb].value >= 0 && const_at[sb].value <= 255) {
                e.ldr_imm(0, 2, 4);
                e.cmp_reg(0, kRegTagI32);
                e.b_short_cond(kCondNE, lbl_slow);
                e.ldr_imm(0, 2, 0);
                if (op == Opcode::add) {
                    if (const_at[sb].value > 0) e.add_imm8(0, const_at[sb].value);
                    ++stats.const_folds;
                } else if (op == Opcode::sub) {
                    if (const_at[sb].value > 0) e.sub_imm8(0, const_at[sb].value);
                    ++stats.const_folds;
                } else if (try_emit_mul_shift_add(e, 0, 1, const_at[sb].value)) {
                    ++stats.strength_reduces;
                } else {
                    e.mov_imm8(1, const_at[sb].value);
                    e.mul_reg(0, 1);
                }
            } else {
                emit_eval_addr(e, 3, sb);
                e.ldr_imm(0, 2, 4); // a.tag
                e.ldr_imm(1, 3, 4);
                e.cmp_reg(0, kRegTagI32);
                e.b_short_cond(kCondNE, lbl_slow);
                e.cmp_reg(1, kRegTagI32);
                e.b_short_cond(kCondNE, lbl_slow);
                e.ldr_imm(0, 2, 0);
                e.ldr_imm(1, 3, 0);
                if (op == Opcode::mul && const_at[sb].valid && try_emit_mul_shift_add(e, 0, 1, const_at[sb].value)) {
                    ++stats.strength_reduces;
                } else {
                switch (op) {
                case Opcode::add: e.add_reg(0, 0, 1); break;
                case Opcode::sub: e.sub_reg(0, 0, 1); break;
                case Opcode::mul: e.mul_reg(0, 1); break;
                case Opcode::bit_and: e.and_reg(0, 1); break;
                case Opcode::bit_or: e.orr_reg(0, 1); break;
                case Opcode::bit_xor: e.eor_reg(0, 1); break;
                case Opcode::shl: e.lsl_reg(0, 1); break;
                case Opcode::shr: e.asr_reg(0, 1); break;
                default: break;
                }
                }
            }
            e.str_imm(0, 2, 0);
            e.b_short_uncond(lbl_next);

            e.bind_label(lbl_slow);
            emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
            e.mov_reg(0, kRegCtx);
            e.load_u32(1, static_cast<std::uint32_t>(i));
            emit_eval_addr(e, 2, sa);
            emit_eval_addr(e, 3, sb);
            emit_host_call_5(e, aot::kHostOffBinopVal, 2);
            emit_check_host_ok(gml_pc);
            e.bind_label(lbl_next);
            const_at[sa] = {false, 0};
            const_at[sb] = {false, 0};
            ++compiled_ops;
        } else if (op == Opcode::div || op == Opcode::mod || op == Opcode::rem) {
            const int sa = sp - 2;
            const int sb = sp - 1;
            if (op == Opcode::div && const_at[sb].valid && const_at[sb].value == 2) {
                const auto lbl_slow = e.new_label();
                const auto lbl_next = e.new_label();
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagDiv, "div2");
                emit_eval_addr(e, 2, sa);
                e.ldr_imm(0, 2, 4);
                e.cmp_reg(0, kRegTagI32);
                e.b_short_cond(kCondNE, lbl_slow);
                e.ldr_imm(0, 2, 0);
                e.mov_imm8(1, 1);
                e.emit16(0x4208); // tst r0, r1
                e.b_short_cond(kCondNE, lbl_slow);
                e.emit16(0x1040); // asr r0, r0, #1
                e.str_imm(0, 2, 0);
                e.b_short_uncond(lbl_next);
                e.bind_label(lbl_slow);
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, static_cast<std::uint32_t>(i));
                emit_eval_addr(e, 2, sa);
                emit_eval_addr(e, 3, sb);
                emit_host_call_5(e, aot::kHostOffBinopVal, 2);
                emit_check_host_ok(gml_pc);
                e.bind_label(lbl_next);
                ++stats.strength_reduces;
            } else {
                e.mark(gml_pc, static_cast<std::uint16_t>(i),
                       op == Opcode::div ? aot::kOpTagDiv : aot::kOpTagMod, opcode_name(op));
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, static_cast<std::uint32_t>(i));
                emit_eval_addr(e, 2, sa);
                emit_eval_addr(e, 3, sb);
                emit_host_call_5(e, aot::kHostOffBinopVal, 2);
                emit_check_host_ok(gml_pc);
            }
            const_at[sa] = {false, 0};
            const_at[sb] = {false, 0};
            ++compiled_ops;
        } else if (op == Opcode::neg || op == Opcode::bit_not) {
            const int sa = sp - 1;
            const auto lbl_slow = e.new_label();
            const auto lbl_next = e.new_label();
            e.mark(gml_pc, static_cast<std::uint16_t>(i),
                   op == Opcode::neg ? aot::kOpTagNeg : aot::kOpTagNot, opcode_name(op));
            emit_eval_addr(e, 2, sa);
            e.ldr_imm(0, 2, 4);
            e.cmp_reg(0, kRegTagI32);
            e.b_short_cond(kCondNE, lbl_slow);
            e.ldr_imm(0, 2, 0);
            if (op == Opcode::neg) {
                e.load_u32(1, 0x80000000u);
                e.cmp_reg(0, 1);
                e.b_short_cond(kCondEQ, lbl_slow);
                e.emit16(0x4240); // neg r0, r0 (rsb r0, r0, #0)
            } else if (ins.type1 == DataType::boolean) {
                e.cmp_imm8(0, 0);
                e.b_short_cond(kCondLE, lbl_slow);
                e.mov_imm8(0, 0);
            } else {
                e.emit16(0x43C0); // mvn r0, r0
            }
            e.str_imm(0, 2, 0);
            e.b_short_uncond(lbl_next);
            e.bind_label(lbl_slow);
            emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
            e.mov_reg(0, kRegCtx);
            e.load_u32(1, static_cast<std::uint32_t>(i));
            emit_eval_addr(e, 2, sa);
            e.mov_reg(3, 2);
            emit_host_call(e, aot::kHostOffUnaryVal);
            emit_check_host_ok(gml_pc);
            e.bind_label(lbl_next);
            const_at[sa] = {false, 0};
            ++compiled_ops;
        } else if (op == Opcode::conv) {
            const int sa = sp - 1;
            if (is_i32_type(ins.type2()) || ins.type2() == DataType::variable) {
                ++compiled_ops;
            } else if (ins.type2() == DataType::real || ins.type2() == DataType::float32) {
                const auto lbl_skip = e.new_label();
                emit_eval_addr(e, 2, sa);
                e.ldr_imm(0, 2, 4);
                e.cmp_reg(0, kRegTagI32);
                e.b_short_cond(9 /* LS: <= 0xFFF80001 (double or i32) */, lbl_skip);
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagConv, "conv");
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, static_cast<std::uint32_t>(i));
                e.mov_reg(3, 2);
                emit_host_call(e, aot::kHostOffConvVal);
                emit_check_host_ok(gml_pc);
                const_at[sa] = {false, 0};
                e.bind_label(lbl_skip);
                ++compiled_ops;
            } else {
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagConv, "conv");
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, static_cast<std::uint32_t>(i));
                emit_eval_addr(e, 2, sa);
                e.mov_reg(3, 2);
                emit_host_call(e, aot::kHostOffConvVal);
                emit_check_host_ok(gml_pc);
                const_at[sa] = {false, 0};
                ++compiled_ops;
            }
        } else if (op == Opcode::cmp) {
            const int sa = sp - 2;
            const int sb = sp - 1;
            const int cc = gms_cmp_to_thumb_cond(ins.comparison());
            const bool can_fuse = (i + 1 < n && !is_branch_target[i + 1] && cc >= 0 &&
                                   (insns[i + 1].opcode() == Opcode::branch_true ||
                                    insns[i + 1].opcode() == Opcode::branch_false));
            if (can_fuse) {
                const bool bt = insns[i + 1].opcode() == Opcode::branch_true;
                const auto tidx = branch_target_idx[i + 1];
                const auto lbl_do_slow = e.new_label();
                const auto lbl_fall = e.new_label();
                const auto lbl_taken = (tidx == n) ? lbl_done : insn_labels[tidx];
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagBranchCmp,
                       "cmp " + cmp_symbol(ins.comparison()) + " + br");
                emit_eval_addr(e, 2, sa);
                if ((ins.comparison() == 3 || ins.comparison() == 4) && !const_at[sb].valid) {
                    const auto lbl_not_char = e.new_label();
                    const auto lbl_char_cmp = e.new_label();
                    emit_eval_addr(e, 3, sb);
                    e.ldr_imm(0, 2, 4);
                    e.ldr_imm(1, 3, 4);
                    e.cmp_reg(0, kRegTagI32);
                    e.b_short_cond(kCondNE, lbl_not_char);
                    e.cmp_reg(1, kRegTagI32);
                    e.b_short_cond(kCondNE, lbl_do_slow);
                    e.ldr_imm(0, 2, 0);
                    e.ldr_imm(1, 3, 0);
                    e.cmp_reg(0, 1);
                    e.b_short_uncond(lbl_char_cmp);
                    e.bind_label(lbl_not_char);
                    e.cmp_reg(0, 1);
                    e.b_short_cond(kCondNE, lbl_do_slow);
                    e.load_u32(1, 0xFFF80004u);
                    e.cmp_reg(0, 1);
                    e.b_short_cond(kCondNE, lbl_do_slow);
                    e.ldr_imm(0, 2, 0);
                    e.ldr_imm(1, 3, 0);
                    e.cmp_reg(0, 1);
                    e.bind_label(lbl_char_cmp);
                } else if (const_at[sb].valid && const_at[sb].value >= 0 && const_at[sb].value <= 255) {
                    e.ldr_imm(0, 2, 4);
                    e.cmp_reg(0, kRegTagI32);
                    e.b_short_cond(kCondNE, lbl_do_slow);
                    e.ldr_imm(0, 2, 0);
                    e.cmp_imm8(0, const_at[sb].value);
                    ++stats.const_folds;
                } else {
                    emit_eval_addr(e, 3, sb);
                    e.ldr_imm(0, 2, 4); // a.tag
                    e.ldr_imm(1, 3, 4);
                    e.cmp_reg(0, kRegTagI32);
                    e.b_short_cond(kCondNE, lbl_do_slow);
                    e.cmp_reg(1, kRegTagI32);
                    e.b_short_cond(kCondNE, lbl_do_slow);
                    e.ldr_imm(0, 2, 0);
                    e.ldr_imm(1, 3, 0);
                    e.cmp_reg(0, 1);
                }
                e.b_cond_long(bt ? cc : (cc ^ 1), lbl_taken);
                e.b_short_uncond(lbl_fall);

                e.bind_label(lbl_do_slow);
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                emit_eval_addr(e, 2, sa);
                emit_eval_addr(e, 3, sb);
                e.emit16(0xB082); // sub sp, #8
                e.emit16(0x9200); // str r2, [sp, #0]
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, ins.comparison());
                emit_host_call(e, aot::kHostOffCmpVal);
                e.emit16(0xB002); // add sp, #8
                emit_check_host_ok(gml_pc);
                emit_eval_addr(e, 2, sa);
                e.ldr_imm(0, 2, 0);
                e.cmp_imm8(0, 0);
                e.b_cond_long(bt ? kCondNE : kCondEQ, lbl_taken);
                e.bind_label(lbl_fall);
                const_at[sa] = {false, 0};
                const_at[sb] = {false, 0};
                ++stats.fused_ops;
                compiled_ops += 2;
                ++i;
            } else {
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagCmp,
                       "cmp " + cmp_symbol(ins.comparison()));
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                emit_eval_addr(e, 2, sa);
                emit_eval_addr(e, 3, sb);
                e.emit16(0xB082); // sub sp, #8
                e.emit16(0x9200); // str r2, [sp, #0]
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, ins.comparison());
                emit_host_call(e, aot::kHostOffCmpVal);
                e.emit16(0xB002); // add sp, #8
                emit_check_host_ok(gml_pc);
                emit_eval_addr(e, 2, sa);
                e.str_imm(kRegTagI32, 2, 4);
                const_at[sa] = {false, 0};
                const_at[sb] = {false, 0};
                ++compiled_ops;
            }
        } else if (op == Opcode::branch) {
            const auto tidx = branch_target_idx[i];
            e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagBranch, "b");
            if (tidx != i + 1)
                e.jmp_long(tidx == n ? lbl_done : insn_labels[tidx]);
            ++compiled_ops;
        } else if (op == Opcode::branch_true || op == Opcode::branch_false) {
            const auto tidx = branch_target_idx[i];
            const int src = sp - 1;
            const auto lbl_slow = e.new_label();
            const auto lbl_eval = e.new_label();
            const auto lbl_false = e.new_label();
            e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagBranch,
                   op == Opcode::branch_true ? "bt" : "bf");
            emit_eval_addr(e, 0, src);
            e.ldr_imm(1, 0, 4);
            e.ldr_imm(2, 0, 0);
            e.cmp_reg(1, kRegTagI32);
            e.b_short_cond(kCondNE, lbl_slow);
            e.cmp_imm8(2, 0);
            e.b_short_cond(kCondLE, lbl_false);
            e.mov_imm8(0, 1);
            e.b_short_uncond(lbl_eval);
            e.bind_label(lbl_false);
            e.mov_imm8(0, 0);
            e.b_short_uncond(lbl_eval);
            e.bind_label(lbl_slow);
            emit_host_call_3(e, aot::kHostOffToTruthy);
            e.bind_label(lbl_eval);
            e.cmp_imm8(0, 0);
            e.b_cond_long(op == Opcode::branch_true ? kCondNE : kCondEQ,
                          tidx == n ? lbl_done : insn_labels[tidx]);
            const_at[src] = {false, 0};
            ++compiled_ops;
        } else if (op == Opcode::call) {
            const int argc = static_cast<int>(ins.word & 0xffffu);
            const int base_slot = sp - argc;
            std::string_view fn_name;
            if (argc == 1) {
                const auto foff = static_cast<std::uint32_t>(program.origin + ins.offset);
                const auto fit = funcs.file_offset_to_func_id.find(foff);
                if (fit != funcs.file_offset_to_func_id.end() && fit->second < funcs.names.size())
                    fn_name = funcs.names[fit->second];
            }
            if (argc == 1 && (fn_name == "ord" || fn_name == "string_length")) {
                const auto lbl_slow = e.new_label();
                const auto lbl_empty = e.new_label();
                const auto lbl_done_fn = e.new_label();
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagCall, std::string(fn_name));
                emit_eval_addr(e, 2, base_slot);
                e.ldr_imm(1, 2, 4); // hi
                e.load_u32(3, 0xFFF80003u);
                e.cmp_reg(1, 3);
                e.b_short_cond(kCondEQ, lbl_empty);
                e.load_u32(3, 0xFFF80004u);
                e.cmp_reg(1, 3);
                e.b_short_cond(kCondNE, lbl_slow);
                if (fn_name == "ord") {
                    e.ldr_imm(0, 2, 0);
                    e.mov_imm8(3, 255);
                    e.and_reg(0, 3);
                } else {
                    e.mov_imm8(0, 1);
                }
                e.str_imm(0, 2, 0);
                e.str_imm(kRegTagI32, 2, 4);
                e.b_short_uncond(lbl_done_fn);
                e.bind_label(lbl_empty);
                e.mov_imm8(0, 0);
                e.str_imm(0, 2, 0);
                e.str_imm(kRegTagI32, 2, 4);
                e.b_short_uncond(lbl_done_fn);
                e.bind_label(lbl_slow);
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                emit_eval_addr(e, 2, base_slot);
                e.emit16(0xB082);
                e.emit16(0x9200);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, static_cast<std::uint32_t>(i));
                e.mov_imm8(3, 1);
                emit_host_call(e, aot::kHostOffCallFn);
                e.emit16(0xB002);
                emit_check_host_ok(gml_pc);
                e.bind_label(lbl_done_fn);
                ++stats.fused_ops;
            } else if (argc == 1 && (fn_name == "floor" || fn_name == "round" || fn_name == "real" || fn_name == "abs")) {
                const auto lbl_slow = e.new_label();
                const auto lbl_done_fn = e.new_label();
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagCall, std::string(fn_name));
                emit_eval_addr(e, 2, base_slot);
                e.ldr_imm(1, 2, 4);
                e.cmp_reg(1, kRegTagI32);
                e.b_short_cond(kCondNE, lbl_slow);
                if (fn_name == "abs") {
                    e.ldr_imm(0, 2, 0);
                    e.cmp_imm8(0, 0);
                    e.b_short_cond(kCondGE, lbl_done_fn);
                    e.load_u32(1, 0x80000000u);
                    e.cmp_reg(0, 1);
                    e.b_short_cond(kCondEQ, lbl_slow);
                    e.emit16(0x4240); // neg r0, r0
                    e.str_imm(0, 2, 0);
                }
                e.b_short_uncond(lbl_done_fn);
                e.bind_label(lbl_slow);
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                emit_eval_addr(e, 2, base_slot);
                e.emit16(0xB082);
                e.emit16(0x9200);
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, static_cast<std::uint32_t>(i));
                e.mov_imm8(3, 1);
                emit_host_call(e, aot::kHostOffCallFn);
                e.emit16(0xB002);
                emit_check_host_ok(gml_pc);
                e.bind_label(lbl_done_fn);
                ++stats.fused_ops;
            } else {
                e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagCall,
                       "call(" + std::to_string(argc) + ")");
                emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
                emit_eval_addr(e, 2, base_slot);
                e.emit16(0xB082); // sub sp, #8
                e.emit16(0x9200); // str r2, [sp, #0]
                e.mov_reg(0, kRegCtx);
                e.load_u32(1, static_cast<std::uint32_t>(i));
                e.load_u32(3, static_cast<std::uint32_t>(argc));
                emit_host_call(e, aot::kHostOffCallFn);
                e.emit16(0xB002); // add sp, #8
                emit_check_host_ok(gml_pc);
            }
            for (int k = base_slot; k < sp; ++k)
                const_at[k] = {false, 0};
            ++compiled_ops;
        } else if (op == Opcode::push_env) {
            const auto tidx = branch_target_idx[i];
            std::size_t dest_idx = tidx;
            if (dest_idx < n && insns[dest_idx].opcode() == Opcode::pop_env)
                ++dest_idx;
            const int src = sp - 1;
            e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagEnv, "push_env");
            emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
            emit_eval_addr(e, 1, src);
            e.mov_reg(2, 1);
            e.mov_reg(0, kRegCtx);
            emit_host_call_3(e, aot::kHostOffPushEnv);
            emit_check_host_ok(gml_pc);
            emit_eval_addr(e, 2, src);
            e.ldr_imm(0, 2, 0);
            e.cmp_imm8(0, 0);
            e.b_cond_long(kCondNE, dest_idx >= n ? lbl_done : insn_labels[dest_idx]);
            const_at[src] = {false, 0};
            ++compiled_ops;
        } else if (op == Opcode::pop_env) {
            const auto tidx = branch_target_idx[i];
            e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagEnv, "pop_env");
            emit_store_pc(e, gml_pc, sp != last_sp_written ? (last_sp_written = sp) : -1);
            const int tmp_slot = std::min(sp, static_cast<int>(aot::kMaxEvalStack) - 1);
            e.mov_reg(0, kRegCtx);
            e.load_u32(1, static_cast<std::uint32_t>(i));
            emit_eval_addr(e, 2, tmp_slot);
            emit_host_call_3(e, aot::kHostOffPopEnv);
            emit_check_host_ok(gml_pc);
            if (!ins.environment_exit() && tidx != std::numeric_limits<std::uint32_t>::max()) {
                emit_eval_addr(e, 2, tmp_slot);
                e.ldr_imm(0, 2, 0);
                e.cmp_imm8(0, 0);
                e.b_cond_long(kCondNE, tidx >= n ? lbl_done : insn_labels[tidx]);
            }
            ++compiled_ops;
        } else if (op == Opcode::exit) {
            e.mark(gml_pc, static_cast<std::uint16_t>(i), aot::kOpTagRet, "exit");
            e.jmp_long(lbl_done);
            ++compiled_ops;
        }
    }

    if (!flush_err_island(true))
        return false;
    e.bind_label(insn_labels[n]);
    e.bind_label(lbl_done);
    e.mark(static_cast<std::uint32_t>(program.byte_length), static_cast<std::uint16_t>(n),
           aot::kOpTagEpilogue, "done");
    e.load_u32(0, aot::kDone);
    e.b_short_uncond(lbl_deopt_exit);

    e.bind_label(lbl_deopt_host_err);
    e.ldr_imm(0, kRegCtx, aot::kCtxOffGmlPc);
    e.lsl_imm(0, 0, 8);
    e.mov_imm8(1, aot::kDeoptHostError);
    e.orr_reg(0, 1);
    e.b_short_uncond(lbl_deopt_exit);

    e.bind_label(lbl_deopt_bad_pc);
    e.mov_imm8(0, aot::kDeoptUnsupported);

    e.bind_label(lbl_deopt_exit);
    e.emit16(0xB001); // add sp, #4
    e.pop((1 << 4) | (1 << 5) | (1 << 6) | (1 << 7), true);

    if (!e.flush_pool(false))
        return false;
    e.bind_label(lbl_get_var_fast);
    const auto lbl_gv_glob = e.new_label();
    const auto lbl_gv_chk_store = e.new_label();
    const auto lbl_gv_miss = e.new_label();
    e.emit16(0x4694);
    e.lsl_imm(2, 1, 1);
    e.add_reg(1, 1, 2);
    e.lsl_imm(1, 1, 3);
    e.ldr_imm(2, kRegCtx, aot::kCtxOffInsns);
    e.add_reg(1, 1, 2);
    e.ldr_imm(1, 1, 16);
    e.mov_imm8(3, 255);
    e.and_reg(3, 1);
    e.lsl_imm(2, 3, 1);
    e.add_reg(2, 2, 3);
    e.lsl_imm(2, 2, 3);
    e.ldr_imm(3, kRegCtx, aot::kCtxOffVarCache);
    e.add_reg(2, 2, 3);
    e.ldr_imm(3, 2, 8);
    e.cmp_reg(3, 1);
    e.b_short_cond(kCondNE, lbl_gv_miss);
    e.ldr_imm(1, kRegCtx, aot::kCtxOffVarCacheGen);
    e.ldr_imm(3, 2, 12);
    e.cmp_reg(3, 1);
    e.b_short_cond(kCondNE, lbl_gv_miss);
    e.ldr_imm(1, kRegCtx, aot::kCtxOffEngineGenPtr);
    e.ldr_imm(1, 1, 0);
    e.ldr_imm(3, 2, 16);
    e.cmp_reg(3, 1);
    e.b_short_cond(kCondNE, lbl_gv_miss);
    e.cmp_imm8(0, 0);
    e.b_short_cond(kCondNE, lbl_gv_glob);
    e.ldr_imm(1, kRegCtx, aot::kCtxOffSelfStore);
    e.ldr_imm(0, kRegCtx, aot::kCtxOffSelfGenPtr);
    e.b_short_uncond(lbl_gv_chk_store);
    e.bind_label(lbl_gv_glob);
    e.ldr_imm(1, kRegCtx, aot::kCtxOffGlobalStore);
    e.ldr_imm(0, kRegCtx, aot::kCtxOffGlobalGenPtr);
    e.bind_label(lbl_gv_chk_store);
    e.cmp_imm8(1, 0);
    e.b_short_cond(kCondEQ, lbl_gv_miss);
    e.ldr_imm(3, 2, 0);
    e.cmp_reg(3, 1);
    e.b_short_cond(kCondNE, lbl_gv_miss);
    e.ldr_imm(0, 0, 0);
    e.ldr_imm(3, 2, 20);
    e.cmp_reg(3, 0);
    e.b_short_cond(kCondNE, lbl_gv_miss);
    e.ldr_imm(3, 2, 4);
    e.ldr_imm(1, 3, 4);
    e.load_u32(2, 0xFFF90000u);
    e.cmp_reg(1, 2);
    e.b_short_cond(2 /* CS: >= 0xFFF90000 */, lbl_gv_miss);
    e.ldr_imm(0, 3, 0);
    e.emit16(0x4662); // mov r2, ip
    e.str_imm(0, 2, 0);
    e.str_imm(1, 2, 4);
    e.mov_imm8(0, 1);
    e.emit16(0x4770); // bx lr
    e.bind_label(lbl_gv_miss);
    e.mov_imm8(0, 0);
    e.emit16(0x4770); // bx lr

    if (compiled_ops < 4 || !e.finalize())
        return false;

    out.code_id = code_id;
    out.bytecode_hash = aot::fnv1a64(raw_code.bytes().data(), raw_code.size());
    out.entry_pc = 0;
    out.flags = aot::kEntryFlagFullScript | (has_loop ? aot::kEntryFlagHasLoop : 0);
    out.expected_local_count = local_info.slot_count;
    out.compiled_ops = static_cast<std::uint16_t>(std::min<std::size_t>(compiled_ops, 65535));
    out.code = std::move(e.bytes);
    out.debug_entries = std::move(e.debug_entries);
    out.debug_strings = std::move(e.debug_strings);
    stats.compiled_ops += static_cast<std::uint32_t>(compiled_ops);
    stats.has_loop = has_loop;
    return true;
}

} // namespace

AotCompileSummary compile_dsi_aot(const std::filesystem::path &package_path,
                                  const std::filesystem::path &out_dir,
                                  std::uint32_t max_code_bytes) {
    if (max_code_bytes < 128u * 1024u)
        max_code_bytes = 256u * 1024u;
    AotCompileSummary summary;
    std::ifstream pkg_in(package_path, std::ios::binary | std::ios::ate);
    if (!pkg_in)
        throw Error(ErrorKind::io, "failed to open package for AOT compilation");
    const auto pkg_size = static_cast<std::size_t>(pkg_in.tellg());
    pkg_in.seekg(0);
    std::vector<std::uint8_t> pkg_buf(pkg_size);
    if (!pkg_in.read(reinterpret_cast<char *>(pkg_buf.data()), static_cast<std::streamsize>(pkg_size)))
        throw Error(ErrorKind::io, "failed to read package for AOT compilation");
    const auto package = Package::from_bytes(std::move(pkg_buf));

    const auto *code_chunk = package.find_chunk("CODE");
    if (!code_chunk)
        return summary;

    const std::uint8_t bc_ver = package.general_info() ? package.general_info()->bytecode_version : 15;
    const auto vari = build_vari_map(package);
    const auto funcs = build_func_map(package);
    std::vector<std::string_view> str_table;
    str_table.reserve(package.strings().size());
    for (std::size_t si = 0; si < package.strings().size(); ++si)
        str_table.push_back(package.string_at(si));
    const auto bytes = package.view();
    const auto code_count = bytes.u32(code_chunk->data_offset);
    summary.scripts_scanned = code_count;

    struct Candidate {
        std::uint32_t score = 0;
        CompiledScript script;
    };
    std::vector<Candidate> candidates;

    for (std::uint32_t i = 0; i < code_count; ++i) {
        const auto entry_ptr = bytes.u32(code_chunk->data_offset + 4 + i * 4);
        const auto blob_len = bytes.u32(entry_ptr + 4);
        if (blob_len < 16 || blob_len > 65536 || (blob_len % 4) != 0)
            continue;
        std::size_t blob_off = 0;
        if (bc_ver >= 15) {
            const auto rel = bytes.i32(entry_ptr + 12);
            const auto signed_off = static_cast<std::int64_t>(entry_ptr + 12) + rel;
            if (signed_off < 0 || static_cast<std::uint64_t>(signed_off) + blob_len > bytes.size())
                continue;
            blob_off = static_cast<std::size_t>(signed_off);
        } else {
            blob_off = entry_ptr + 8;
        }
        try {
            const BinaryView raw_code(std::span<const std::uint8_t>(bytes.bytes().data() + blob_off, blob_len), blob_off);
            const auto program = decode(raw_code, bc_ver);
            CompiledScript cs;
            CompileStats stats;
            if (!try_compile_script(i, raw_code, program, vari, funcs, str_table, cs, stats))
                continue;
            if (cs.code.size() > 122880u)
                continue;
            const std::uint32_t name_ptr = bytes.u32(entry_ptr);
            std::string_view code_name;
            if (name_ptr > 0 && name_ptr < bytes.size()) {
                const auto *sdata = reinterpret_cast<const char *>(bytes.bytes().data() + name_ptr);
                const std::size_t max_len = std::min<std::size_t>(bytes.size() - name_ptr, 128);
                code_name = std::string_view(sdata, strnlen(sdata, max_len));
            }
            const bool is_draw = code_name.find("_Draw_") != std::string_view::npos;
            const bool is_step = code_name.find("_Step_") != std::string_view::npos;
            const bool is_alarm = code_name.find("_Alarm_") != std::string_view::npos;
            const bool is_per_frame = is_draw || is_step;
            const bool is_hot_battle =
                code_name == "gml_Object_obj_base_writer_Draw_0" ||
                code_name == "gml_Object_obj_base_writer_Alarm_0" ||
                code_name == "gml_Object_obj_battlecontroller_Draw_0" ||
                code_name == "gml_Object_obj_gasterblaster_Draw_0" ||
                code_name == "gml_Object_obj_sans_bonebul_Draw_0" ||
                code_name == "gml_Object_obj_bonestab_Draw_0" ||
                code_name == "gml_Object_obj_boneplat_Draw_0" ||
                code_name == "gml_Object_obj_heart_sansbattle_Step_0" ||
                code_name == "gml_Object_obj_sansb_Step_0";
            const std::uint32_t score = (is_hot_battle ? 1000000u : 0u) +
                                        (is_per_frame ? 200000u : (is_alarm ? 80000u : 0u)) +
                                        (stats.has_loop ? 100000u : 0u) +
                                        cs.compiled_ops * (stats.has_loop ? 16u : (is_per_frame ? 8u : 1u)) +
                                        stats.fused_ops * 8u + stats.strength_reduces * 16u;
            summary.total_const_folds += stats.const_folds;
            summary.total_strength_reduces += stats.strength_reduces;
            summary.total_fused_ops += stats.fused_ops;
            candidates.push_back({score, std::move(cs)});
        } catch (...) {
            continue;
        }
    }

    std::sort(candidates.begin(), candidates.end(), [](const Candidate &a, const Candidate &b) {
        return a.score > b.score;
    });

    std::vector<aot::Entry> entries;
    std::vector<std::uint8_t> code_blob;
    std::vector<aot::DebugEntry> debug_entries;
    std::vector<char> debug_strings;

    for (auto &cand : candidates) {
        auto &cs = cand.script;
        while ((code_blob.size() & 31) != 0)
            code_blob.push_back(0x00);
        if (code_blob.size() + cs.code.size() > max_code_bytes)
            continue;
        if (debug_entries.size() + cs.debug_entries.size() > 65535)
            break;

        const auto code_off = static_cast<std::uint32_t>(code_blob.size());
        code_blob.insert(code_blob.end(), cs.code.begin(), cs.code.end());

        const auto dbg_first = static_cast<std::uint16_t>(debug_entries.size());
        const auto str_base = static_cast<std::uint32_t>(debug_strings.size());
        debug_strings.insert(debug_strings.end(), cs.debug_strings.begin(), cs.debug_strings.end());
        for (auto de : cs.debug_entries) {
            if (de.text_offset != std::numeric_limits<std::uint32_t>::max())
                de.text_offset += str_base;
            debug_entries.push_back(de);
        }

        aot::Entry ent{};
        ent.code_id = cs.code_id;
        ent.code_offset = code_off;
        ent.bytecode_hash = cs.bytecode_hash;
        ent.code_size = static_cast<std::uint32_t>(cs.code.size());
        ent.entry_pc = cs.entry_pc;
        ent.flags = cs.flags;
        ent.expected_local_count = cs.expected_local_count;
        ent.debug_first = dbg_first;
        ent.debug_count = static_cast<std::uint16_t>(cs.debug_entries.size());
        ent.compiled_ops = cs.compiled_ops;
        entries.push_back(ent);
    }

    std::sort(entries.begin(), entries.end(), [](const aot::Entry &a, const aot::Entry &b) {
        return a.code_id < b.code_id;
    });

    std::filesystem::create_directories(out_dir);
    const auto out_path = out_dir / "regml-code.bin";
    std::ofstream out(out_path, std::ios::binary | std::ios::trunc);
    if (!out)
        throw Error(ErrorKind::io, "failed to open regml-code.bin for writing");

    aot::Header hdr{};
    hdr.data_win_size = static_cast<std::uint32_t>(bytes.size());
    hdr.data_win_hash = aot::fnv1a64(bytes.bytes().data(), bytes.size());
    hdr.entry_count = static_cast<std::uint32_t>(entries.size());
    hdr.code_bytes = static_cast<std::uint32_t>(code_blob.size());
    hdr.debug_offset = static_cast<std::uint32_t>(
        sizeof(aot::Header) + entries.size() * sizeof(aot::Entry) + code_blob.size());
    hdr.debug_entry_count = static_cast<std::uint32_t>(debug_entries.size());
    hdr.debug_string_bytes = static_cast<std::uint32_t>(debug_strings.size());

    out.write(reinterpret_cast<const char *>(&hdr), sizeof(hdr));
    if (!entries.empty())
        out.write(reinterpret_cast<const char *>(entries.data()),
                  static_cast<std::streamsize>(entries.size() * sizeof(aot::Entry)));
    if (!code_blob.empty())
        out.write(reinterpret_cast<const char *>(code_blob.data()),
                  static_cast<std::streamsize>(code_blob.size()));
    if (!debug_entries.empty())
        out.write(reinterpret_cast<const char *>(debug_entries.data()),
                  static_cast<std::streamsize>(debug_entries.size() * sizeof(aot::DebugEntry)));
    if (!debug_strings.empty())
        out.write(debug_strings.data(), static_cast<std::streamsize>(debug_strings.size()));

    summary.scripts_compiled = static_cast<std::uint32_t>(entries.size());
    summary.total_code_bytes = static_cast<std::uint32_t>(code_blob.size());
    summary.total_debug_entries = static_cast<std::uint32_t>(debug_entries.size());
    summary.output_path = out_path;
    std::cout << "AOT: compiled " << summary.scripts_compiled << "/" << summary.scripts_scanned
              << " FULL scripts -> " << summary.output_path.string() << " (" << summary.total_code_bytes
              << " B Thumb-1, " << summary.total_const_folds << " folds, "
              << summary.total_strength_reduces << " shifts, "
              << summary.total_fused_ops << " fused)\n";
    return summary;
}

} // namespace regml
