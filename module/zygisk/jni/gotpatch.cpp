#include "gotpatch.hpp"
#include "common.hpp"

#include <elf.h>
#include <link.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace hk {

namespace {

#if defined(__LP64__)
using E_Dyn  = Elf64_Dyn;
using E_Sym  = Elf64_Sym;
using E_Rela = Elf64_Rela;
using E_Phdr = Elf64_Phdr;
using E_Addr = Elf64_Addr;
#define HK_R_SYM(i)  ELF64_R_SYM(i)
#else
using E_Dyn  = Elf32_Dyn;
using E_Sym  = Elf32_Sym;
using E_Rela = Elf32_Rel;
using E_Phdr = Elf32_Phdr;
using E_Addr = Elf32_Addr;
#define HK_R_SYM(i)  ELF32_R_SYM(i)
#endif

struct Seg {
    uintptr_t start;
    uintptr_t end;
    int prot;
};

// 用裸系统调用读 /proc/self/maps：
// 这个函数在 hook 安装期间可能被调用，不能依赖已经被我们改过的 libc GOT。
bool load_segments(std::vector<Seg> &segs) {
    std::string maps;
    if (!read_all_path("/proc/self/maps", maps)) return false;

    segs.clear();
    segs.reserve(512);

    size_t pos = 0;
    while (pos < maps.size()) {
        size_t nl = maps.find('\n', pos);
        if (nl == std::string::npos) nl = maps.size();

        unsigned long start = 0, end = 0;
        char perms[8] = {0};
        // 形如 7f12345000-7f12346000 r-xp 00002000 fe:00 235 /system/lib64/libc.so
        if (sscanf(maps.c_str() + pos, "%lx-%lx %7s", &start, &end, perms) == 3) {
            int prot = 0;
            if (perms[0] == 'r') prot |= 0x1;  // PROT_READ
            if (perms[1] == 'w') prot |= 0x2;  // PROT_WRITE
            if (perms[2] == 'x') prot |= 0x4;  // PROT_EXEC
            segs.push_back({(uintptr_t)start, (uintptr_t)end, prot});
        }
        pos = nl + 1;
        if (nl == maps.size()) break;
    }
    return !segs.empty();
}

int prot_of(const std::vector<Seg> &segs, uintptr_t addr) {
    for (const auto &s : segs) {
        if (addr >= s.start && addr < s.end) return s.prot;
    }
    return -1;
}

bool write_slot(void **slot, void *val, const std::vector<Seg> &segs) {
    const uintptr_t addr = (uintptr_t)slot;
    const long ps = sysconf(_SC_PAGESIZE);
    const uintptr_t page = addr & ~(uintptr_t)(ps - 1);

    int orig = prot_of(segs, addr);
    if (orig < 0) orig = 0x1 | 0x2;  // 查不到就当作 RW

    const bool need_rw = (orig & 0x2) == 0;
    if (need_rw) {
        if (raw_mprotect((void *)page, (size_t)ps, 0x1 | 0x2) != 0) {
            // 槽位可能正好跨页，退一步把两页一起放开
            if (raw_mprotect((void *)page, (size_t)(ps * 2), 0x1 | 0x2) != 0) {
                return false;
            }
        }
    }

    *slot = val;

    if (need_rw) {
        raw_mprotect((void *)page, (size_t)ps, orig);
        __builtin___clear_cache((char *)slot, (char *)slot + sizeof(void *));
    }
    return true;
}

size_t patch_one(uintptr_t base, const E_Phdr *phdr, size_t phnum,
                 const HookSpec *specs, size_t count,
                 const std::vector<Seg> &segs) {
    const E_Dyn *dyn = nullptr;
    for (size_t i = 0; i < phnum; ++i) {
        if (phdr[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const E_Dyn *>(base + phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;

    const E_Sym *symtab = nullptr;
    const char *strtab = nullptr;
    const E_Rela *jmprel = nullptr;
    size_t pltrelsz = 0;
    long pltrel = DT_RELA;
    const E_Rela *rela = nullptr;
    size_t relasz = 0;

    for (const E_Dyn *d = dyn; d->d_tag != DT_NULL; ++d) {
        switch (d->d_tag) {
        case DT_SYMTAB:
            symtab = reinterpret_cast<const E_Sym *>(base + d->d_un.d_ptr);
            break;
        case DT_STRTAB:
            strtab = reinterpret_cast<const char *>(base + d->d_un.d_ptr);
            break;
        case DT_JMPREL:
            jmprel = reinterpret_cast<const E_Rela *>(base + d->d_un.d_ptr);
            break;
        case DT_PLTRELSZ:
            pltrelsz = d->d_un.d_val;
            break;
        case DT_PLTREL:
            pltrel = (long)d->d_un.d_val;
            break;
        case DT_RELA:
        case DT_REL:
            rela = reinterpret_cast<const E_Rela *>(base + d->d_un.d_ptr);
            break;
        case DT_RELASZ:
        case DT_RELSZ:
            relasz = d->d_un.d_val;
            break;
        default:
            break;
        }
    }

    if (!symtab || !strtab) return 0;
    // 只处理重定位项类型和本机位数一致的那张表
    if (pltrel != DT_RELA && pltrel != DT_REL) return 0;

    size_t hits = 0;

    auto scan = [&](const E_Rela *tab, size_t bytes) {
        if (!tab || bytes == 0) return;
        const size_t n = bytes / sizeof(E_Rela);
        for (size_t i = 0; i < n; ++i) {
            unsigned sym = HK_R_SYM(tab[i].r_info);
            if (sym == 0) continue;

            const char *name = strtab + symtab[sym].st_name;
            if (!name || !*name) continue;

            for (size_t k = 0; k < count; ++k) {
                if (!specs[k].symbol) continue;
                if (strcmp(name, specs[k].symbol) != 0) continue;

                void **slot = reinterpret_cast<void **>(base + tab[i].r_offset);
                if (*slot == specs[k].replacement) break;
                if (specs[k].backup && *specs[k].backup == nullptr) {
                    *specs[k].backup = *slot;
                }
                if (write_slot(slot, specs[k].replacement, segs)) ++hits;
                break;
            }
        }
    };

    scan(jmprel, pltrelsz);
    scan(rela, relasz);
    return hits;
}

struct WalkCtx {
    const HookSpec *specs;
    size_t count;
    const std::vector<Seg> *segs;
    size_t total;
};

int walk_cb(struct dl_phdr_info *info, size_t, void *data) {
    auto *ctx = static_cast<WalkCtx *>(data);

    if (!info->dlpi_phdr || info->dlpi_phnum == 0) return 0;

    // 不改自己，否则递归风险很高
    if (info->dlpi_name && strstr(info->dlpi_name, "hidekit")) return 0;

    ctx->total += patch_one((uintptr_t)info->dlpi_addr, info->dlpi_phdr,
                            info->dlpi_phnum, ctx->specs, ctx->count,
                            *ctx->segs);
    return 0;
}

} // namespace

size_t got_patch_all(const HookSpec *specs, size_t count) {
    if (!specs || count == 0) return 0;

    std::vector<Seg> segs;
    if (!load_segments(segs)) {
        HKWARN("got_patch: 读不到 /proc/self/maps，跳过权限还原");
    }

    WalkCtx ctx{specs, count, &segs, 0};
    dl_iterate_phdr(walk_cb, &ctx);

    HKLOG("got_patch: %zu slots patched", ctx.total);
    return ctx.total;
}

} // namespace hk
