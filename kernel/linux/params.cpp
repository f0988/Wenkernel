/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Linux 模块参数（__param 段）与数值解析（M29 阶段 B）。
 *
 * Linux 的 module_param() 会在模块里生成
 *   static struct kernel_param __param_<name> __section("__param")
 * 条目里带 name/ops/perm 与指向变量地址的 union。加载器解析 `__param`
 * 段，把 insmod/finit_module 传入的 "name=value,..." 字符串按 ops 写进
 * 模块变量——没有这一步，模块的参数永远是零。
 *
 * 本文件提供：
 *   - kstrto* 族（模块和参数解析共用，带范围检查）
 *   - param_ops_* 真实现（7.x 形态：flags/set/get/free）
 *   - C 桥 wenkernel_linux_param_apply()：给 Rust 加载器调用
 */

#include "kernel/linux/linux_internal.h"

namespace wenkernel::linuxabi {
namespace {

constexpr unsigned long kMaxParamString = 1024;  /* 单条参数值的上限 */

bool is_space(char c) { return c == ' ' || c == '\t'; }

/* 跳过前导空白；返回剩余长度是否非零。 */
bool skip_space(const char** p, const char* end) {
    while (*p < end && is_space(**p)) {
        ++*p;
    }
    return *p < end;
}

unsigned digit_value(char c) {
    if (c >= '0' && c <= '9') {
        return static_cast<unsigned>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<unsigned>(c - 'a') + 10u;
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<unsigned>(c - 'A') + 10u;
    }
    return 16u;
}

int parse_uint64(const char* s, unsigned int base, bool allow_negative,
                 unsigned long long* out, bool* negative) {
    if (s == nullptr || out == nullptr || negative == nullptr) {
        return -22; /* -EINVAL */
    }
    const char* p = s;
    unsigned long long acc = 0;
    bool neg = false;
    int rc = 0;

    if (!skip_space(&p, p + kMaxParamString)) {
        return -22;
    }
    if (*p == '+') {
        ++p;
    } else if (*p == '-') {
        if (!allow_negative) {
            return -22;
        }
        neg = true;
        ++p;
    }
    if (base == 0) {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
            base = 16;
            p += 2;
        } else if (p[0] == '0') {
            base = 8;
            /* 单独的 "0" 合法 */
            if (p[1] == '\0' || p[1] == '\n') {
                *out = 0;
                *negative = neg;
                return 0;
            }
        } else {
            base = 10;
        }
    }
    if (base < 2 || base > 16) {
        return -22;
    }

    const char* digits = p;
    while (*p != '\0' && *p != '\n') {
        const unsigned d = digit_value(*p);
        if (d >= base) {
            return -22;
        }
        /* 溢出检查：acc*base + d */
        if (acc > (0xFFFFFFFFFFFFFFFFull - d) / base) {
            return -34; /* -ERANGE */
        }
        acc = acc * base + d;
        ++p;
    }
    if (p == digits) {
        return -22; /* 没有数字 */
    }
    /* 只允许末尾换行 */
    while (*p == '\n') {
        ++p;
    }
    if (*p != '\0') {
        return -22;
    }

    *out = acc;
    *negative = neg;
    return 0;
}

int to_signed(unsigned long long v, bool neg, unsigned long long min_mag,
              unsigned long long max_mag, long long* out) {
    if (neg) {
        if (v > min_mag) {
            return -34;
        }
        if (v == min_mag) {
            *out = (v == 0) ? 0 : -static_cast<long long>(min_mag - 1) - 1;
            return 0;
        }
        *out = -static_cast<long long>(v);
        return 0;
    }
    if (v > max_mag) {
        return -34;
    }
    *out = static_cast<long long>(v);
    return 0;
}

} // namespace
} // namespace wenkernel::linuxabi

/* ------------------------------------------------------------------ */
/* kstrto* 族                                                         */
/* ------------------------------------------------------------------ */

extern "C" int kstrtoull(const char* s, unsigned int base,
                         unsigned long long* res) {
    unsigned long long v = 0;
    bool neg = false;
    const int rc = wenkernel::linuxabi::parse_uint64(s, base, false, &v, &neg);
    if (rc != 0) {
        return rc;
    }
    *res = v;
    return 0;
}

extern "C" int kstrtoll(const char* s, unsigned int base, long long* res) {
    unsigned long long v = 0;
    bool neg = false;
    const int rc = wenkernel::linuxabi::parse_uint64(s, base, true, &v, &neg);
    if (rc != 0) {
        return rc;
    }
    return wenkernel::linuxabi::to_signed(v, neg, 0x8000000000000000ull,
                                          0x7FFFFFFFFFFFFFFFull, res);
}

extern "C" int kstrtoul(const char* s, unsigned int base, unsigned long* res) {
    static_assert(sizeof(unsigned long) == 8, "x86_64 only");
    unsigned long long v = 0;
    bool neg = false;
    const int rc = wenkernel::linuxabi::parse_uint64(s, base, false, &v, &neg);
    if (rc != 0) {
        return rc;
    }
    *res = v;
    return 0;
}

extern "C" int kstrtol(const char* s, unsigned int base, long* res) {
    long long v = 0;
    const int rc = kstrtoll(s, base, &v);
    if (rc != 0) {
        return rc;
    }
    *res = static_cast<long>(v);
    return 0;
}

extern "C" int kstrtouint(const char* s, unsigned int base, unsigned int* res) {
    unsigned long long v = 0;
    bool neg = false;
    const int rc = wenkernel::linuxabi::parse_uint64(s, base, false, &v, &neg);
    if (rc != 0) {
        return rc;
    }
    if (v > 0xFFFFFFFFull) {
        return -34;
    }
    *res = static_cast<unsigned int>(v);
    return 0;
}

extern "C" int kstrtoint(const char* s, unsigned int base, int* res) {
    long long v = 0;
    const int rc = kstrtoll(s, base, &v);
    if (rc != 0) {
        return rc;
    }
    if (v < -2147483648ll || v > 2147483647ll) {
        return -34;
    }
    *res = static_cast<int>(v);
    return 0;
}

/* Linux 把 kstrtou8/s8/u16/s16/u32/s32 写成 <linux/kstrtox.h> 的 static
 * inline，模块不会引用它们的符号；但旧 .ko 与导出表按名字查，这里给出
 * 同名 extern "C" 实现（语义与上游一致：先按 64 位解析，再做范围检查）。 */
extern "C" int kstrtou8(const char* s, unsigned int base, u8* res) {
    unsigned long long v = 0;
    const int rc = kstrtoull(s, base, &v);
    if (rc != 0) {
        return rc;
    }
    if (v > 0xFFull) {
        return -34; /* -ERANGE */
    }
    *res = static_cast<u8>(v);
    return 0;
}

extern "C" int kstrtos8(const char* s, unsigned int base, signed char* res) {
    long long v = 0;
    const int rc = kstrtoll(s, base, &v);
    if (rc != 0) {
        return rc;
    }
    if (v < -128ll || v > 127ll) {
        return -34;
    }
    *res = static_cast<signed char>(v);
    return 0;
}

extern "C" int kstrtou16(const char* s, unsigned int base, u16* res) {
    unsigned long long v = 0;
    const int rc = kstrtoull(s, base, &v);
    if (rc != 0) {
        return rc;
    }
    if (v > 0xFFFFull) {
        return -34;
    }
    *res = static_cast<u16>(v);
    return 0;
}

extern "C" int kstrtos16(const char* s, unsigned int base, short* res) {
    long long v = 0;
    const int rc = kstrtoll(s, base, &v);
    if (rc != 0) {
        return rc;
    }
    if (v < -32768ll || v > 32767ll) {
        return -34;
    }
    *res = static_cast<short>(v);
    return 0;
}

extern "C" int kstrtou32(const char* s, unsigned int base, u32* res) {
    return kstrtouint(s, base, res);
}

extern "C" int kstrtos32(const char* s, unsigned int base, int* res) {
    return kstrtoint(s, base, res);
}

extern "C" int kstrtobool(const char* s, bool* res) {
    if (s == nullptr || res == nullptr) {
        return -22;
    }
    const char* p = s;
    const char* end = p + wenkernel::linuxabi::kMaxParamString;
    if (!wenkernel::linuxabi::skip_space(&p, end)) {
        return -22;
    }
    struct Truth {
        const char* text;
        bool value;
    };
    static const Truth kTruths[] = {
        {"1", true},     {"y", true},      {"Y", true},     {"on", true},
        {"On", true},    {"ON", true},     {"true", true},  {"True", true},
        {"TRUE", true},  {"0", false},     {"n", false},    {"N", false},
        {"off", false},  {"Off", false},   {"OFF", false},  {"false", false},
        {"False", false},{"FALSE", false},
    };
    for (const Truth& t : kTruths) {
        const char* a = p;
        const char* b = t.text;
        while (*a != '\0' && *a != '\n' && *b != '\0' && *a == *b) {
            ++a;
            ++b;
        }
        if ((*a == '\0' || *a == '\n') && *b == '\0') {
            *res = t.value;
            return 0;
        }
    }
    return -22;
}

/* ------------------------------------------------------------------ */
/* param_ops                                                          */
/* ------------------------------------------------------------------ */

namespace {

/* 有符号/无符号整数参数的统一实现（elemsize 区分宽度）。 */
int param_set_integer(const char* val, const struct kernel_param* kp,
                      unsigned int elemsize, bool is_signed) {
    if (kp == nullptr || kp->arg == nullptr) {
        return -22;
    }
    if (val == nullptr) {
        return -22;
    }
    long long sv = 0;
    unsigned long long uv = 0;
    bool neg = false;
    if (is_signed) {
        int rc = kstrtoll(val, 0, &sv);
        if (rc != 0) {
            return rc;
        }
        if (elemsize == 1 && (sv < -128 || sv > 127)) {
            return -34;
        }
        if (elemsize == 2 && (sv < -32768 || sv > 32767)) {
            return -34;
        }
        if (elemsize == 4 &&
            (sv < -2147483648ll || sv > 2147483647ll)) {
            return -34;
        }
        uv = static_cast<unsigned long long>(sv);
    } else {
        int rc = kstrtoull(val, 0, &uv);
        if (rc != 0) {
            return rc;
        }
        if (elemsize == 1 && uv > 0xFFull) {
            return -34;
        }
        if (elemsize == 2 && uv > 0xFFFFull) {
            return -34;
        }
        if (elemsize == 4 && uv > 0xFFFFFFFFull) {
            return -34;
        }
    }
    switch (elemsize) {
        case 1:
            *static_cast<unsigned char*>(kp->arg) =
                static_cast<unsigned char>(uv & 0xFF);
            break;
        case 2:
            *static_cast<unsigned short*>(kp->arg) =
                static_cast<unsigned short>(uv & 0xFFFF);
            break;
        case 4:
            *static_cast<unsigned int*>(kp->arg) =
                static_cast<unsigned int>(uv & 0xFFFFFFFFu);
            break;
        default:
            *static_cast<unsigned long long*>(kp->arg) = uv;
            break;
    }
    return 0;
}

int param_get_integer(char* buffer, const struct kernel_param* kp,
                      unsigned int elemsize, bool is_signed) {
    if (buffer == nullptr || kp == nullptr || kp->arg == nullptr) {
        return -22;
    }
    if (is_signed) {
        long long v = 0;
        switch (elemsize) {
            case 1:
                v = *static_cast<const signed char*>(kp->arg);
                break;
            case 2:
                v = *static_cast<const short*>(kp->arg);
                break;
            case 4:
                v = *static_cast<const int*>(kp->arg);
                break;
            default:
                v = static_cast<long long>(
                    *static_cast<const long long*>(kp->arg));
                break;
        }
        return snprintf(buffer, 4096, "%lld\n", v);
    }
    unsigned long long v = 0;
    switch (elemsize) {
        case 1:
            v = *static_cast<const unsigned char*>(kp->arg);
            break;
        case 2:
            v = *static_cast<const unsigned short*>(kp->arg);
            break;
        case 4:
            v = *static_cast<const unsigned int*>(kp->arg);
            break;
        default:
            v = *static_cast<const unsigned long long*>(kp->arg);
            break;
    }
    return snprintf(buffer, 4096, "%llu\n", v);
}

/* 把逗号分隔的列表写进 elemsize 宽的数组（module_param_array）。 */
bool next_csv(const char** p, const char** out, unsigned long* len) {
    const char* s = *p;
    while (*s == ' ') {
        ++s;
    }
    if (*s == '\0') {
        return false;
    }
    /* 允许整体被引号包住 */
    if (*s == '"') {
        ++s;
        const char* start = s;
        while (*s != '\0' && *s != '"') {
            ++s;
        }
        *out = start;
        *len = static_cast<unsigned long>(s - start);
        if (*s == '"') {
            ++s;
        }
        while (*s != '\0' && *s != ',') {
            ++s;
        }
        if (*s == ',') {
            ++s;
        }
        *p = s;
        return true;
    }
    const char* start = s;
    while (*s != '\0' && *s != ',') {
        ++s;
    }
    const char* end = s;
    while (end > start && end[-1] == ' ') {
        --end;
    }
    *out = start;
    *len = static_cast<unsigned long>(end - start);
    if (*s == ',') {
        ++s;
    }
    *p = s;
    return true;
}

} // namespace

namespace {
constexpr struct kernel_param_ops param_ops_byte_impl = {
    0u,
    [](const char* v, const struct kernel_param* kp) {
        return param_set_integer(v, kp, 1, false);
    },
    [](char* b, const struct kernel_param* kp) {
        return param_get_integer(b, kp, 1, false);
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_byte = param_ops_byte_impl;

namespace {
constexpr struct kernel_param_ops param_ops_short_impl = {
    0u,
    [](const char* v, const struct kernel_param* kp) {
        return param_set_integer(v, kp, 2, true);
    },
    [](char* b, const struct kernel_param* kp) {
        return param_get_integer(b, kp, 2, true);
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_short = param_ops_short_impl;

namespace {
constexpr struct kernel_param_ops param_ops_ushort_impl = {
    0u,
    [](const char* v, const struct kernel_param* kp) {
        return param_set_integer(v, kp, 2, false);
    },
    [](char* b, const struct kernel_param* kp) {
        return param_get_integer(b, kp, 2, false);
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_ushort = param_ops_ushort_impl;

namespace {
constexpr struct kernel_param_ops param_ops_int_impl = {
    0u,
    [](const char* v, const struct kernel_param* kp) {
        return param_set_integer(v, kp, 4, true);
    },
    [](char* b, const struct kernel_param* kp) {
        return param_get_integer(b, kp, 4, true);
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_int = param_ops_int_impl;

namespace {
constexpr struct kernel_param_ops param_ops_uint_impl = {
    0u,
    [](const char* v, const struct kernel_param* kp) {
        return param_set_integer(v, kp, 4, false);
    },
    [](char* b, const struct kernel_param* kp) {
        return param_get_integer(b, kp, 4, false);
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_uint = param_ops_uint_impl;

namespace {
constexpr struct kernel_param_ops param_ops_long_impl = {
    0u,
    [](const char* v, const struct kernel_param* kp) {
        return param_set_integer(v, kp, 8, true);
    },
    [](char* b, const struct kernel_param* kp) {
        return param_get_integer(b, kp, 8, true);
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_long = param_ops_long_impl;

namespace {
constexpr struct kernel_param_ops param_ops_ulong_impl = {
    0u,
    [](const char* v, const struct kernel_param* kp) {
        return param_set_integer(v, kp, 8, false);
    },
    [](char* b, const struct kernel_param* kp) {
        return param_get_integer(b, kp, 8, false);
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_ulong = param_ops_ulong_impl;

/* charp：值是一根由内核分配的字符串，模块只持有指针。 */
namespace {
constexpr struct kernel_param_ops param_ops_charp_impl = {
    0u,
    [](const char* val, const struct kernel_param* kp) -> int {
        if (kp == nullptr || kp->arg == nullptr) {
            return -22;
        }
        char** target = static_cast<char**>(kp->arg);
        if (val == nullptr) {
            /* Linux: val==NULL 表示清空 */
            if (*target != nullptr) {
                kfree(*target);
                *target = nullptr;
            }
            return 0;
        }
        size_t len = strlen(val);
        if (len > wenkernel::linuxabi::kMaxParamString) {
            return -36; /* -ENOSPC */
        }
        char* copy = static_cast<char*>(kmalloc(len + 1, GFP_KERNEL));
        if (copy == nullptr) {
            return -12; /* -ENOMEM */
        }
        memcpy(copy, val, len + 1);
        if (*target != nullptr) {
            kfree(*target);
        }
        *target = copy;
        return 0;
    },
    [](char* buffer, const struct kernel_param* kp) -> int {
        const char* v = *static_cast<char* const*>(kp->arg);
        return snprintf(buffer, 4096, "%s\n", v == nullptr ? "(null)" : v);
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_charp = param_ops_charp_impl;

/* string：定长缓冲区（kparam_string）。 */
namespace {
constexpr struct kernel_param_ops param_ops_string_impl = {
    0u,
    [](const char* val, const struct kernel_param* kp) -> int {
        if (kp == nullptr || kp->str == nullptr) {
            return -22;
        }
        const struct kparam_string* kps = kp->str;
        if (kps->string == nullptr || kps->maxlen == 0) {
            return -22;
        }
        if (val == nullptr) {
            kps->string[0] = '\0';
            return 0;
        }
        const size_t len = strlen(val);
        if (len >= kps->maxlen) {
            return -36;
        }
        memcpy(kps->string, val, len + 1);
        return 0;
    },
    [](char* buffer, const struct kernel_param* kp) -> int {
        const struct kparam_string* kps = kp->str;
        return snprintf(buffer, 4096, "%s\n",
                        kps->string == nullptr ? "" : kps->string);
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_string = param_ops_string_impl;

namespace {
constexpr struct kernel_param_ops param_ops_bool_impl = {
    0u,
    [](const char* val, const struct kernel_param* kp) -> int {
        if (kp == nullptr || kp->arg == nullptr) {
            return -22;
        }
        bool* target = static_cast<bool*>(kp->arg);
        if (val == nullptr) {
            *target = true;
            return 0;
        }
        return kstrtobool(val, target);
    },
    [](char* buffer, const struct kernel_param* kp) -> int {
        return snprintf(buffer, 4096, "%c\n",
                        *static_cast<bool*>(kp->arg) ? 'Y' : 'N');
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_bool = param_ops_bool_impl;

/* bool_enable_only：只接受「真」值，不接受 0（用于只允许打开的开关）。 */
namespace {
constexpr struct kernel_param_ops param_ops_bool_enable_only_impl = {
    0u,
    [](const char* val, const struct kernel_param* kp) -> int {
        if (kp == nullptr || kp->arg == nullptr) {
            return -22;
        }
        bool* target = static_cast<bool*>(kp->arg);
        if (val == nullptr) {
            *target = true;
            return 0;
        }
        bool parsed = false;
        const int rc = kstrtobool(val, &parsed);
        if (rc != 0) {
            return rc;
        }
        if (!parsed) {
            return -22;
        }
        *target = true;
        return 0;
    },
    [](char* buffer, const struct kernel_param* kp) -> int {
        return snprintf(buffer, 4096, "%c\n",
                        *static_cast<bool*>(kp->arg) ? 'Y' : 'N');
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_bool_enable_only = param_ops_bool_enable_only_impl;

/* invbool：语义取反（module_param(x, invbool, ...)）。 */
namespace {
constexpr struct kernel_param_ops param_ops_invbool_impl = {
    0u,
    [](const char* val, const struct kernel_param* kp) -> int {
        if (kp == nullptr || kp->arg == nullptr) {
            return -22;
        }
        bool* target = static_cast<bool*>(kp->arg);
        bool parsed = true;
        if (val != nullptr) {
            const int rc = kstrtobool(val, &parsed);
            if (rc != 0) {
                return rc;
            }
        }
        *target = !parsed;
        return 0;
    },
    [](char* buffer, const struct kernel_param* kp) -> int {
        return snprintf(buffer, 4096, "%c\n",
                        *static_cast<bool*>(kp->arg) ? 'N' : 'Y');
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_ops_invbool = param_ops_invbool_impl;

/* 数组：值是逗号分隔列表，元素再按 kparam_array->ops 逐个解析。
 * 7.x 删掉了 kernel_param_ops 里的 arr_set/arr_get，数组能力改由本 ops
 * 自己的 set()/get() 承担（上游 lib/params.c 的 param_array_set/get 同理），
 * 调用方只需像普通参数一样调 kp->ops->set()。 */
namespace {
constexpr struct kernel_param_ops param_array_ops_impl = {
    0u,
    [](const char* val, const struct kernel_param* kp) -> int {
        if (kp == nullptr || kp->arr == nullptr) {
            return -22;
        }
        const struct kparam_array* arr = kp->arr;
        if (arr->ops == nullptr || arr->ops->set == nullptr) {
            return -22;
        }
        if (arr->num != nullptr) {
            *arr->num = 0;
        }
        if (val == nullptr || val[0] == '\0') {
            return 0; /* 空串 = 清空数组 */
        }
        unsigned int count = 0;
        const char* p = val;
        const char* item = nullptr;
        unsigned long item_len = 0;
        while (next_csv(&p, &item, &item_len)) {
            if (count >= arr->max) {
                return -22;
            }
            char tmp[64];
            if (item_len >= sizeof(tmp)) {
                return -22;
            }
            memcpy(tmp, item, item_len);
            tmp[item_len] = '\0';
            /* 把元素地址包成临时 kernel_param 交给元素 ops */
            struct kernel_param element = *kp;
            element.arg = static_cast<char*>(arr->elem) +
                          static_cast<unsigned long>(count) * arr->elemsize;
            const int rc = arr->ops->set(tmp, &element);
            if (rc != 0) {
                return rc;
            }
            ++count;
        }
        if (arr->num != nullptr) {
            *arr->num = count;
        }
        return 0;
    },
    [](char* buffer, const struct kernel_param* kp) -> int {
        if (buffer == nullptr || kp == nullptr || kp->arr == nullptr) {
            return -22;
        }
        const struct kparam_array* arr = kp->arr;
        if (arr->ops == nullptr || arr->ops->get == nullptr) {
            return -22;
        }
        const unsigned int n = arr->num == nullptr ? 0u : *arr->num;
        unsigned long used = 0;
        for (unsigned int i = 0; i < n; ++i) {
            if (i != 0) {
                buffer[used++] = ',';
            }
            struct kernel_param element = *kp;
            element.arg = static_cast<char*>(arr->elem) +
                          static_cast<unsigned long>(i) * arr->elemsize;
            const int rc = arr->ops->get(buffer + used, &element);
            if (rc < 0) {
                return rc;
            }
            if (rc == 0) {
                break;
            }
            used += static_cast<unsigned long>(rc);
            /* 元素 get 自带尾随换行，数组项之间用逗号，去掉换行。 */
            while (used > 0 &&
                   (buffer[used - 1] == '\n' || buffer[used - 1] == ' ')) {
                --used;
            }
            if (used >= 4000) {
                break;
            }
        }
        buffer[used++] = '\n';
        buffer[used] = '\0';
        return static_cast<int>(used);
    },
    nullptr};
} // namespace

extern "C" const struct kernel_param_ops param_array_ops = param_array_ops_impl;

/* ------------------------------------------------------------------ */
/* __param 段解析（C 桥，给 Rust 加载器调用）                         */
/* ------------------------------------------------------------------ */

namespace {

struct ParamCursor {
    const char* p;
    const char* end;
};

bool cursor_next(ParamCursor* c, const char** out, unsigned long* len) {
    const char* s = c->p;
    while (s < c->end && (*s == ' ' || *s == '\t')) {
        ++s;
    }
    if (s >= c->end) {
        return false;
    }
    const char* start = s;
    while (s < c->end && *s != ',') {
        ++s;
    }
    const char* stop = s;
    while (stop > start && (stop[-1] == ' ' || stop[-1] == '\t')) {
        --stop;
    }
    *out = start;
    *len = static_cast<unsigned long>(stop - start);
    if (s < c->end && *s == ',') {
        ++s;
    }
    c->p = s;
    return true;
}

bool slice_eq(const char* a, unsigned long alen, const char* b) {
    if (b == nullptr) {
        return false;
    }
    unsigned long i = 0;
    for (; i < alen; ++i) {
        if (b[i] == '\0' || a[i] != b[i]) {
            return false;
        }
    }
    return b[i] == '\0';
}

/* entry 名（"hello.count"）与待匹配名（"count" 或 "hello.count"）比较：
 * 先比全名，再比「首个 '.' 之后」的后缀——Linux 只认全名，这里刻意放宽，
 * 让 insmod foo.ko count=5 与 foo.count=5 都能生效。 */
bool param_name_matches(const char* entry, const char* name,
                        unsigned long name_len) {
    if (slice_eq(name, name_len, entry)) {
        return true;
    }
    const char* dot = nullptr;
    for (const char* s = entry; *s != '\0'; ++s) {
        if (*s == '.') {
            dot = s;
        }
    }
    if (dot == nullptr) {
        return false;
    }
    return slice_eq(name, name_len, dot + 1);
}

const char* ops_name(const struct kernel_param_ops* ops) {
    if (ops == &param_ops_int) return "int";
    if (ops == &param_ops_uint) return "uint";
    if (ops == &param_ops_long) return "long";
    if (ops == &param_ops_ulong) return "ulong";
    if (ops == &param_ops_charp) return "charp";
    if (ops == &param_ops_bool) return "bool";
    if (ops == &param_ops_bool_enable_only) return "bool_enable_only";
    if (ops == &param_ops_invbool) return "invbool";
    if (ops == &param_ops_string) return "string";
    if (ops == &param_ops_byte) return "byte";
    if (ops == &param_ops_short) return "short";
    if (ops == &param_ops_ushort) return "ushort";
    if (ops == &param_array_ops) return "array";
    return "unknown";
}

bool op_is_boolean(const struct kernel_param_ops* ops) {
    return ops == &param_ops_bool || ops == &param_ops_bool_enable_only ||
           ops == &param_ops_invbool;
}

} // namespace

extern "C" int wenkernel_linux_param_apply(const void* param_sec,
                                           unsigned long sec_len,
                                           const char* params,
                                           unsigned long params_len,
                                           const char* modname,
                                           unsigned long modname_len) {
    const unsigned long kEntry = sizeof(struct kernel_param);
    const unsigned long entry_count = param_sec == nullptr ? 0 : sec_len / kEntry;
    unsigned long applied = 0;
    unsigned long unknown = 0;

    if (modname == nullptr) {
        modname = "";
        modname_len = 0;
    }

    /* 没有任何参数要传：直接成功（最常见路径）。 */
    if (params == nullptr || params_len == 0) {
        return 0;
    }

    ParamCursor cur{params, params + params_len};
    const char* token = nullptr;
    unsigned long token_len = 0;
    while (cursor_next(&cur, &token, &token_len)) {
        if (token_len == 0) {
            continue;
        }
        /* 去引号 */
        if (token_len >= 2 && token[0] == '"' && token[token_len - 1] == '"') {
            ++token;
            token_len -= 2;
        }

        const char* eq = nullptr;
        for (unsigned long i = 0; i < token_len; ++i) {
            if (token[i] == '=') {
                eq = token + i;
                break;
            }
        }

        char name_buf[128];
        const char* name = token;
        unsigned long name_len = token_len;
        char val_buf[wenkernel::linuxabi::kMaxParamString];
        const char* val = nullptr;
        unsigned long val_len = 0;

        if (eq != nullptr) {
            name_len = static_cast<unsigned long>(eq - token);
            val = eq + 1;
            val_len = token_len - name_len - 1;
            if (val_len >= sizeof(val_buf)) {
                printk("linux param: value too long for a parameter\n");
                return -22;
            }
            memcpy(val_buf, val, val_len);
            val_buf[val_len] = '\0';
        }
        if (name_len >= sizeof(name_buf)) {
            printk("linux param: parameter name too long\n");
            return -22;
        }
        memcpy(name_buf, name, name_len);
        name_buf[name_len] = '\0';

        /* 带模块名前缀时，前缀不匹配就跳过（可能属于别的模块）。 */
        const char* dot = nullptr;
        for (unsigned long i = 0; i < name_len; ++i) {
            if (name_buf[i] == '.') {
                dot = name_buf + i;
                break;
            }
        }
        if (dot != nullptr) {
            const unsigned long pre_len =
                static_cast<unsigned long>(dot - name_buf);
            if (!slice_eq(name_buf, pre_len, modname)) {
                continue;
            }
        }

        bool matched = false;
        for (unsigned long i = 0; i < entry_count; ++i) {
            const struct kernel_param* kp =
                reinterpret_cast<const struct kernel_param*>(
                    static_cast<const unsigned char*>(param_sec) + i * kEntry);
            if (kp->name == nullptr || !param_name_matches(kp->name, name_buf,
                                                           name_len)) {
                continue;
            }
            matched = true;
            if (kp->ops == nullptr) {
                printk("linux param: %s has no ops (unsupported module build?)\n",
                       kp->name);
                return -22;
            }
            /* 7.x 的 ops 结构里只有 flags/set/get/free：数组也走 set()。 */
            const char* use_val = val;
            /* 不带 '=' 的布尔开关表示「打开」，其余类型视为缺值。 */
            if (use_val == nullptr) {
                if (op_is_boolean(kp->ops)) {
                    use_val = "1";
                } else {
                    printk("linux param: '%s' needs a value ('%s=<v>')\n",
                           kp->name, kp->name);
                    return -22;
                }
            }
            int rc = 0;
            if (kp->ops == &param_array_ops && kp->arr == nullptr) {
                printk("linux param: %s: array parameter has no kparam_array\n",
                       kp->name);
                return -22;
            }
            if (kp->ops->set == nullptr) {
                printk("linux param: %s: ops has no set()\n", kp->name);
                return -22;
            }
            rc = kp->ops->set(use_val, kp);
            if (rc != 0) {
                printk("linux param: %s (%s): rejected value '%s' (err %d)\n",
                       kp->name, ops_name(kp->ops), use_val, rc);
                return rc;
            }
            ++applied;
            break;
        }

        if (!matched) {
            ++unknown;
            printk("linux param: unknown parameter '%s' (this module has %lu "
                   "declared)\n",
                   name_buf, entry_count);
        }
    }

    if (unknown != 0) {
        return -2; /* -ENOENT：与 Linux 一致，未知参数让加载失败 */
    }
    if (applied != 0) {
        printk("linux param: %lu parameter(s) applied\n", applied);
    }
    return 0;
}
