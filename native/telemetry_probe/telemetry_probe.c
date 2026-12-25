#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif defined(__linux__)
#include <dirent.h>
#include <time.h>
#include <unistd.h>
#endif

typedef struct {
    const char *os_env;
    bool has_logical_cores;
    long long logical_cores;
    bool has_free_cores;
    double free_cores;
    bool has_cpu_util;
    double cpu_util_pct;
    bool has_free_mem;
    unsigned long long free_memory_mb;
    bool has_total_mem;
    unsigned long long total_memory_mb;
    bool has_thermal;
    double thermal_celsius;
    bool has_battery_pct;
    int battery_pct;
    bool has_battery_charging;
    bool battery_charging;
} telemetry_snapshot_t;

static double clamp_double(double value, double lo, double hi) {
    if (value < lo) {
        return lo;
    }
    if (value > hi) {
        return hi;
    }
    return value;
}

static void print_nullable_double(const char *key, bool has_value, double value, bool trailing_comma) {
    if (has_value) {
        if (value > -0.0005 && value < 0.0005) {
            value = 0.0;
        }
        printf("  \"%s\": %.2f%s\n", key, value, trailing_comma ? "," : "");
    } else {
        printf("  \"%s\": null%s\n", key, trailing_comma ? "," : "");
    }
}

static void print_nullable_ull(const char *key, bool has_value, unsigned long long value, bool trailing_comma) {
    if (has_value) {
        printf("  \"%s\": %llu%s\n", key, value, trailing_comma ? "," : "");
    } else {
        printf("  \"%s\": null%s\n", key, trailing_comma ? "," : "");
    }
}

static void print_nullable_ll(const char *key, bool has_value, long long value, bool trailing_comma) {
    if (has_value) {
        printf("  \"%s\": %lld%s\n", key, value, trailing_comma ? "," : "");
    } else {
        printf("  \"%s\": null%s\n", key, trailing_comma ? "," : "");
    }
}

static void print_nullable_int(const char *key, bool has_value, int value, bool trailing_comma) {
    if (has_value) {
        printf("  \"%s\": %d%s\n", key, value, trailing_comma ? "," : "");
    } else {
        printf("  \"%s\": null%s\n", key, trailing_comma ? "," : "");
    }
}

static void print_nullable_bool(const char *key, bool has_value, bool value, bool trailing_comma) {
    if (has_value) {
        printf("  \"%s\": %s%s\n", key, value ? "true" : "false", trailing_comma ? "," : "");
    } else {
        printf("  \"%s\": null%s\n", key, trailing_comma ? "," : "");
    }
}

#ifdef _WIN32

static unsigned long long filetime_to_u64(const FILETIME *ft) {
    ULARGE_INTEGER uli;
    uli.LowPart = ft->dwLowDateTime;
    uli.HighPart = ft->dwHighDateTime;
    return (unsigned long long)uli.QuadPart;
}

static void collect_snapshot(telemetry_snapshot_t *snap) {
    snap->os_env = "windows";

    SYSTEM_INFO sys_info;
    GetSystemInfo(&sys_info);
    if (sys_info.dwNumberOfProcessors > 0) {
        snap->has_logical_cores = true;
        snap->logical_cores = (long long)sys_info.dwNumberOfProcessors;
    }

    MEMORYSTATUSEX mem_status;
    mem_status.dwLength = sizeof(mem_status);
    if (GlobalMemoryStatusEx(&mem_status)) {
        snap->has_total_mem = true;
        snap->total_memory_mb = (unsigned long long)(mem_status.ullTotalPhys / (1024ULL * 1024ULL));
        snap->has_free_mem = true;
        snap->free_memory_mb = (unsigned long long)(mem_status.ullAvailPhys / (1024ULL * 1024ULL));
    }

    FILETIME idle_a, kernel_a, user_a;
    FILETIME idle_b, kernel_b, user_b;
    if (GetSystemTimes(&idle_a, &kernel_a, &user_a)) {
        Sleep(50);
        if (GetSystemTimes(&idle_b, &kernel_b, &user_b)) {
            unsigned long long i1 = filetime_to_u64(&idle_a);
            unsigned long long k1 = filetime_to_u64(&kernel_a);
            unsigned long long u1 = filetime_to_u64(&user_a);
            unsigned long long i2 = filetime_to_u64(&idle_b);
            unsigned long long k2 = filetime_to_u64(&kernel_b);
            unsigned long long u2 = filetime_to_u64(&user_b);

            if (i2 >= i1 && k2 >= k1 && u2 >= u1) {
                unsigned long long idle_delta = i2 - i1;
                unsigned long long total_delta = (k2 - k1) + (u2 - u1);
                if (total_delta > 0ULL) {
                    double util = (1.0 - ((double)idle_delta / (double)total_delta)) * 100.0;
                    snap->has_cpu_util = true;
                    snap->cpu_util_pct = clamp_double(util, 0.0, 100.0);
                }
            }
        }
    }

    if (snap->has_logical_cores && snap->has_cpu_util) {
        double cores = (double)snap->logical_cores;
        snap->has_free_cores = true;
        snap->free_cores = clamp_double(cores * (1.0 - (snap->cpu_util_pct / 100.0)), 0.0, cores);
    }

    SYSTEM_POWER_STATUS power;
    if (GetSystemPowerStatus(&power)) {
        if (power.BatteryFlag != 255 && (power.BatteryFlag & 128) == 0) {
            if (power.BatteryLifePercent <= 100) {
                snap->has_battery_pct = true;
                snap->battery_pct = (int)power.BatteryLifePercent;
            }
            snap->has_battery_charging = true;
            snap->battery_charging = (power.BatteryFlag & 8) != 0;
        }
    }
}

#elif defined(__linux__)

static bool str_contains_ci(const char *haystack, const char *needle) {
    size_t needle_len = strlen(needle);
    if (needle_len == 0) {
        return true;
    }
    for (const char *p = haystack; *p != '\0'; ++p) {
        size_t i = 0;
        while (i < needle_len && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == needle_len) {
            return true;
        }
    }
    return false;
}

static bool str_equals_ci(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static void trim_trailing_ws(char *buf) {
    size_t len = strlen(buf);
    while (len > 0 && isspace((unsigned char)buf[len - 1])) {
        buf[--len] = '\0';
    }
}

static bool read_small_file(const char *path, char *out, size_t out_size) {
    if (out_size < 2) {
        return false;
    }
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        return false;
    }
    size_t n = fread(out, 1, out_size - 1, fp);
    fclose(fp);
    if (n == 0) {
        return false;
    }
    out[n] = '\0';
    return true;
}

static bool parse_strict_ll(const char *text, long long *out) {
    while (isspace((unsigned char)*text)) {
        ++text;
    }
    if (*text == '\0') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    long long val = strtoll(text, &end, 10);
    if (errno != 0 || end == text) {
        return false;
    }
    while (isspace((unsigned char)*end)) {
        ++end;
    }
    if (*end != '\0') {
        return false;
    }
    *out = val;
    return true;
}

static const char *detect_linux_os_env(void) {
    char version_buf[512];
    if (read_small_file("/proc/version", version_buf, sizeof(version_buf))) {
        if (str_contains_ci(version_buf, "microsoft") || str_contains_ci(version_buf, "wsl")) {
            return "wsl2";
        }
    }
    const char *wsl_distro = getenv("WSL_DISTRO_NAME");
    if (wsl_distro != NULL && wsl_distro[0] != '\0') {
        return "wsl2";
    }
    const char *wsl_interop = getenv("WSL_INTEROP");
    if (wsl_interop != NULL && wsl_interop[0] != '\0') {
        return "wsl2";
    }
    return "linux-native";
}

typedef struct {
    unsigned long long idle_total;
    unsigned long long total;
} proc_stat_sample_t;

static bool read_proc_stat_sample(proc_stat_sample_t *out) {
    FILE *fp = fopen("/proc/stat", "r");
    if (fp == NULL) {
        return false;
    }

    char line[512];
    bool ok = false;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "cpu ", 4) != 0 && strncmp(line, "cpu\t", 4) != 0) {
            continue;
        }
        unsigned long long fields[8] = {0};
        int count = sscanf(
            line + 3,
            "%llu %llu %llu %llu %llu %llu %llu %llu",
            &fields[0], &fields[1], &fields[2], &fields[3],
            &fields[4], &fields[5], &fields[6], &fields[7]
        );
        if (count >= 4) {
            unsigned long long idle_total = fields[3] + fields[4];
            unsigned long long total = fields[0] + fields[1] + fields[2] + idle_total +
                                       fields[5] + fields[6] + fields[7];
            out->idle_total = idle_total;
            out->total = total;
            ok = true;
        }
        break;
    }

    fclose(fp);
    return ok;
}

static bool parse_meminfo_kb_line(const char *line, const char *prefix, unsigned long long *out_kb) {
    size_t prefix_len = strlen(prefix);
    if (strncmp(line, prefix, prefix_len) != 0) {
        return false;
    }
    const char *p = line + prefix_len;
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(p, &end, 10);
    if (errno != 0 || end == p) {
        return false;
    }
    while (*end == ' ' || *end == '\t') {
        ++end;
    }
    if (tolower((unsigned char)end[0]) != 'k' || tolower((unsigned char)end[1]) != 'b') {
        return false;
    }
    *out_kb = val;
    return true;
}

static void read_meminfo(telemetry_snapshot_t *snap) {
    FILE *fp = fopen("/proc/meminfo", "r");
    if (fp == NULL) {
        return;
    }

    bool has_total = false;
    bool has_avail = false;
    bool has_free = false;
    unsigned long long total_kb = 0;
    unsigned long long avail_kb = 0;
    unsigned long long free_kb = 0;

    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        unsigned long long val = 0;
        if (parse_meminfo_kb_line(line, "MemTotal:", &val)) {
            has_total = true;
            total_kb = val;
        } else if (parse_meminfo_kb_line(line, "MemAvailable:", &val)) {
            has_avail = true;
            avail_kb = val;
        } else if (parse_meminfo_kb_line(line, "MemFree:", &val)) {
            has_free = true;
            free_kb = val;
        }
    }
    fclose(fp);

    if (has_total) {
        snap->has_total_mem = true;
        snap->total_memory_mb = total_kb / 1024ULL;
    }
    if (has_avail) {
        snap->has_free_mem = true;
        snap->free_memory_mb = avail_kb / 1024ULL;
    } else if (has_free) {
        snap->has_free_mem = true;
        snap->free_memory_mb = free_kb / 1024ULL;
    }
}

static void read_thermal_zones(telemetry_snapshot_t *snap) {
    DIR *dir = opendir("/sys/class/thermal");
    if (dir == NULL) {
        return;
    }

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strncmp(ent->d_name, "thermal_zone", 12) != 0) {
            continue;
        }
        char path[512];
        int written = snprintf(path, sizeof(path), "/sys/class/thermal/%s/temp", ent->d_name);
        if (written <= 0 || (size_t)written >= sizeof(path)) {
            continue;
        }
        char raw[64];
        if (!read_small_file(path, raw, sizeof(raw))) {
            continue;
        }
        long long millideg = 0;
        if (!parse_strict_ll(raw, &millideg)) {
            continue;
        }
        double celsius = (double)millideg / 1000.0;
        if (celsius < -40.0 || celsius > 150.0) {
            continue;
        }
        if (!snap->has_thermal || celsius > snap->thermal_celsius) {
            snap->has_thermal = true;
            snap->thermal_celsius = celsius;
        }
    }

    closedir(dir);
}

static void read_batteries(telemetry_snapshot_t *snap) {
    DIR *dir = opendir("/sys/class/power_supply");
    if (dir == NULL) {
        return;
    }

    long long sum = 0;
    int count = 0;
    bool has_charging = false;
    bool charging = false;

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }

        char path[512];
        char buf[128];

        int written = snprintf(path, sizeof(path), "/sys/class/power_supply/%s/type", ent->d_name);
        if (written <= 0 || (size_t)written >= sizeof(path)) {
            continue;
        }
        if (!read_small_file(path, buf, sizeof(buf))) {
            continue;
        }
        trim_trailing_ws(buf);
        if (!str_equals_ci(buf, "Battery")) {
            continue;
        }

        written = snprintf(path, sizeof(path), "/sys/class/power_supply/%s/scope", ent->d_name);
        if (written > 0 && (size_t)written < sizeof(path) && read_small_file(path, buf, sizeof(buf))) {
            trim_trailing_ws(buf);
            if (str_equals_ci(buf, "Device")) {
                continue;
            }
        }

        written = snprintf(path, sizeof(path), "/sys/class/power_supply/%s/capacity", ent->d_name);
        if (written <= 0 || (size_t)written >= sizeof(path)) {
            continue;
        }
        if (!read_small_file(path, buf, sizeof(buf))) {
            continue;
        }
        long long cap = 0;
        if (!parse_strict_ll(buf, &cap)) {
            continue;
        }
        if (cap < 0) {
            cap = 0;
        } else if (cap > 100) {
            cap = 100;
        }
        sum += cap;
        ++count;

        written = snprintf(path, sizeof(path), "/sys/class/power_supply/%s/status", ent->d_name);
        if (written > 0 && (size_t)written < sizeof(path) && read_small_file(path, buf, sizeof(buf))) {
            trim_trailing_ws(buf);
            if (str_equals_ci(buf, "Charging")) {
                has_charging = true;
                charging = true;
            } else if (!has_charging &&
                       (str_equals_ci(buf, "Discharging") ||
                        str_equals_ci(buf, "Full") ||
                        str_equals_ci(buf, "Not charging"))) {
                has_charging = true;
                charging = false;
            }
        }
    }

    closedir(dir);

    if (count > 0) {
        snap->has_battery_pct = true;
        snap->battery_pct = (int)((sum + (count / 2)) / count);
        if (has_charging) {
            snap->has_battery_charging = true;
            snap->battery_charging = charging;
        }
    }
}

static void collect_snapshot(telemetry_snapshot_t *snap) {
    snap->os_env = detect_linux_os_env();

    long nprocs = sysconf(_SC_NPROCESSORS_ONLN);
    if (nprocs > 0) {
        snap->has_logical_cores = true;
        snap->logical_cores = (long long)nprocs;
    }

    proc_stat_sample_t sample_a;
    proc_stat_sample_t sample_b;
    if (read_proc_stat_sample(&sample_a)) {
        struct timespec req = {0, 50L * 1000L * 1000L};
        nanosleep(&req, NULL);
        if (read_proc_stat_sample(&sample_b) &&
            sample_b.total > sample_a.total &&
            sample_b.idle_total >= sample_a.idle_total) {
            unsigned long long total_delta = sample_b.total - sample_a.total;
            unsigned long long idle_delta = sample_b.idle_total - sample_a.idle_total;
            double util = (1.0 - ((double)idle_delta / (double)total_delta)) * 100.0;
            snap->has_cpu_util = true;
            snap->cpu_util_pct = clamp_double(util, 0.0, 100.0);
        }
    }

    if (snap->has_logical_cores && snap->has_cpu_util) {
        double cores = (double)snap->logical_cores;
        snap->has_free_cores = true;
        snap->free_cores = clamp_double(cores * (1.0 - (snap->cpu_util_pct / 100.0)), 0.0, cores);
    }

    read_meminfo(snap);
    read_thermal_zones(snap);
    read_batteries(snap);
}

#else

static void collect_snapshot(telemetry_snapshot_t *snap) {
#if defined(__APPLE__)
    snap->os_env = "macos";
#else
    snap->os_env = "unknown";
#endif
}

#endif

int main(void) {
    telemetry_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.os_env = "unknown";

    collect_snapshot(&snap);

    bool measured = snap.has_cpu_util ||
                    snap.has_free_mem ||
                    snap.has_total_mem ||
                    snap.has_thermal ||
                    snap.has_battery_pct;

    const char *provenance = measured ? "measured" : "untested";

    puts("{");
    puts("  \"schema\": \"rigmesh.telemetry.probe.v1\",");
    printf("  \"os_env\": \"%s\",\n", snap.os_env);
    printf("  \"provenance\": \"%s\",\n", provenance);
    print_nullable_ll("logical_cores", snap.has_logical_cores, snap.logical_cores, true);
    print_nullable_double("free_cores", snap.has_free_cores, snap.free_cores, true);
    print_nullable_double("cpu_utilization_pct", snap.has_cpu_util, snap.cpu_util_pct, true);
    print_nullable_ull("free_memory_mb", snap.has_free_mem, snap.free_memory_mb, true);
    print_nullable_ull("total_memory_mb", snap.has_total_mem, snap.total_memory_mb, true);
    print_nullable_double("thermal_celsius", snap.has_thermal, snap.thermal_celsius, true);
    print_nullable_int("battery_pct", snap.has_battery_pct, snap.battery_pct, true);
    print_nullable_bool("battery_charging", snap.has_battery_charging, snap.battery_charging, true);
    puts("  \"gpu_utilization_pct\": null,");
    puts("  \"gpu_vram_free_mb\": null,");
    puts("  \"gpu_vram_total_mb\": null");
    puts("}");

    return 0;
}
