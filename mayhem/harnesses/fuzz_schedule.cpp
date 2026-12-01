// Fuzz FPP's schedule.json entry loader (src/ScheduleEntry.cpp): the input is
// parsed as JSON (jsoncpp, as fppd's Scheduler reads schedule.json, which the
// web UI and the /api/schedule endpoint write), and each entry object goes
// through ScheduleEntry::LoadFromJson: start/end date strings, holiday names
// and offsets, sunrise/sunset time strings, day masks and repeat intervals.
// The loaded entry is then serialised back (GetJson), as /api/schedule does.
#include <atomic>
#include <cstdint>
#include <string>
#include <memory>

#include <json/json.h>

#include "ScheduleEntry.h"

std::atomic_int runMainFPPDLoop{ 1 };
std::atomic_int fppdStopSignalled{ 0 };

static void loadOne(Json::Value& v) {
    if (!v.isObject()) return;
    ScheduleEntry e;
    try {
        e.LoadFromJson(v);
        Json::Value out = e.GetJson();
        (void)out;
    } catch (const Json::Exception&) {
        // jsoncpp's type errors (asInt on a string, ...) are a rejected file, not a bug.
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 65536) return 0;
    Json::CharReaderBuilder b;
    b["stackLimit"] = 256;
    std::unique_ptr<Json::CharReader> r(b.newCharReader());
    Json::Value root;
    std::string err;
    const char* p = reinterpret_cast<const char*>(data);
    try {
        if (!r->parse(p, p + size, &root, &err)) return 0;
    } catch (const Json::Exception&) {
        return 0;  // nesting past stackLimit: rejected file
    }
    if (root.isArray()) {
        for (Json::ArrayIndex i = 0; i < root.size() && i < 32; i++) loadOne(root[i]);
    } else {
        loadOne(root);
    }
    return 0;
}
