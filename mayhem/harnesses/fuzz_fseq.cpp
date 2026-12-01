// Fuzz the FSEQ/ESEQ sequence-file reader (src/fseq/FSEQFile.cpp) through its
// public entry point FSEQFile::openFSEQFile(path) -- the same path fppd takes
// for an uploaded or MultiSync-copied .fseq and fsequtils takes on the CLI.
// The input bytes are the file; it is written to one per-process scratch file
// in $TMPDIR (overwritten every input), opened, and the first frames are read
// back through prepareRead()/getFrame()/readFrame().
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>
#include <vector>

#include "fseq/FSEQFile.h"

static std::string g_path;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    const char* tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = "/tmp";
    g_path = std::string(tmp) + "/fpp_fuzz_fseq_" + std::to_string(getpid()) + ".fseq";
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (g_path.empty()) LLVMFuzzerInitialize(nullptr, nullptr);
    FILE* f = fopen(g_path.c_str(), "wb");
    if (!f) return 0;
    if (size) fwrite(data, 1, size, f);
    fclose(f);

    FSEQFile* seq = FSEQFile::openFSEQFile(g_path);
    if (seq) {
        uint32_t ch = seq->getChannelCount();
        uint32_t frames = seq->getNumFrames();
        (void)seq->getVariableHeaders().size();
        (void)seq->getMaxChannel();
        // Bound what the harness itself allocates; the reader is asked for
        // the channel range a player with this many channels would request.
        uint32_t want = ch < (1u << 20) ? ch : (1u << 20);
        std::vector<std::pair<uint32_t, uint32_t>> ranges;
        ranges.push_back({0, want});
        seq->prepareRead(ranges, 0);
        std::vector<uint8_t> buf(want + 16);
        uint32_t n = frames < 8 ? frames : 8;
        for (uint32_t i = 0; i < n; i++) {
            FSEQFile::FrameData* fd = seq->getFrame(i);
            if (fd) {
                fd->readFrame(buf.data(), want);
                delete fd;
            }
        }
        delete seq;
    }
    unlink(g_path.c_str());
    return 0;
}
