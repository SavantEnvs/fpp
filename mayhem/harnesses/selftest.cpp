// Known-answer functional checks for the code the fuzz targets cover (upstream's
// runtime tests live in a separate repo, FalconChristmas/fpp-tests). Each check
// prints "PASS <name>" or "FAIL <name>"; mayhem/test.sh counts them.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

#include "fseq/FSEQFile.h"
#include "util/ExpressionProcessor.h"

static int g_fail = 0;
static void check(const char* name, bool ok) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) g_fail++;
}

static std::string expr(const std::string& e, const std::string& xv = "") {
    ExpressionProcessor::ExpressionVariable x("x");
    x.setValue(xv);
    ExpressionProcessor p;
    p.bindVariable(&x);
    if (!p.compile(e)) return "<compile-error>";
    return p.evaluate("string");
}

static bool roundtrip(const std::string& dir, int version, FSEQFile::CompressionType ct, const char* tag) {
    std::string fn = dir + "/selftest_" + tag + ".fseq";
    const uint32_t CH = 512, FR = 10;
    {
        FSEQFile* w = FSEQFile::createFSEQFile(fn, version, ct, 1);
        if (!w) return false;
        w->setChannelCount(CH);
        w->setNumFrames(FR);
        w->setStepTime(25);
        w->writeHeader();
        std::vector<uint8_t> frame(CH);
        for (uint32_t f = 0; f < FR; f++) {
            for (uint32_t c = 0; c < CH; c++) frame[c] = (uint8_t)(f * 31 + c * 7);
            w->addFrame(f, frame.data());
        }
        w->finalize();
        delete w;
    }
    FSEQFile* r = FSEQFile::openFSEQFile(fn);
    if (!r) return false;
    bool ok = r->getChannelCount() == CH && r->getNumFrames() == FR && r->getStepTime() == 25 &&
              r->getVersionMajor() == version;
    std::vector<std::pair<uint32_t, uint32_t>> ranges{{0, CH}};
    r->prepareRead(ranges, 0);
    std::vector<uint8_t> buf(CH);
    for (uint32_t f = 0; ok && f < FR; f++) {
        FSEQFile::FrameData* fd = r->getFrame(f);
        if (!fd) { ok = false; break; }
        memset(buf.data(), 0, CH);
        fd->readFrame(buf.data(), CH);
        for (uint32_t c = 0; c < CH; c++) {
            if (buf[c] != (uint8_t)(f * 31 + c * 7)) { ok = false; break; }
        }
        delete fd;
    }
    delete r;
    unlink(fn.c_str());
    return ok;
}

int main() {
    const char* tmp = getenv("TMPDIR");
    std::string dir = (tmp && *tmp) ? tmp : "/tmp";

    check("expr_arith", expr("=1+2*3") == "7");
    check("expr_float", expr("=10/4") == "2.5");
    check("expr_var", expr("=x*2", "21") == "42");
    check("expr_template", expr("a%%x%%b==x+1==c", "5") == "a5b6c");
    check("expr_text", expr("hello") == "hello");
    check("expr_unknown_var", expr("=%%nope%%") != "7");
    check("expr_func", expr("=sqrt(16)+abs(-3)") == "7");

    check("fseq_v1_roundtrip", roundtrip(dir, 1, FSEQFile::CompressionType::none, "v1"));
    check("fseq_v2_none_roundtrip", roundtrip(dir, 2, FSEQFile::CompressionType::none, "v2n"));
    check("fseq_v2_zstd_roundtrip", roundtrip(dir, 2, FSEQFile::CompressionType::zstd, "v2zs"));
    check("fseq_v2_zlib_roundtrip", roundtrip(dir, 2, FSEQFile::CompressionType::zlib, "v2zl"));

    {
        std::string fn = dir + "/selftest_bad.fseq";
        FILE* f = fopen(fn.c_str(), "wb");
        fputs("NOTAFSEQFILEATALL", f);
        fclose(f);
        FSEQFile* r = FSEQFile::openFSEQFile(fn);
        check("fseq_reject_garbage", r == nullptr);
        delete r;
        unlink(fn.c_str());
    }
    return g_fail ? 1 : 0;
}
