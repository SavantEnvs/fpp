// Fuzz FPP's expression engine (src/util/ExpressionProcessor.cpp + the bundled
// tinyexpr parser/evaluator in src/util/tinyexpr.c) through its public API:
// ExpressionProcessor::compile() + evaluate(). Expressions reach this from
// "Set Variable"/"If" commands, playlist conditions and MultiSync/HTTP/MQTT
// commands. Input layout: the first line is the value of variable "x", the
// rest is the expression text (e.g. "=x*2+1", "abc%%x%%==1+2==").
#include <cstdint>
#include <cstring>
#include <string>

#include "util/ExpressionProcessor.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string in(reinterpret_cast<const char*>(data), size);
    std::string xval, expr;
    size_t nl = in.find('\n');
    if (nl == std::string::npos) {
        expr = in;
    } else {
        xval = in.substr(0, nl);
        expr = in.substr(nl + 1);
    }
    // Fresh variables and processor per input: no state is kept across runs.
    ExpressionProcessor::ExpressionVariable x("x");
    ExpressionProcessor::ExpressionVariable y("my var");  // not a tinyexpr identifier: exercises aliasing
    ExpressionProcessor::ExpressionVariable n("2");
    x.setValue(xval);
    y.setValue("42");
    n.setValue("7");
    ExpressionProcessor p;
    p.bindVariable(&x);
    p.bindVariable(&y);
    p.bindVariable(&n);
    p.compile(expr);
    (void)p.evaluate("string");
    (void)p.evaluate("number");
    return 0;
}
