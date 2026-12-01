// Fuzz FPP's WLED-compatible HTTP/WebSocket responder (src/WLEDAPIResponder.cpp),
// the raw-TCP service Apache proxies /ws and /json/* to without the UI password.
// The input is the byte stream a client sends on one connection: it is written
// into one end of an AF_UNIX socketpair (then half-closed) and the public
// WLEDAPIResponder::ClientLoop(fd) serves the other end, exactly as its accept
// thread does for a TCP client: request-line/header parsing, the Content-Length
// body cap (upstream fix 2aa30ea41c), the WebSocket handshake and frame reader,
// and the JSON state POST handler. Replies are drained and discarded.
#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

#include "WLEDAPIResponder.h"

// libfpp.so expects the host executable (fppd.cpp) to define these.
std::atomic_int runMainFPPDLoop{ 1 };
std::atomic_int fppdStopSignalled{ 0 };

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    // fppd ignores SIGPIPE; the feeder below may write into a closed peer.
    signal(SIGPIPE, SIG_IGN);
    // As fppd does at startup: sets the responder running (its WebSocket loop
    // only reads frames while running) and starts its idle loopback accept
    // thread. If the bind fails the responder still serves ClientLoop, just
    // without the WebSocket frame loop.
    WLEDAPIResponder::INSTANCE.Initialize();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
    // Client side: send the whole input, half-close, then read every reply
    // until the server closes its end.
    std::thread client([&]() {
        size_t off = 0;
        while (off < size) {
            ssize_t w = send(sv[0], data + off, size - off, MSG_NOSIGNAL);
            if (w <= 0) break;
            off += (size_t)w;
        }
        shutdown(sv[0], SHUT_WR);
        char buf[4096];
        while (recv(sv[0], buf, sizeof(buf), 0) > 0) {
        }
    });
    WLEDAPIResponder::INSTANCE.ClientLoop(sv[1]);
    shutdown(sv[1], SHUT_RDWR);
    client.join();
    close(sv[0]);
    close(sv[1]);
    return 0;
}
