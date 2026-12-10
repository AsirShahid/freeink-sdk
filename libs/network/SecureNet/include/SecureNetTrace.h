#pragma once

// Diagnostics out of the network stack, for a firmware that keeps a log.
//
// SecureClient and SecureHttpClient used to say why a request failed only on
// Serial -- a TCP connect that never answered, a handshake that ran out of
// memory, a TLS read that died mid-body with MEMORY_E or a peer reset -- and
// Serial is only there with a cable plugged in. A reader on a shelf failed
// every one of those silently, and its log said "status 0" and nothing more.
//
// Two hooks, both unset by default (and in every host test), so an SDK user
// that sets neither pays one pointer test per event:
//
//   setNetTrace        one line of text per failure or fallback
//   setTlsHandshakeHook the timing and terms of each handshake that succeeded
//
// Called on the task that runs the request, never from an interrupt. A hook
// must not start a request of its own.

#include <cstdarg>
#include <cstdint>
#include <cstdio>

namespace freeink {

struct TlsHandshakeInfo {
  const char* host = "";
  // TCP connect alone. DNS ran before it and is not in here.
  uint32_t tcpMs = 0;
  // ClientHello to Finished, every round trip of it.
  uint32_t handshakeMs = 0;
  const char* version = "";
  const char* cipher = "";
  // The record cap the peer agreed to (RFC 6066), in bytes; 0 when it ignored
  // the request and sends full 16 KB records, or the build cannot tell.
  uint16_t maxFragment = 0;
};

using NetTraceFn = void (*)(const char* line);
using TlsHandshakeFn = void (*)(const TlsHandshakeInfo& info);

// Function-local statics in inline functions: one slot per program however
// many translation units include this header.
inline NetTraceFn& netTraceHook() {
  static NetTraceFn fn = nullptr;
  return fn;
}
inline TlsHandshakeFn& tlsHandshakeHook() {
  static TlsHandshakeFn fn = nullptr;
  return fn;
}
inline void setNetTrace(const NetTraceFn fn) { netTraceHook() = fn; }
inline void setTlsHandshakeHook(const TlsHandshakeFn fn) { tlsHandshakeHook() = fn; }

inline void netTracef(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
inline void netTracef(const char* fmt, ...) {
  const NetTraceFn fn = netTraceHook();
  if (fn == nullptr) return;
  char line[176];
  va_list args;
  va_start(args, fmt);
  vsnprintf(line, sizeof(line), fmt, args);
  va_end(args);
  fn(line);
}

inline void noteTlsHandshake(const TlsHandshakeInfo& info) {
  const TlsHandshakeFn fn = tlsHandshakeHook();
  if (fn != nullptr) fn(info);
}

}  // namespace freeink
