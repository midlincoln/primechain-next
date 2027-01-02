#pragma once
// Curve work above the built-in finder's 62 bits (docs/curve-work.md): PARI counts the points. The
// miner runs PARI's own program, gp (Debian and Ubuntu: apt install pari-gp), one process for each
// core, and hands each one curve at a time. Validators never need it.
#include "primechain_next/mining.hpp"

namespace primechain::next::clients {

// Ends with the error "stopped" within milliseconds of *stop becoming true; the processes are killed.
// `program` is looked up in PATH.
mining::CurveFinder pariCurveFinder(unsigned cores, const std::atomic<bool>* stop = nullptr, const std::string& program = "gp");

// Whether PARI has its table of modular polynomials (package pari-seadata). Without it PARI gives no
// warning, and counts points about four times slower at 192 bits (measured 2027-01-02). True if gp
// does not start: that is the finder's error to tell.
bool pariHasTables(const std::string& program = "gp");

}  // namespace primechain::next::clients
