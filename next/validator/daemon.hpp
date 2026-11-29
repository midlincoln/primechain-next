#pragma once
// A3.2 N2: the validator node process (`primechain-next-validator run`): one thread, one event loop
// that feeds consensus::Node with a real clock, validator links over TCP, the operator socket.
#include "config.hpp"

namespace primechain::next::validator {

// Runs until `stop` arrives on the operator socket, or SIGTERM / SIGINT. Returns the exit code;
// startup failures (a port taken, a corrupt file, another process on the data directory) are
// reported on stderr and return non-zero.
int runValidator(const Config& config);

// The operator socket (rule 7): <data_dir>/control.sock, mode 0600. Sends one command line and
// prints the reply; returns the exit code.
int controlCommand(const Config& config, const std::string& command);

const char* buildCommit();

}  // namespace primechain::next::validator
