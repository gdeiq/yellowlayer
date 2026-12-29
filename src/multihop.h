#ifndef MULTIHOP_H
#define MULTIHOP_H

#include <signal.h>

int multihop_run(int argc, char *argv[], volatile sig_atomic_t *running);

#endif
