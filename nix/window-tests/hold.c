// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Stands in for the window where no desktop runs: started as the launcher
// starts the window, it stays until it is killed.
#include <unistd.h>

int main(void) {
  for (;;)
    pause();
}
