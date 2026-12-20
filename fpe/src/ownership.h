// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FPE_OWNERSHIP_H
#define FPE_OWNERSHIP_H

/* Hold this descriptor for the lifetime of any FPE marking writer. */
int writer_lock(void);

#endif
