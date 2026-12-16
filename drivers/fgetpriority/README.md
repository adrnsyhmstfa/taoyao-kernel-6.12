### fgetpriority

Built-in Android app UID isolation for `getpriority`, `setpriority`, `ioprio_get`, and `ioprio_set`.

When enabled (`CONFIG_FGETPRIORITY=y`), `fgetpriority_find_user(uid)` filters cross-app and cross-profile `PRIO_USER` / `IOPRIO_WHO_USER` lookups from seccomp-confined Android app processes directly at the VFS/syscall callsites before `find_user(uid)`, without runtime text patching or kprobes.
