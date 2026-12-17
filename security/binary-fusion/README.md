# Binary Fusion Lab — Mach-O Inspector

A Python tool for inspecting Mach-O headers and running two explicitly selected sample programs as separate processes on macOS.

Build the examples with Clang and inspect or run them:

```sh
mkdir -p build
clang examples/jules.c -o build/jules
clang examples/vincent.c -o build/vincent
python3 fuser.py --inspect build/jules build/vincent
python3 fuser.py build/jules build/vincent
```

The launcher starts the second program after the first exits successfully. Use `--split` to send the second program's standard output to standard error.
