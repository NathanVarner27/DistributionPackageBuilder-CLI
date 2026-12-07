# Distribution Package Builder v0.4.0

Distribution Center can now build a portable Windows x64 EXE from a reviewed Python console app. Choose **4. Build or prepare local distribution files**, then **9. Build a portable Windows EXE from Python source**.

- The builder uses trusted CPython 3.14.10 x64 and asks before downloading its build tools. It copies Python source and local modules, not extra assets or project dependencies.
- It saves an unsigned EXE, checksum, quick-start guide, and build report locally. The generated EXE requires the separately installed Microsoft Visual C++ v14 x64 runtime.
- The optional help test runs with a temporary profile and restricted PATH. This does not replace testing on a clean Windows machine.
