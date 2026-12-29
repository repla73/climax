"""Build a fresh native-separated target candidate from a measured target lock.

All source/archive/closure checks use the shared closed assembler. This command
requires the independent native target lock and emits an unqualified candidate;
it never admits a development lock, installs a package or claims qualification.
"""
from release_builder import main

if __name__ == '__main__':
    main(native=True)
