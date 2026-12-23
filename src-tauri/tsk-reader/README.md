# Filesystem recovery on Windows

The 64-bit Windows build compiles The Sleuth Kit 4.15.0 into the disk reader.
The application passes a read-only partition to the library. The library
has no access to a source filename through this interface.

The explorer uses a separate worker with one open directory. It looks up
children by their index in that directory and never follows host paths,
links or deleted directories. The native handle lives only as long as its
read-only volume. File previews and hashes use the same deleted-stream
checks as recovery.

The source archive contains unmodified C and C++ sources, headers and the
upstream `licenses` directory, including copyright notices and the IBM and
Common Public Licenses. See [The Sleuth Kit source release](https://github.com/sleuthkit/sleuthkit/releases/tag/sleuthkit-4.15.0).

To recreate the archive, download `sleuthkit-4.15.0.tar.gz` from that release
and run `python vendor.py path/to/sleuthkit-4.15.0.tar.gz`. The script checks
the upstream SHA-256 before it selects the files. Building the application
uses the included sources without contacting GitHub.
