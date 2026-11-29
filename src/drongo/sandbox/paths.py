"""Runtime paths shared by the OS sandbox backends."""

from pathlib import Path


def runtime_paths(executable: Path, real_executable: Path) -> set[Path]:
    paths = {real_executable}
    for binary in (executable, real_executable):
        prefix = binary.parent.parent
        if binary.parent.name != "bin" or prefix in {Path("/"), Path("/usr")}:
            continue
        library = prefix / "lib"
        if (
            (prefix / "pyvenv.cfg").is_file()
            or (library / "node_modules").is_dir()
            or (library.is_dir() and any(library.glob("python[0-9]*")))
        ):
            paths.add(prefix.resolve(strict=True))
    return paths
