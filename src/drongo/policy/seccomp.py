"""Native Linux syscall policy declarations and pure validation."""

from __future__ import annotations

from dataclasses import dataclass

# Linux UAPI values for native x86-64 and AArch64, respectively.
SYSCALL_NUMBERS = {
    "ptrace": (101, 117),
    "process_vm_readv": (310, 270),
    "process_vm_writev": (311, 271),
    "unshare": (272, 97),
    "setns": (308, 268),
    "bpf": (321, 280),
    "userfaultfd": (323, 282),
    "perf_event_open": (298, 241),
    "kexec_load": (246, 104),
    "kexec_file_load": (320, 294),
    "init_module": (175, 105),
    "finit_module": (313, 273),
    "delete_module": (176, 106),
    "open_by_handle_at": (304, 265),
    "mount": (165, 40),
    "umount2": (166, 39),
    "pivot_root": (155, 41),
    "fsopen": (430, 430),
    "fsconfig": (431, 431),
    "fsmount": (432, 432),
    "fspick": (433, 433),
    "open_tree": (428, 428),
    "move_mount": (429, 429),
    "mount_setattr": (442, 442),
    "pidfd_getfd": (438, 438),
    "keyctl": (250, 219),
    "add_key": (248, 217),
    "request_key": (249, 218),
    "mknod": (133, None),
    "mknodat": (259, 33),
    "chroot": (161, 51),
    "reboot": (169, 142),
    "swapon": (167, 224),
    "swapoff": (168, 225),
    "acct": (163, 89),
    "personality": (135, 92),
}
_DEFAULT = frozenset({
    "ptrace", "process_vm_readv", "process_vm_writev", "unshare", "setns", "bpf",
    "userfaultfd", "perf_event_open", "kexec_load", "kexec_file_load", "init_module",
    "finit_module", "delete_module", "open_by_handle_at",
})
_STRICT = _DEFAULT | {
    "mount", "umount2", "pivot_root", "fsopen", "fsconfig", "fsmount", "fspick",
    "open_tree", "move_mount", "mount_setattr", "pidfd_getfd", "keyctl", "add_key", "request_key",
}
_PROFILES = {"default": _DEFAULT, "strict": _STRICT}
_ARCH_INDEX = {"x86_64": 0, "aarch64": 1}


@dataclass(frozen=True, slots=True)
class SeccompPolicy:
    profile: str
    deny_syscalls: tuple[str, ...] = ()

    def numbers(self, machine: str) -> tuple[int, ...]:
        if machine not in _ARCH_INDEX:
            raise ValueError("Seccomp requires a supported native x86-64 or AArch64 ABI.")
        if self.profile not in _PROFILES:
            raise ValueError("Seccomp profile must be 'default' or 'strict'.")
        names = _PROFILES[self.profile] | set(self.deny_syscalls)
        index = _ARCH_INDEX[machine]
        numbers = []
        for name in sorted(names):
            values = SYSCALL_NUMBERS.get(name)
            if values is None or values[index] is None:
                raise ValueError("Seccomp deny_syscalls contains a name unsupported by the native ABI.")
            numbers.append(values[index])
        return tuple(sorted(set(numbers)))

    def tighten(self, overlay: SeccompPolicy) -> SeccompPolicy:
        if self.profile == "strict" and overlay.profile == "default":
            raise ValueError("Workspace seccomp may only tighten the service profile.")
        return SeccompPolicy(overlay.profile, tuple(sorted(set(self.deny_syscalls + overlay.deny_syscalls))))
