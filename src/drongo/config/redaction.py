"""Pure validation for the bounded custom egress regex grammar."""

import re
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RedactionRule:
    name: str
    replacement: str
    pattern: re.Pattern[str] | None = None
    fields: frozenset[str] = frozenset()


# Single ASCII atoms only. A variable-width repeat must be followed by a
# disjoint atom (or the end), so its width cannot change a successful split.
_ATOM = re.compile(r"(?:\[(?!\^)(?:\\[dws\-\]\\]|[^\[\]\\])+\]|\\[dws.^$*+?{}()\[\]|\\-]|[^\\.^$*+?{}()\[\]|])")
_REPEAT = re.compile(r'\{([0-9]{1,3})(?:,([0-9]{1,3}))?\}')
_ASCII = tuple(chr(value) for value in range(128))


def compile_mask_pattern(pattern: str) -> re.Pattern[str]:
    if not 0 < len(pattern) <= 256 or not pattern.isascii() or not pattern.isprintable():
        raise ValueError('pattern must contain 1–256 printable ASCII characters')
    body = pattern[2:] if pattern.startswith(r'\b') else pattern.removeprefix('^')
    if body.endswith(r'\b') and not body.endswith(r'\\b'):
        body = body[:-2]
    elif body.endswith('$') and not body.endswith(r'\$'):
        body = body[:-1]
    try:
        result = re.compile(pattern, re.ASCII)
        position = width = 0
        previous_variable: frozenset[str] = frozenset()
        while position < len(body):
            atom = _ATOM.match(body, position)
            if atom is None:
                raise ValueError('pattern uses an unsupported regex construct')
            atom_regex = re.compile(atom[0], re.ASCII)
            alphabet = frozenset(char for char in _ASCII if atom_regex.fullmatch(char))
            if not alphabet or previous_variable & alphabet:
                raise ValueError('repeated atoms must have unambiguous boundaries')
            position = atom.end()
            repeat = _REPEAT.match(body, position)
            low = high = 1
            if repeat is not None:
                low = int(repeat[1])
                high = int(repeat[2] or repeat[1])
                if not 1 <= low <= high <= 256:
                    raise ValueError('quantifier requires 1 <= min <= max <= 256')
                position = repeat.end()
            width += high
            if width > 512:
                raise ValueError('pattern cannot match more than 512 characters')
            previous_variable = alphabet if high != low else frozenset()
        if width == 0:
            raise ValueError('pattern must consume text')
        return result
    except re.error:
        raise ValueError('invalid regular expression') from None
