import re
from collections.abc import Iterator

from agentcage.models import Text

ZERO_WIDTH = frozenset("\u00ad\u034f\u180e\u200b\u200c\u200d\u2060\ufeff")
BIDI = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
TAG_RUN = re.compile(r"[\U000E0000-\U000E007F]+")


def normalize(value: str) -> str:
    def decode(match: re.Match[str]) -> str:
        return "".join(chr(ord(char) - 0xE0000) for char in match[0] if 0xE0020 <= ord(char) <= 0xE007E)

    return "".join(char for char in TAG_RUN.sub(decode, value) if char not in ZERO_WIDTH and char not in BIDI)


def inspect(text: Text) -> Iterator[tuple[str, str]]:
    for rule, codepoints in (("AC001", ZERO_WIDTH), ("AC002", BIDI)):
        present = codepoints.intersection(text.value)
        if present:
            yield rule, ", ".join(f"U+{ord(char):04X}" for char in sorted(present))
    tags = [normalize(match[0]) for match in TAG_RUN.finditer(text.value)]
    if tags:
        yield "AC003", " ".join(filter(None, tags)) or "Unicode tag controls"
