"""Preprocess a prompt while retaining Unicode code-point offsets."""
from dataclasses import dataclass
import unicodedata

# Joiners, bidi formatting marks, soft hyphens and byte order marks.
INVISIBLE = frozenset("\u00ad\u034f\u061c\u180e\u200b\u200c\u200d\u200e\u200f"
                      "\u202a\u202b\u202c\u202d\u202e\u2060\u2066\u2067\u2068\u2069\ufeff")


@dataclass(frozen=True, slots=True)
class NormalizedPrompt:
    text: str
    offsets: list[tuple[int, int]]
    hidden: list[int]

    def original_span(self, start: int, end: int) -> tuple[int, int]:
        return self.offsets[start][0], self.offsets[end - 1][1]


def normalize(prompt: str) -> NormalizedPrompt:
    characters: list[str] = []
    offsets: list[tuple[int, int]] = []
    hidden: list[int] = []
    index = 0
    while index < len(prompt):
        start = index
        index += 1
        if prompt[start] in INVISIBLE:
            hidden.append(start)
            continue
        while index < len(prompt) and unicodedata.combining(prompt[index]) and prompt[index] not in INVISIBLE:
            index += 1
        for character in unicodedata.normalize("NFKC", prompt[start:index]).casefold():
            if character.isspace():
                character = " "
                if characters and characters[-1] == " ":
                    offsets[-1] = (offsets[-1][0], index)
                    continue
            characters.append(character)
            offsets.append((start, index))
    return NormalizedPrompt("".join(characters), offsets, hidden)
