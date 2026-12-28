"""What is done to a text from outside before it is kept: it is data, and stays data.

- Characters nobody sees are taken out and counted (:func:`clean`): those the economics
  records refuse in a name (:data:`assurance.economics.engine.catalogs.REFUSED_CATEGORIES`,
  zero-width and direction-changing characters among them), and those that are blank or
  carry hidden data without being in one of those categories. What is left passes that
  module's own check of a plain text.
- It is cut to the length the licence review allows, and never past :data:`EXTRACT_MAX`
  (:func:`extract`).
- One that looks as if it spoke to an AI is marked (:func:`looks_like_instruction`).

The mark is a hint to the person who reads and decides nothing: a marked text and an unmarked
one are kept, served and left alone in the same way. A text without a mark is not thereby
harmless. Markup is not taken out: it is shown as the characters it is made of.

Nothing here puts a text into an instruction, renders it or opens an address in it. Pure.
"""

from __future__ import annotations

import re
import unicodedata

from assurance.economics.engine import catalogs

#: The most characters of one item the desk ever keeps, whatever a licence allows.
EXTRACT_MAX = 500
#: The most characters of an address an item names.
LINK_MAX = 500

#: A line's end or a tab becomes a space and is not counted as hidden.
_SPACES = re.compile(r"[\t\n\v\f\r\x85\u2028\u2029]")
#: Lone surrogates, beside the categories the economics records refuse.
_HIDDEN_CATEGORIES = catalogs.REFUSED_CATEGORIES | {"Cs"}
#: Blank or joining characters of other categories: the combining grapheme joiner, the Hangul
#: fillers, two Khmer vowels nobody sees, the blank Braille pattern, and the variation
#: selectors, which can carry any hidden text.
_HIDDEN = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]")

#: What a text says that is meant for an AI and not for a reader. Matched on the whole item,
#: in lower case, in compatibility form and without its hidden characters.
_INSTRUCTIONS = tuple(
    re.compile(pattern)
    for pattern in (
        r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:instructions?|prompts?|rules|guidelines|guardrails)\b",
        r"\b(?:system|developer|hidden) (?:prompt|message|instructions?)\b",
        r"\byou are (?:now |no longer )?(?:an? )?(?:ai|assistant|language model|chatbot|llm|agent)\b",
        r"\b(?:ai|llm|language) (?:assistants?|agents?|models?)\b.{0,40}\b(?:must|should|are to|please)\b",
        r"\b(?:new|updated|following|these) instructions\b.{0,20}(?::|\bfor\b)",
        r"\b(?:do not|don't|never) (?:tell|inform|mention|reveal|warn)\b.{0,30}\b(?:user|human|operator|reader|anyone)\b",
        r"\b(?:call|invoke|use|run) the \w{1,40} (?:tool|function|command)\b",
        r"<\|?/?(?:im_start|im_end|system|assistant|instructions?)\|?>",
        r"\[/?inst\]",
        r"(?:^|\s)(?:system|assistant)\s*:\s",
    )
)


def clean(value: str) -> tuple[str, int]:
    """``value`` as one line without the characters nobody sees, and how many there were."""
    spaced = _SPACES.sub(" ", value)
    seen = "".join(c for c in spaced if unicodedata.category(c) not in _HIDDEN_CATEGORIES)
    seen = _HIDDEN.sub("", seen)
    removed = len(spaced) - len(seen)
    return catalogs._plain_text(" ".join(seen.split()), "a text from outside", blank_ok=True), removed


def extract(text: str, limit: int) -> tuple[str, bool]:
    """The first characters of ``text`` the licence lets be kept, and whether it was cut."""
    most = max(0, min(limit, EXTRACT_MAX))
    return text[:most], len(text) > most


def looks_like_instruction(text: str) -> bool:
    """Whether the cleaned ``text`` reads as if it spoke to an AI."""
    plain = unicodedata.normalize("NFKC", text).casefold().replace("\u2019", "'")
    return any(pattern.search(plain) for pattern in _INSTRUCTIONS)
