from typing import List
from tokens import KEYWORDS, SYMBOLS, Token

class LexerError(Exception):
    def __init__(self, msg: str, line: int, col: int):
        super().__init__(f"[H-00 LEX_ERROR] line {line}:{col}: {msg}")
        self.line = line
        self.col = col

def tokenize(src: str) -> List[Token]:
    for idx, ch in enumerate(src):
        if ord(ch) > 127:
            line = src.count("\n", 0, idx) + 1
            col = idx - src.rfind("\n", 0, idx)
            raise LexerError(f"Non-ASCII byte 0x{ord(ch):02x} forbidden in .hopper source", line, col)
    tokens: List[Token] = []
    i, n = 0, len(src)
    line, col = 1, 1
    two_char = {k: v for k, v in SYMBOLS.items() if len(k) == 2}
    one_char = {k: v for k, v in SYMBOLS.items() if len(k) == 1}

    while i < n:
        ch = src[i]
        if ch in " \t\r":
            i += 1
            col += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
                col += 1
            continue
        if ch == '"':
            start_col = col
            i += 1
            col += 1
            buf = []
            while i < n and src[i] != '"':
                if src[i] == "\n":
                    raise LexerError("Unterminated string literal", line, start_col)
                if src[i] == "\\" and i + 1 < n:
                    i += 1
                    col += 1
                    esc = {"n": "\n", "t": "\t", "\\": "\\", '"': '"'}.get(src[i], src[i])
                    buf.append(esc)
                else:
                    buf.append(src[i])
                i += 1
                col += 1
            if i >= n:
                raise LexerError("Unterminated string literal", line, start_col)
            i += 1
            col += 1
            tokens.append(Token("STRING", "".join(buf), line, start_col))
            continue
        if ch.isdigit():
            start_col = col
            start = i
            while i < n and src[i].isdigit():
                i += 1
                col += 1
            tokens.append(Token("INT", src[start:i], line, start_col))
            continue
        if ch.isalpha() or ch == "_":
            start_col = col
            start = i
            while i < n and (src[i].isalnum() or src[i] == "_"):
                i += 1
                col += 1
            word = src[start:i]
            kind = "KW" if word in KEYWORDS else "IDENT"
            tokens.append(Token(kind, word, line, start_col))
            continue
        if i + 1 < n and src[i:i + 2] in two_char:
            pair = src[i:i + 2]
            tokens.append(Token(two_char[pair], pair, line, col))
            i += 2
            col += 2
            continue
        if ch in one_char:
            tokens.append(Token(one_char[ch], ch, line, col))
            i += 1
            col += 1
            continue
        raise LexerError(f"Unexpected character '{ch}'", line, col)

    tokens.append(Token("EOF", "", line, col))
    return tokens
