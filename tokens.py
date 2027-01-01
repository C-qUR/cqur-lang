from dataclasses import dataclass

KEYWORDS = frozenset({
    "spec", "membrane", "atom", "arena",
    "verb", "effect", "intake", "observe", "seal",
    "allow", "deny", "band", "root", "op",
    "linear", "requires", "ensures", "let", "return", "perform", "extern"
})

SYMBOLS = {
    "|>": "PIPE", "&&": "ANDAND", "||": "OROR",
    "->": "ARROW",
    "..": "DOTDOT",
    "<=": "LE",
    ">=": "GE",
    "==": "EQ",
    "!=": "NE",
    "@": "AT",
    "{": "LBRACE",
    "}": "RBRACE",
    "(": "LPAREN",
    ")": "RPAREN",
    "<": "LT",
    ">": "GT",
    ":": "COLON",
    ";": "SEMI",
    ",": "COMMA",
    ".": "DOT",
    "=": "ASSIGN",
    "?": "QMARK",
}

@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    line: int
    col: int
