from typing import List, Optional, Tuple
from ast_nodes import (
    AtomDecl, AtomField, EffectDecl, EffectOp, HopperProgram,
    IntakeDecl, MembraneDecl, MembraneRule, PipeStage, Span, VerbDecl
)
from tokens import Token

class ParseError(Exception):
    def __init__(self, msg: str, tok: Token, hint: str = ""):
        suffix = f" | Hint: {hint}" if hint else ""
        super().__init__(f"[H-00 PARSE_ERROR] line {tok.line}:{tok.col}: {msg}{suffix}")
        self.tok = tok

class Parser:
    def __init__(self, tokens: List[Token]):
        self.tokens = tokens
        self.pos = 0

    def cur(self) -> Token:
        return self.tokens[self.pos]

    def at(self, kind: str, val: Optional[str] = None) -> bool:
        t = self.cur()
        return t.kind == kind and (val is None or t.value == val)

    def eat(self, kind: str, val: Optional[str] = None, hint: str = "") -> Token:
        t = self.cur()
        if not self.at(kind, val):
            exp = f"{kind}('{val}')" if val else kind
            raise ParseError(f"Expected {exp}, got {t.kind}('{t.value}')", t, hint=hint)
        self.pos += 1
        return t

    def parse_type_expr(self) -> str:
        base = self.eat("IDENT", hint="Expected type name").value
        if self.at("LT"):
            self.eat("LT")
            parts: List[str] = []
            depth = 1
            while depth > 0 and not self.at("EOF"):
                t = self.cur()
                if t.kind == "LT":
                    depth += 1
                elif t.kind == "GT":
                    depth -= 1
                    if depth == 0:
                        self.eat("GT")
                        break
                parts.append(t.value)
                self.pos += 1
            return f"{base}<{''.join(parts)}>"
        return base

    def parse_program(self) -> HopperProgram:
        self.eat("KW", "spec", hint="Every .hopper file must start with: spec \"...\"")
        spec_id = self.eat("STRING", hint="Provide a root specification string").value
        membranes, atoms, effects, verbs, intakes = [], [], [], [], []
        while not self.at("EOF"):
            t = self.cur()
            if self.at("KW", "membrane"):
                membranes.append(self.parse_membrane())
            elif self.at("KW", "atom"):
                atoms.append(self.parse_atom())
            elif self.at("KW", "effect") or self.at("KW", "extern"):
                effects.append(self.parse_effect())
            elif self.at("KW", "intake"):
                intakes.append(self.parse_intake())
            elif self.at("KW", "verb"):
                verbs.append(self.parse_verb())
            else:
                raise ParseError(f"Unexpected token '{t.value}'", t, hint="Use membrane, atom, effect, or verb.")
        return HopperProgram(spec_id=spec_id, membranes=membranes, atoms=atoms, effects=effects, verbs=verbs, intakes=intakes)

    def parse_membrane(self) -> MembraneDecl:
        kw = self.eat("KW", "membrane")
        name = self.eat("IDENT").value
        self.eat("LBRACE")
        rules: List[MembraneRule] = []
        while not self.at("RBRACE") and not self.at("EOF"):
            rt = self.cur()
            if self.at("KW", "allow") or self.at("KW", "deny"):
                act = self.eat("KW").value
                self.eat("KW", "band")
                bmin = int(self.eat("INT").value)
                bmax = int(self.eat("INT").value) if (self.at("DOTDOT") and self.eat("DOTDOT")) else bmin
                self.eat("SEMI")
                rules.append(MembraneRule(action=act, band_min=bmin, band_max=bmax, span=Span(rt.line, rt.col)))
            elif self.at("KW", "root"):
                self.eat("KW", "root")
                rpath = self.eat("STRING").value
                self.eat("SEMI")
                rules.append(MembraneRule(action="root", band_min=0, band_max=0, root_path=rpath, span=Span(rt.line, rt.col)))
            else:
                raise ParseError(f"Invalid membrane rule '{rt.value}'", rt)
        self.eat("RBRACE")
        return MembraneDecl(name=name, rules=rules, span=Span(kw.line, kw.col))

    def parse_atom(self) -> AtomDecl:
        kw = self.eat("KW", "atom")
        name = self.eat("IDENT").value
        self.eat("LBRACE")
        fields: List[AtomField] = []
        while not self.at("RBRACE") and not self.at("EOF"):
            ft = self.eat("KW") if self.at("KW") else self.eat("IDENT")
            self.eat("COLON")
            texpr = self.parse_type_expr()
            if self.at("COMMA"):
                self.eat("COMMA")
            fields.append(AtomField(name=ft.value, type_expr=texpr, span=Span(ft.line, ft.col)))
        self.eat("RBRACE")
        return AtomDecl(name=name, fields=fields, span=Span(kw.line, kw.col))

    def parse_effect(self) -> EffectDecl:
        ext = self.eat("STRING").value if (self.at("KW", "extern") and self.eat("KW", "extern")) else None
        st = self.eat("KW", "effect")
        name = self.eat("IDENT").value
        band, ref = 1, 1
        while self.at("AT"):
            self.eat("AT")
            attr = self.cur()
            if self.at("KW", "band"):
                self.eat("KW", "band"); self.eat("LPAREN"); band = int(self.eat("INT").value); self.eat("RPAREN")
            elif self.at("IDENT", "refractory"):
                self.eat("IDENT", "refractory"); self.eat("LPAREN"); ref = int(self.eat("INT").value); self.eat("RPAREN")
            else:
                raise ParseError(f"Unknown attribute '@{attr.value}'", attr)
        self.eat("LBRACE")
        ops: List[EffectOp] = []
        while not self.at("RBRACE") and not self.at("EOF"):
            ot = self.eat("KW", "op")
            oname = self.eat("IDENT").value
            self.eat("LPAREN")
            params: List[Tuple[str, str]] = []
            while not self.at("RPAREN") and not self.at("EOF"):
                pn = self.eat("IDENT").value; self.eat("COLON"); pt = self.parse_type_expr()
                params.append((pn, pt))
                if self.at("COMMA"):
                    self.eat("COMMA")
            self.eat("RPAREN"); self.eat("ARROW"); rt = self.parse_type_expr(); self.eat("SEMI")
            ops.append(EffectOp(name=oname, params=params, ret_type=rt, span=Span(ot.line, ot.col)))
        self.eat("RBRACE")
        return EffectDecl(name=name, band=band, refractory=ref, ops=ops, extern_target=ext, span=Span(st.line, st.col))

    def parse_verb(self) -> VerbDecl:
        kw = self.eat("KW", "verb")
        name = self.eat("IDENT").value
        self.eat("LPAREN")
        params: List[Tuple[str, str, bool]] = []
        while not self.at("RPAREN") and not self.at("EOF"):
            pn = self.eat("IDENT").value; self.eat("COLON")
            lin = bool(self.at("KW", "linear") and self.eat("KW", "linear"))
            pt = self.parse_type_expr()
            params.append((pn, pt, lin))
            if self.at("COMMA"):
                self.eat("COMMA")
        self.eat("RPAREN"); self.eat("ARROW"); ret_t = self.parse_type_expr()
        band, uses = 0, []
        while self.at("AT"):
            self.eat("AT")
            attr = self.cur()
            if self.at("KW", "band"):
                self.eat("KW", "band"); self.eat("LPAREN"); band = int(self.eat("INT").value); self.eat("RPAREN")
            elif self.at("IDENT", "uses"):
                self.eat("IDENT", "uses"); self.eat("LPAREN")
                while not self.at("RPAREN") and not self.at("EOF"):
                    uses.append(self.eat("IDENT").value)
                    if self.at("COMMA"):
                        self.eat("COMMA")
                self.eat("RPAREN")
            else:
                raise ParseError(f"Unknown attribute '@{attr.value}'", attr)
        self.eat("LBRACE")
        stages: List[PipeStage] = []
        if not self.at("RBRACE"):
            st = self.eat("IDENT")
            stages.append(PipeStage(kind="source", verb_name=st.value, span=Span(st.line, st.col)))
            while self.at("PIPE"):
                self.eat("PIPE"); pt = self.cur()
                if self.at("KW", "observe"):
                    self.eat("KW", "observe"); self.eat("LPAREN"); fn = self.eat("IDENT").value; self.eat("RPAREN")
                    stages.append(PipeStage(kind="observe", verb_name=fn, span=Span(pt.line, pt.col)))
                elif self.at("KW", "seal"):
                    self.eat("KW", "seal"); self.eat("LPAREN"); cond = []
                    while not self.at("RPAREN") and not self.at("EOF"):
                        cond.append(self.cur().value); self.pos += 1
                    self.eat("RPAREN")
                    stages.append(PipeStage(kind="seal", verb_name="seal", arg=" ".join(cond), span=Span(pt.line, pt.col)))
                elif self.at("KW", "perform"):
                    self.eat("KW", "perform"); eff = self.eat("IDENT").value; self.eat("DOT"); op = self.eat("IDENT").value; self.eat("LPAREN")
                    call_args: List[str] = []
                    while not self.at("RPAREN") and not self.at("EOF"):
                        t = self.cur(); self.pos += 1
                        call_args.append(f'"{t.value}"' if t.kind == "STRING" else t.value)
                        if self.at("COMMA"): self.eat("COMMA")
                    self.eat("RPAREN")
                    stages.append(PipeStage(kind="perform", verb_name=f"{eff}.{op}", args=call_args, span=Span(pt.line, pt.col)))
                else:
                    fn = self.eat("IDENT").value
                    stages.append(PipeStage(kind="transform", verb_name=fn, span=Span(pt.line, pt.col)))
        self.eat("RBRACE")
        return VerbDecl(name=name, params=params, ret_type=ret_t, band=band, uses=uses, stages=stages, span=Span(kw.line, kw.col))

    def parse_intake(self) -> IntakeDecl:
        kw = self.eat("KW", "intake")
        name = self.eat("IDENT").value
        self.eat("LPAREN"); self.eat("IDENT"); self.eat("COLON"); self.eat("IDENT", "Arg")
        self.eat("LT"); idx = int(self.eat("INT").value); self.eat("GT"); self.eat("RPAREN")
        self.eat("ARROW"); target = self.eat("IDENT").value
        uses: List[str] = []
        if self.at("AT"):
            self.eat("AT"); self.eat("IDENT", "uses"); self.eat("LPAREN")
            while not self.at("RPAREN") and not self.at("EOF"):
                uses.append(self.eat("IDENT").value)
                if self.at("COMMA"):
                    self.eat("COMMA")
            self.eat("RPAREN")
        return IntakeDecl(name=name, arg_index=idx, target_atom=target, uses=uses, span=Span(kw.line, kw.col))
