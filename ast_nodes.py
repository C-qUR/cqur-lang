from dataclasses import dataclass, field
from typing import List, Optional, Tuple

@dataclass(frozen=True)
class Span:
    line: int
    col: int

@dataclass(frozen=True)
class MembraneRule:
    action: str
    band_min: int
    band_max: int
    root_path: Optional[str] = None
    span: Span = Span(1, 1)

@dataclass(frozen=True)
class MembraneDecl:
    name: str
    rules: List[MembraneRule]
    span: Span = Span(1, 1)

@dataclass(frozen=True)
class AtomField:
    name: str
    type_expr: str
    span: Span = Span(1, 1)

@dataclass(frozen=True)
class AtomDecl:
    name: str
    fields: List[AtomField]
    span: Span = Span(1, 1)

@dataclass(frozen=True)
class EffectOp:
    name: str
    params: List[Tuple[str, str]]
    ret_type: str
    span: Span = Span(1, 1)

@dataclass(frozen=True)
class EffectDecl:
    name: str
    band: int
    refractory: int
    ops: List[EffectOp]
    extern_target: Optional[str] = None
    span: Span = Span(1, 1)

@dataclass(frozen=True)
class PipeStage:
    kind: str
    verb_name: str
    arg: Optional[str] = None
    args: List[str] = field(default_factory=list)
    span: Span = Span(1, 1)

@dataclass(frozen=True)
class VerbDecl:
    name: str
    params: List[Tuple[str, str, bool]]
    ret_type: str
    band: int
    uses: List[str]
    stages: List[PipeStage] = field(default_factory=list)
    span: Span = Span(1, 1)

@dataclass(frozen=True)
class IntakeDecl:
    name: str
    arg_index: int
    target_atom: str
    uses: List[str]
    span: Span = Span(1, 1)
@dataclass(frozen=True)
class HopperProgram:
    spec_id: str
    membranes: List[MembraneDecl]
    atoms: List[AtomDecl]
    effects: List[EffectDecl]
    verbs: List[VerbDecl]
    intakes: List[IntakeDecl] = field(default_factory=list)
