"""Bounded arithmetic DSL and certificate-producing rational linear feasibility.

This module interprets typed nodes; it never evaluates source code.  Its proofs
apply to the supplied rational-real model, not to a natural-language document.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class CapacityExceeded(ValueError):
    """A declared computation bound was reached; no feasibility claim is made."""


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


IDENTIFIER = r"^[A-Za-z][A-Za-z0-9_]{0,47}$"
NUMBER = re.compile(r"^-?(?:\d+(?:\.\d{1,32})?|\d+/[1-9]\d*)$")
MAX_BITS = 2048


def rational(value: str, *, max_chars: int = 100) -> Fraction:
    if not isinstance(value, str) or len(value) > max_chars or not NUMBER.fullmatch(value):
        raise ValueError("Use an exact integer, decimal, or numerator/positive-denominator string")
    return checked(Fraction(value))


def checked(value: Fraction) -> Fraction:
    if max(value.numerator.bit_length(), value.denominator.bit_length()) > MAX_BITS:
        raise CapacityExceeded("Rational intermediate exceeds the 2048-bit arithmetic limit")
    return value


def render(value: Fraction) -> str:
    return str(value.numerator) if value.denominator == 1 else f"{value.numerator}/{value.denominator}"


class Expr(StrictModel):
    op: Literal["const", "var", "add", "sub", "mul", "div", "neg", "min", "max", "abs"]
    value: str | None = Field(default=None, max_length=100)
    name: str | None = Field(default=None, pattern=IDENTIFIER)
    args: list["Expr"] = Field(default_factory=list, max_length=16)

    @model_validator(mode="after")
    def shape(self):
        if self.op == "const":
            if self.value is None or self.name is not None or self.args:
                raise ValueError("const requires only value")
            rational(self.value)
        elif self.op == "var":
            if self.name is None or self.value is not None or self.args:
                raise ValueError("var requires only name")
        else:
            if self.value is not None or self.name is not None:
                raise ValueError("Operators accept only args")
            size = len(self.args)
            if (self.op in {"neg", "abs"} and size != 1
                    or self.op in {"sub", "div"} and size != 2
                    or self.op in {"add", "mul", "min", "max"} and size < 2):
                raise ValueError("Incorrect expression arity")
        return self


def inspect_expr(expr: Expr, names: set[str], maximum_nodes: int = 512) -> int:
    stack = [(expr, 1)]
    count = 0
    while stack:
        item, depth = stack.pop()
        count += 1
        if depth > 24 or count > maximum_nodes:
            raise CapacityExceeded("Expression exceeds node/depth limit")
        if item.op == "var" and item.name not in names:
            raise ValueError(f"Undeclared variable: {item.name}")
        stack.extend((child, depth + 1) for child in item.args)
    return count


def evaluate(expr: Expr, values: dict[str, Fraction]) -> Fraction:
    """Exact interpreter for one validated expression (also used by self-play)."""
    if expr.op == "const":
        return rational(expr.value)
    if expr.op == "var":
        return checked(values[expr.name])
    args = [evaluate(x, values) for x in expr.args]
    if expr.op == "add":
        result = Fraction(0)
        for arg in args:
            result = checked(result + arg)
    elif expr.op == "mul":
        result = Fraction(1)
        for arg in args:
            result = checked(result * arg)
    elif expr.op == "sub":
        result = args[0] - args[1]
    elif expr.op == "div":
        if args[1] == 0:
            raise ValueError("Division by zero")
        result = args[0] / args[1]
    elif expr.op == "neg":
        result = -args[0]
    elif expr.op == "abs":
        result = abs(args[0])
    elif expr.op == "min":
        result = min(args)
    else:
        result = max(args)
    return checked(result)


class Constraint(StrictModel):
    id: str = Field(pattern=IDENTIFIER)
    left: Expr
    relation: Literal["le", "ge", "eq"]
    right: Expr


class LinearProblem(StrictModel):
    variables: list[str] = Field(min_length=1, max_length=12)
    constraints: list[Constraint] = Field(min_length=1, max_length=64)
    check_z3: bool = False

    @model_validator(mode="after")
    def bounded(self):
        if len(set(self.variables)) != len(self.variables):
            raise ValueError("Variable names must be unique")
        if any(not re.fullmatch(IDENTIFIER, x) for x in self.variables):
            raise ValueError("Invalid variable identifier")
        if len({x.id for x in self.constraints}) != len(self.constraints):
            raise ValueError("Constraint identifiers must be unique")
        count = sum(inspect_expr(e, set(self.variables))
                    for row in self.constraints for e in (row.left, row.right))
        if count > 2048:
            raise CapacityExceeded("Problem exceeds 2048 total expression nodes")
        return self


@dataclass
class Affine:
    terms: dict[str, Fraction]
    constant: Fraction

    def scale(self, factor: Fraction) -> "Affine":
        return Affine({k: checked(v * factor) for k, v in self.terms.items() if v * factor},
                      checked(self.constant * factor))

    def add(self, other: "Affine") -> "Affine":
        keys = self.terms.keys() | other.terms.keys()
        terms = {k: checked(self.terms.get(k, Fraction(0)) + other.terms.get(k, Fraction(0))) for k in keys}
        return Affine({k: v for k, v in terms.items() if v}, checked(self.constant + other.constant))


def affine(expr: Expr) -> Affine:
    if expr.op == "const":
        return Affine({}, rational(expr.value))
    if expr.op == "var":
        return Affine({expr.name: Fraction(1)}, Fraction(0))
    parts = [affine(x) for x in expr.args]
    if expr.op == "neg":
        return parts[0].scale(Fraction(-1))
    if expr.op in {"add", "sub"}:
        result = parts[0]
        for part in parts[1:]:
            result = result.add(part.scale(Fraction(-1)) if expr.op == "sub" else part)
        return result
    if expr.op == "mul":
        result = Affine({}, Fraction(1))
        for part in parts:
            if result.terms and part.terms:
                raise ValueError("Formal solver accepts linear real arithmetic only")
            result = part.scale(result.constant) if part.terms else result.scale(part.constant)
        return result
    if expr.op == "div" and not parts[1].terms and parts[1].constant:
        return parts[0].scale(1 / parts[1].constant)
    raise ValueError("Nonlinear or undefined expression in linear constraint model")


@dataclass
class Inequality:
    terms: dict[str, Fraction]
    rhs: Fraction
    proof: dict[str, Fraction]

    def scale(self, factor: Fraction) -> "Inequality":
        if factor <= 0:
            raise ValueError("Inequality scale must preserve orientation")
        return Inequality({k: checked(v * factor) for k, v in self.terms.items()},
                          checked(self.rhs * factor),
                          {k: checked(v * factor) for k, v in self.proof.items()})

    def add(self, other: "Inequality") -> "Inequality":
        terms = {k: checked(self.terms.get(k, Fraction(0)) + other.terms.get(k, Fraction(0)))
                 for k in self.terms.keys() | other.terms.keys()}
        proof = {k: checked(self.proof.get(k, Fraction(0)) + other.proof.get(k, Fraction(0)))
                 for k in self.proof.keys() | other.proof.keys()}
        return Inequality({k: v for k, v in terms.items() if v}, checked(self.rhs + other.rhs), proof)


def compile_rows(problem: LinearProblem) -> list[Inequality]:
    result = []
    for row in problem.constraints:
        expression = affine(row.left).add(affine(row.right).scale(Fraction(-1)))
        for sign in ([1, -1] if row.relation == "eq" else [1 if row.relation == "le" else -1]):
            label = f"{row.id}:{'le' if sign == 1 else 'ge'}"
            result.append(Inequality({k: checked(v * sign) for k, v in expression.terms.items()},
                                     checked(-expression.constant * sign), {label: Fraction(1)}))
    return result


def simplify(rows: list[Inequality]) -> list[Inequality]:
    unique: dict[tuple, Inequality] = {}
    for row in rows:
        if row.terms:
            key = sorted(row.terms)[0]
            row = row.scale(1 / abs(row.terms[key]))
        elif row.rhs >= 0:
            continue
        key = tuple(sorted(row.terms.items()))
        if key not in unique or row.rhs < unique[key].rhs:
            unique[key] = row
    return list(unique.values())


def verify_witness(problem: LinearProblem, witness: dict[str, str]) -> bool:
    try:
        if set(witness) != set(problem.variables):
            return False
        values = {k: rational(v, max_chars=1300) for k, v in witness.items()}
        return all(sum((v * values[k] for k, v in row.terms.items()), Fraction(0)) <= row.rhs
                   for row in compile_rows(problem))
    except (ValueError, TypeError, KeyError, ZeroDivisionError):
        return False


def verify_certificate(problem: LinearProblem, certificate: dict[str, str]) -> bool:
    """Check a nonnegative linear combination that derives 0 <= negative."""
    try:
        original = {next(iter(row.proof)): row for row in compile_rows(problem)}
        if not certificate or not set(certificate) <= original.keys():
            return False
        terms: dict[str, Fraction] = {}
        rhs = Fraction(0)
        for name, value in certificate.items():
            weight = rational(value, max_chars=1300)
            if weight < 0:
                return False
            row = original[name]
            rhs = checked(rhs + weight * row.rhs)
            for key, coefficient in row.terms.items():
                terms[key] = checked(terms.get(key, Fraction(0)) + coefficient * weight)
        return all(v == 0 for v in terms.values()) and rhs < 0
    except (ValueError, TypeError, KeyError, ZeroDivisionError):
        return False


def solve(problem: LinearProblem, *, max_rows: int = 4096, max_operations: int = 20000) -> dict:
    """Fourier–Motzkin elimination with exact witnesses and Farkas certificates."""
    rows = simplify(compile_rows(problem))
    remaining = set(problem.variables)
    stages: list[tuple[str, list[Inequality]]] = []
    operations = 0
    while True:
        contradiction = next((row for row in rows if not row.terms and row.rhs < 0), None)
        if contradiction is not None:
            certificate = {k: render(v) for k, v in sorted(contradiction.proof.items()) if v}
            if not verify_certificate(problem, certificate):
                raise ArithmeticError("Internal certificate verification failed")
            result = {"status": "unsat", "certificate": certificate, "witness": None}
            break
        if not remaining:
            values: dict[str, Fraction] = {}
            for name, previous in reversed(stages):
                lower, upper = [], []
                for row in previous:
                    coefficient = row.terms.get(name, Fraction(0))
                    if not coefficient:
                        continue
                    rest = sum((v * values[k] for k, v in row.terms.items() if k != name), Fraction(0))
                    bound = checked((row.rhs - rest) / coefficient)
                    (upper if coefficient > 0 else lower).append(bound)
                lo, hi = max(lower) if lower else None, min(upper) if upper else None
                if lo is not None and hi is not None:
                    if lo > hi:
                        raise ArithmeticError("Reconstruction interval is empty")
                    values[name] = checked((lo + hi) / 2)
                else:
                    values[name] = lo if lo is not None else hi if hi is not None else Fraction(0)
            witness = {name: render(values[name]) for name in problem.variables}
            if not verify_witness(problem, witness):
                raise ArithmeticError("Internal witness verification failed")
            result = {"status": "sat", "witness": witness, "certificate": None}
            break
        name = min(remaining, key=lambda n: (
            sum(row.terms.get(n, 0) > 0 for row in rows) * sum(row.terms.get(n, 0) < 0 for row in rows), n))
        stages.append((name, rows))
        positive = [row for row in rows if row.terms.get(name, 0) > 0]
        negative = [row for row in rows if row.terms.get(name, 0) < 0]
        projected = [row for row in rows if not row.terms.get(name, 0)]
        count = len(positive) * len(negative)
        operations += count
        if len(projected) + count > max_rows or operations > max_operations:
            raise CapacityExceeded("Elimination capacity exceeded; feasibility remains unknown")
        for p in positive:
            for n in negative:
                projected.append(p.scale(1 / p.terms[name]).add(n.scale(-1 / n.terms[name])))
        rows = simplify(projected)
        remaining.remove(name)
    result.update(algorithm="exact-rational-fourier-motzkin-v1", certificate_verified=True,
                  domain="rational real linear arithmetic", generated_rows=operations,
                  scope="Only the supplied formal model; document interpretation is not certified")
    result["z3"] = corroborate_z3(problem, result["status"]) if problem.check_z3 else {"status": "not_requested"}
    return result


def corroborate_z3(problem: LinearProblem, expected: str) -> dict:
    try:
        import z3
    except ImportError:
        return {"status": "unavailable", "reason": "z3-solver is not installed"}
    symbols = {name: z3.Real(name) for name in problem.variables}
    solver = z3.SolverFor("QF_LRA")
    solver.set(timeout=2000, rlimit=250000)
    for row in compile_rows(problem):
        left = z3.Sum([z3.RealVal(render(value)) * symbols[name] for name, value in row.terms.items()])
        solver.add(left <= z3.RealVal(render(row.rhs)))
    observed = str(solver.check())
    if observed in {"sat", "unsat"} and observed != expected:
        raise ArithmeticError("Independent Z3 result disagrees with exact certificate")
    return {"status": observed, "matches": observed == expected, "version": z3.get_version_string()}
