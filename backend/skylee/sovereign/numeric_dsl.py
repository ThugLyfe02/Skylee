"""A bounded, total arithmetic language shared by artifact and search workflows.

Expressions are parsed once into data. Neither Python nor browser code evaluates
source text. Interval admission rejects divisions/powers that can be undefined
anywhere in the declared input box, not just at the initial slider position.
"""
from __future__ import annotations

import ast
import math

LIMIT = 1e15
VERSION = "bounded-arithmetic-v1"


def number(value):
    if type(value) not in (int, float) or abs(value) > LIMIT or not math.isfinite(value):
        raise ValueError("Arithmetic value must be finite and within the numeric limit")
    return float(value)


def compile_expression(text: str, names: set[str]):
    if len(text) > 500:
        raise ValueError("Expression exceeds the source limit")
    try:
        tree = ast.parse(text, mode="eval")
    except (SyntaxError, RecursionError) as error:
        raise ValueError("Invalid arithmetic expression") from error
    count = 0

    def visit(node, depth=0):
        nonlocal count
        count += 1
        if count > 96 or depth > 12:
            raise ValueError("Expression exceeds the structural limit")
        if isinstance(node, ast.Constant):
            return {"op": "number", "value": number(node.value)}
        if isinstance(node, ast.Name) and node.id in names:
            return {"op": "name", "name": node.id}
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            return {"op": "neg" if isinstance(node.op, ast.USub) else "pos", "args": [visit(node.operand, depth + 1)]}
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Pow)):
            op = {ast.Add: "add", ast.Sub: "sub", ast.Mult: "mul", ast.Div: "div", ast.Pow: "pow"}[type(node.op)]
            left, right = visit(node.left, depth + 1), visit(node.right, depth + 1)
            if op == "pow":
                exponent = -right["args"][0]["value"] if right.get("op") == "neg" and right["args"][0].get("op") == "number" else right.get("value")
                if type(exponent) not in (int, float) or int(exponent) != exponent or not -8 <= exponent <= 8:
                    raise ValueError("Powers require a literal integer exponent from -8 to 8")
                right = {"op": "number", "value": float(exponent)}
            return {"op": op, "args": [left, right]}
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and not node.keywords:
            if node.func.id in ("min", "max") and 2 <= len(node.args) <= 8 or node.func.id == "abs" and len(node.args) == 1:
                return {"op": node.func.id, "args": [visit(x, depth + 1) for x in node.args]}
        raise ValueError("Only declared names, bounded arithmetic, min, max and abs are permitted")

    return visit(tree.body)


def evaluate(tree, values):
    op = tree["op"]
    if op == "number":
        return number(tree["value"])
    if op == "name":
        return number(values[tree["name"]])
    args = [evaluate(x, values) for x in tree["args"]]
    try:
        if op == "add": result = args[0] + args[1]
        elif op == "sub": result = args[0] - args[1]
        elif op == "mul": result = args[0] * args[1]
        elif op == "div": result = args[0] / args[1]
        elif op == "pow": result = args[0] ** int(args[1])
        elif op == "neg": result = -args[0]
        elif op == "pos": result = args[0]
        elif op == "abs": result = abs(args[0])
        elif op == "min": result = min(args)
        elif op == "max": result = max(args)
        else: raise ValueError("Unknown arithmetic opcode")
    except (ZeroDivisionError, OverflowError) as error:
        raise ValueError("Undefined arithmetic") from error
    return number(result)


def interval(tree, bounds):
    op = tree["op"]
    if op == "number": return (number(tree["value"]),) * 2
    if op == "name": return bounds[tree["name"]]
    args = [interval(x, bounds) for x in tree["args"]]
    a, b = args[0]
    if op == "neg": result = (-b, -a)
    elif op == "pos": result = (a, b)
    elif op == "abs": result = (0 if a <= 0 <= b else min(abs(a), abs(b)), max(abs(a), abs(b)))
    elif op == "min": result = (min(x[0] for x in args), min(x[1] for x in args))
    elif op == "max": result = (max(x[0] for x in args), max(x[1] for x in args))
    else:
        c, d = args[1]
        if op == "add": result = (a + c, b + d)
        elif op == "sub": result = (a - d, b - c)
        elif op == "mul": result = (min(a*c, a*d, b*c, b*d), max(a*c, a*d, b*c, b*d))
        elif op == "div":
            if c <= 0 <= d: raise ValueError("Denominator interval includes zero")
            result = (min(a/c, a/d, b/c, b/d), max(a/c, a/d, b/c, b/d))
        elif op == "pow":
            exponent = int(c)
            if c != d or c != exponent or not -8 <= exponent <= 8:
                raise ValueError("Invalid exponent")
            if exponent < 0 and a <= 0 <= b: raise ValueError("Negative power interval includes zero")
            try:
                choices = [a**exponent, b**exponent]
                if exponent > 0 and a <= 0 <= b: choices.append(0)
                result = (min(choices), max(choices))
            except (OverflowError, ZeroDivisionError) as error:
                raise ValueError("Unbounded arithmetic interval") from error
        else: raise ValueError("Unknown arithmetic opcode")
    return number(result[0]), number(result[1])
