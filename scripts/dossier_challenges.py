"""Export or score deterministic dossier policy development challenges."""
import argparse
import json
from pathlib import Path

from skylee.sovereign.dossier_challenges import CATEGORIES, generate, score

MAX_INPUT = 512 * 1024


def load(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT+1)
    if len(raw) > MAX_INPUT:
        raise ValueError("Input exceeds size limit")
    def unique(pairs):
        result = {}
        for key,value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("generate")
    create.add_argument("--category", action="append", choices=CATEGORIES)
    grade = commands.add_parser("score")
    grade.add_argument("corpus", type=Path)
    grade.add_argument("predictions", type=Path)
    args = parser.parse_args()
    if args.command == "generate":
        result = generate(args.category or list(CATEGORIES))
    else:
        result = score(load(args.corpus), load(args.predictions))
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
